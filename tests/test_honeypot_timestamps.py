import sys
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from database import log_handler


class HoneypotTimestampTests(unittest.TestCase):
    def test_audited_correction_survives_reimport_without_changing_raw_log(self):
        conn = sqlite3.connect(':memory:')
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.executescript(log_handler.db.SCHEMA)
        original = '2026-11-15T16:06:30.258187Z'
        corrected = '2026-11-15T08:06:30.258187Z'
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, 'cowrie.json')
            events = [dict(session=s, src_ip='192.0.2.1', eventid='cowrie.session.connect', timestamp=original)
                      for s in ['affected', 'unrelated']]
            path.write_text('\n'.join(map(json.dumps, events)) + '\n', encoding='utf-8')
            raw = path.read_bytes()
            with patch.object(log_handler.db, '_conn', conn), patch.object(log_handler, 'HONEYPOT_LOG', str(path)):
                log_handler.db.set_setting('cowrie_timestamp_corrections', {
                    'affected|' + original: {'original_timestamp': original, 'corrected_timestamp': corrected,
                                             'reason': 'Verified local time incorrectly labelled UTC'}
                })
                for _ in range(2):
                    with patch.object(log_handler, '_hp_offset', {'path': None, 'pos': 0}):
                        log_handler.sync_honeypot()
                values = {r['session']: r['timestamp'] for r in conn.execute('SELECT session,timestamp FROM honeypot_events')}
                self.assertEqual(values, {'affected': corrected, 'unrelated': original})
                self.assertEqual(conn.execute('SELECT count(*) FROM honeypot_events').fetchone()[0], 2)
            self.assertEqual(path.read_bytes(), raw)

    def test_each_login_command_and_close_keeps_its_own_timestamp(self):
        kinds = ["cowrie.session.connect", "cowrie.login.failed", "cowrie.login.success",
                 "cowrie.command.input", "cowrie.session.closed"]
        rows = [dict(session="session-a", src_ip="192.0.2.1", eventid=kind,
                     timestamp=f"2026-10-15T00:20:0{i}Z", username="root", password="test",
                     input="uname -a", duration=4)
                for i, kind in enumerate(kinds)]
        with patch.object(log_handler.db, "query", return_value=rows):
            session = log_handler._build_sessions(["session-a"])[0]
        self.assertEqual(session["started"], rows[0]["timestamp"])
        self.assertEqual([c["timestamp"] for c in session["credentials_tried"]],
                         [rows[1]["timestamp"], rows[2]["timestamp"]])
        self.assertEqual(session["commands"][0]["timestamp"], rows[3]["timestamp"])
        self.assertEqual(session["ended"], rows[4]["timestamp"])
        self.assertEqual(session["duration"], 4)


def _row(eventid, timestamp, duration=None, session="s"):
    return dict(session=session, src_ip="192.0.2.1", eventid=eventid, timestamp=timestamp,
                username="root", password="x", input="whoami", duration=duration)


class SessionDurationTests(unittest.TestCase):
    def _build(self, rows):
        with patch.object(log_handler.db, "query", return_value=rows):
            return log_handler._build_sessions(["s"])[0]

    def test_closed_duration_from_timestamps(self):   # 15 s between connect and close
        s = self._build([_row("cowrie.session.connect", "2026-10-15T00:00:00Z"),
                         _row("cowrie.session.closed", "2026-10-15T00:00:15Z", duration=0)])
        self.assertTrue(s["closed"])
        self.assertEqual(s["duration"], 15.0)   # measured from timestamps, not Cowrie's 0

    def test_genuine_zero_second_close(self):   # closed with a real 0 s span → "0s", not Unknown
        s = self._build([_row("cowrie.session.connect", "2026-10-15T00:00:00Z"),
                         _row("cowrie.session.closed", "2026-10-15T00:00:00Z", duration=0)])
        self.assertTrue(s["closed"])
        self.assertEqual(s["duration"], 0.0)

    def test_active_session_has_no_close(self):   # no close event → Open, no fabricated duration
        s = self._build([_row("cowrie.session.connect", "2026-10-15T00:00:00Z"),
                         _row("cowrie.login.success", "2026-10-15T00:00:03Z")])
        self.assertFalse(s["closed"])
        self.assertIsNone(s["duration"])

    def test_closed_with_invalid_timestamps_is_unknown(self):   # closed but unparseable times + no Cowrie value → Unknown
        s = self._build([_row("cowrie.session.connect", "not-a-date"),
                         _row("cowrie.session.closed", "also-bad", duration=None)])
        self.assertTrue(s["closed"])
        self.assertIsNone(s["duration"])

    def test_cowrie_duration_used_when_timestamps_unavailable(self):   # fallback to Cowrie's reported duration
        s = self._build([_row("cowrie.session.connect", "2026-10-15T00:00:00Z"),
                         _row("cowrie.session.closed", "garbage", duration=12)])
        self.assertTrue(s["closed"])
        self.assertEqual(s["duration"], 12.0)

    def test_timezone_aware_parsing_across_offsets(self):   # Z and +08:00 compared correctly (tz preserved, not stripped)
        s = self._build([_row("cowrie.session.connect", "2026-10-15T08:00:10+08:00"),
                         _row("cowrie.session.closed", "2026-10-15T00:00:20Z", duration=0)])
        self.assertEqual(s["duration"], 10.0)   # 08:00:10+08:00 == 00:00:10Z, so 10 s to 00:00:20Z


if __name__ == "__main__":
    unittest.main()
