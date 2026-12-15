"""Regression tests for TTY-recording-to-session validation.

Cowrie can map several different sessions to the same de-duplicated TTY file, so a recording
is only served as a session's evidence when its output timestamps fall inside that session's
connect/closed window. These tests cover valid, wrong-session, missing, corrupted, within-
tolerance and open-session cases.
"""
import sqlite3
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from respond.honeypot import tty_recording as tty

BASE = int(datetime(2026, 11, 2, 0, 0, 0, tzinfo=timezone.utc).timestamp())


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record(op, direction=0, data=b"", seconds=BASE, micros=0):
    return tty.HEADER.pack(op, 0, len(data), direction, seconds, micros) + data


def tty_file(out_seconds):
    """A minimal, valid recording: open + one server-output frame at out_seconds + close."""
    return record(1) + record(3, 2, b"hello", seconds=out_seconds) + record(2)


@contextmanager
def honeypot_db(events, recordings, tty_dir):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(tty.db.SCHEMA)
    for session, eventid, ts in events:
        conn.execute("INSERT INTO honeypot_events(session, src_ip, eventid, timestamp) VALUES(?,?,?,?)",
                     (session, "203.0.113.9", eventid, ts))
    for session, filename in recordings:
        conn.execute("INSERT INTO honeypot_recordings(session, filename) VALUES(?,?)", (session, filename))
    conn.commit()
    with patch.object(tty.db, "_conn", conn), patch.object(tty, "COWRIE_TTY_DIR", tty_dir):
        yield
    conn.close()


class TtyParserTests(unittest.TestCase):
    def test_parser_returns_frames_with_absolute_first_and_last(self):
        raw = (record(1) + record(3, 2, b"a", seconds=BASE)
               + record(3, 2, b"b", seconds=BASE + 2) + record(2))
        frames, first, last = tty.parse_recording(raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(first, BASE)
        self.assertEqual(last, BASE + 2)
        self.assertEqual(frames[1]["delay"], 2.0)   # playback delays are unchanged

    def test_corrupted_recording_raises(self):
        for raw in (b"short", record(1) + tty.HEADER.pack(3, 0, -1, 2, BASE, 0)):
            with self.assertRaises(ValueError):
                tty.parse_recording(raw)


class SessionRecordingValidationTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def _window(self, session, close=True):
        ev = [(session, "cowrie.session.connect", iso(BASE))]
        if close:
            ev.append((session, "cowrie.session.closed", iso(BASE + 15)))
        return ev

    def test_valid_recording_matches_window(self):
        Path(self.dir, "good").write_bytes(tty_file(BASE + 3))
        with honeypot_db(self._window("s1"), [("s1", "good")], self.dir):
            result = tty.session_recording("s1")
        self.assertTrue(result["available"])
        self.assertEqual(len(result["recordings"]), 1)

    def test_recording_from_another_session_is_not_served_but_reconstructed(self):
        # File's output is ~1000 s after this session closed → belongs to a different session (Cowrie de-dup).
        Path(self.dir, "shared").write_bytes(tty_file(BASE + 1000))
        with honeypot_db(self._window("s1"), [("s1", "shared")], self.dir):
            result = tty.session_recording("s1")
        self.assertFalse(result["available"])            # never shown as an original recording
        self.assertNotIn("recordings", result)           # the OTHER session's TTY is NEVER served
        self.assertIn("de-dup", result["reason"].lower())  # reason explains the de-duplication
        self.assertTrue(result["reconstructable"])       # → clearly-labelled EVENT REPLAY from THIS session's own events

    def test_missing_file_falls_back(self):
        with honeypot_db(self._window("s1"), [("s1", "gone")], self.dir):
            result = tty.session_recording("s1")
        self.assertFalse(result["available"])
        self.assertIn("missing", result["reason"].lower())

    def test_corrupted_file_falls_back(self):
        Path(self.dir, "broken").write_bytes(b"not-a-valid-ttylog")
        with honeypot_db(self._window("s1"), [("s1", "broken")], self.dir):
            result = tty.session_recording("s1")
        self.assertFalse(result["available"])
        self.assertIn("invalid", result["reason"].lower())

    def test_minor_skew_within_tolerance_is_accepted(self):
        Path(self.dir, "skewed").write_bytes(tty_file(BASE - 3))   # 3 s before connect, within 5 s tolerance
        with honeypot_db(self._window("s1"), [("s1", "skewed")], self.dir):
            result = tty.session_recording("s1")
        self.assertTrue(result["available"])

    def test_open_session_without_close_checks_lower_bound_only(self):
        Path(self.dir, "ongoing").write_bytes(tty_file(BASE + 40))   # long after connect, no close event
        with honeypot_db(self._window("s1", close=False), [("s1", "ongoing")], self.dir):
            result = tty.session_recording("s1")
        self.assertTrue(result["available"])

    def test_no_recording_rows(self):
        with honeypot_db(self._window("s1"), [], self.dir):
            result = tty.session_recording("s1")
        self.assertFalse(result["available"])
        self.assertTrue(result["reconstructable"])   # never recorded (demo) → reconstruct from events

    def test_channel_cannot_bypass_validation(self):
        # Two mapped files: only the matching one is served; the wrong-session one is dropped server-side.
        Path(self.dir, "good").write_bytes(tty_file(BASE + 3))
        Path(self.dir, "wrong").write_bytes(tty_file(BASE + 2000))
        with honeypot_db(self._window("s1"), [("s1", "good"), ("s1", "wrong")], self.dir):
            result = tty.session_recording("s1")
        self.assertTrue(result["available"])
        self.assertEqual([r["name"] for r in result["recordings"]], ["good"])   # "wrong" never reaches the client

    def test_path_traversal_still_rejected(self):
        with honeypot_db(self._window("s1"), [("s1", "../secret")], self.dir), self.assertRaises(ValueError):
            tty.session_recording("s1")

    def test_prefers_preserved_per_session_recording(self):
        # Both a preserved per-session file and a legacy hash file are valid → only the preserved one is served.
        Path(self.dir, "reconhive-abc123.tty").write_bytes(tty_file(BASE + 3))
        Path(self.dir, "legacyhashfile").write_bytes(tty_file(BASE + 3))
        with honeypot_db(self._window("s1"), [("s1", "reconhive-abc123.tty"), ("s1", "legacyhashfile")], self.dir):
            result = tty.session_recording("s1")
        self.assertTrue(result["available"])
        self.assertEqual([r["name"] for r in result["recordings"]], ["reconhive-abc123.tty"])

    def test_missing_connect_timestamp_is_unverifiable(self):
        Path(self.dir, "good").write_bytes(tty_file(BASE + 3))
        # A recording row exists but there is NO cowrie.session.connect event → cannot verify, never show unvalidated.
        with honeypot_db([], [("s1", "good")], self.dir):
            result = tty.session_recording("s1")
        self.assertFalse(result["available"])
        self.assertFalse(result["reconstructable"])


if __name__ == "__main__":
    unittest.main()
