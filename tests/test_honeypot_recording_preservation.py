"""sync_honeypot() must map each session to its preserved per-session TTY (reconhive_ttylog) when the
Cowrie hook provides one, and fall back to the legacy hash file for older / un-hooked sessions."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from database import log_handler as lh


def sync_with(events):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(lh.db.SCHEMA)
    with tempfile.TemporaryDirectory() as folder:
        logpath = str(Path(folder, "cowrie.json"))
        Path(logpath).write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        with patch.object(lh.db, "_conn", conn), patch.object(lh, "HONEYPOT_LOG", logpath), \
                patch.object(lh, "_hp_offset", {"path": None, "pos": 0}):
            lh.sync_honeypot()
        return [(r["session"], r["filename"])
                for r in conn.execute("SELECT session, filename FROM honeypot_recordings")]


def closed(session, ttylog, reconhive=None):
    e = {"eventid": "cowrie.log.closed", "session": session, "ttylog": ttylog,
         "timestamp": "2026-11-02T00:00:00Z"}
    if reconhive is not None:
        e["reconhive_ttylog"] = reconhive
    return e


class PreservationSyncTests(unittest.TestCase):
    def test_prefers_reconhive_ttylog(self):   # unique or duplicate-input session: its own preserved file wins
        rows = sync_with([closed("s1", "var/lib/cowrie/tty/sharedhash",
                                 "var/lib/cowrie/tty/reconhive-xyz.tty")])
        self.assertEqual(rows, [("s1", "reconhive-xyz.tty")])

    def test_falls_back_to_hash_without_hook(self):   # backward compatibility: older events have no reconhive field
        rows = sync_with([closed("s1", "var/lib/cowrie/tty/sharedhash")])
        self.assertEqual(rows, [("s1", "sharedhash")])

    def test_two_duplicate_input_sessions_keep_separate_files(self):
        rows = sync_with([closed("s1", "var/lib/cowrie/tty/sharedhash", "var/lib/cowrie/tty/reconhive-a.tty"),
                          closed("s2", "var/lib/cowrie/tty/sharedhash", "var/lib/cowrie/tty/reconhive-b.tty")])
        self.assertEqual(sorted(rows), [("s1", "reconhive-a.tty"), ("s2", "reconhive-b.tty")])

    def test_event_without_ttylog_is_ignored(self):   # a login-only / no-TTY closed event maps nothing
        rows = sync_with([{"eventid": "cowrie.log.closed", "session": "s1", "timestamp": "2026-11-02T00:00:00Z"}])
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
