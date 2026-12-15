import base64
from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import json
import sqlite3
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from respond.honeypot import tty_recording as tty


def record(op, direction=0, data=b"", seconds=100, micros=0):
    return tty.HEADER.pack(op, 0, len(data), direction, seconds, micros) + data


class TtyRecordingTests(unittest.TestCase):
    def test_json_index_and_api_replay_same_session(self):
        from flask import Flask
        from database import log_handler as lh
        from respond.honeypot.routes import bp
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.executescript(tty.db.SCHEMA)
        with tempfile.TemporaryDirectory() as folder, patch.object(tty.db, "_conn", connection), \
                patch.object(tty, "COWRIE_TTY_DIR", folder), \
                patch.object(lh, "HONEYPOT_LOG", str(Path(folder, "cowrie.json"))), \
                patch.object(lh, "_hp_offset", {"path": None, "pos": 0}):
            base = int(datetime(2026, 11, 2, 0, 0, 0, tzinfo=timezone.utc).timestamp())   # TTY output within the session window
            Path(folder, "recording.log").write_bytes(record(1) + record(3, 2, b"actual output", base) + record(2))
            events = [{"session": "test123", "eventid": "cowrie.session.connect", "src_ip": "192.0.2.1", "timestamp": "2026-11-02T00:00:00Z"},
                      {"session": "test123", "eventid": "cowrie.log.closed", "ttylog": "var/lib/cowrie/tty/recording.log", "timestamp": "2026-11-02T00:00:01Z"}]
            Path(folder, "cowrie.json").write_text("\n".join(map(json.dumps, events)) + "\n", encoding="utf-8")
            app = Flask(__name__)
            app.register_blueprint(bp)
            response = app.test_client().get("/api/honeypot/test123/recording")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(base64.b64decode(response.json["recordings"][0]["frames"][0]["data"]), b"actual output")
            self.assertEqual(app.test_client().get("/api/honeypot/unknown/recording").status_code, 404)
        connection.close()

    def test_original_output_bytes_and_timing_without_duplicate_input(self):
        raw = (record(1) + record(3, 2, b"Debian\r\nanalyst@server:~$ ")
               + record(3, 1, b"whoami", 101)
               + record(3, 2, b"whoami\r\nanalyst\r\n", 102, 500000)
               + record(2, seconds=103))
        frames, _first, _last = tty.parse_recording(raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[1]["delay"], 2.5)
        self.assertEqual(base64.b64decode(frames[0]["data"]), b"Debian\r\nanalyst@server:~$ ")

    def test_malformed_and_incomplete_files_rejected(self):
        for raw in (b"bad", record(1) + tty.HEADER.pack(3, 0, -1, 2, 100, 0),
                    record(3, 2, b"text")[:-1], record(3, 2, b"text", micros=1000000)):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                tty.parse_recording(raw)

    def test_no_mapping_returns_unavailable(self):
        with patch.object(tty.db, "query", return_value=[]):
            self.assertFalse(tty.session_recording("demo123")["available"])
        # Recording validation (valid / wrong-session / missing / corrupted / tolerance / open) is
        # covered in test_honeypot_tty_validation.py.


if __name__ == "__main__":
    unittest.main()
