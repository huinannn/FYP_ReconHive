import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from flask import Flask
from database import db, log_handler
from review.reports import routes


class ReportCompletenessTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(db.SCHEMA)
        self.addCleanup(self.connection.close)
        self.patch_query = patch.object(db, "query", side_effect=lambda sql, args=():
                                       [dict(row) for row in self.connection.execute(sql, args)])
        self.patch_one = patch.object(db, "query_one", side_effect=lambda sql, args=():
                                     dict(self.connection.execute(sql, args).fetchone()))
        self.patch_query.start()
        self.patch_one.start()
        self.addCleanup(self.patch_query.stop)
        self.addCleanup(self.patch_one.stop)
        for i in range(1, 18):
            self.connection.execute("INSERT INTO flows(ts, src_ip, dst_port, risk_level, confidence, pkts) VALUES(150, ?, 443, 'high', .9, 1)", (f"192.0.2.{i}",))
        for port in range(1, 10):
            self.connection.execute("INSERT INTO flows(ts, src_ip, dst_port, risk_level, confidence, pkts) VALUES(150, '192.0.2.1', ?, 'high', .9, 1)", (port,))
        for timestamp in (99, 200):
            self.connection.execute("INSERT INTO flows(ts, src_ip, dst_port, risk_level, confidence, pkts) VALUES(?, '198.51.100.1', 9999, 'high', .9, 1)", (timestamp,))
        for i in range(35):
            self.connection.execute("INSERT INTO alerts(ts, src_ip, risk_level, message, explanation) VALUES(150, '192.0.2.1', 'high', ?, '[]')", (f"alert-{i}",))
        self.connection.execute("INSERT INTO alerts(ts, src_ip, risk_level, message, explanation) VALUES(200, '192.0.2.1', 'high', 'OUTSIDE-PERIOD', '[]')")
        session = dict(commands=[dict(cmd=f"command-{i}") for i in range(13)],
                       credentials_tried=[dict(username=f"user-{i}", password="test") for i in range(12)])
        session_patch = patch.object(log_handler, "get_sessions_between", return_value=[session])
        session_patch.start()
        self.addCleanup(session_patch.stop)
        self.app = Flask(__name__)
        self.app.register_blueprint(routes.bp)

    def test_summary_returns_every_group_and_respects_period(self):
        summary = log_handler.get_summary_between(100, 200)
        self.assertEqual(summary["source_ips"], 17)
        self.assertEqual(len(summary["ips"]), 17)
        self.assertEqual(summary["total_flows"], 26)
        self.assertEqual(len(summary["ips"][0]["ports"]), 10)
        self.assertEqual(len(summary["top_ports"]), 10)
        self.assertEqual(len(summary["top_credentials"]), 12)
        self.assertEqual(len(summary["top_commands"]), 13)
        self.assertEqual(summary["alerts_by_risk"]["high"], 35)
        self.assertEqual(sum(item["count"] for item in summary["top_commands"]), summary["commands"])
        self.assertNotIn("198.51.100.1", [ip["src_ip"] for ip in summary["ips"]])

    def test_summary_download_and_preview_include_all_alerts(self):
        with patch.object(routes, "_eval_data", return_value=None):
            response = self.app.test_client().get("/api/report/download?type=summary&format=html&start=100&end=200")
            self.assertEqual(response.status_code, 200)
            html = response.get_data(as_text=True)
            self.assertEqual(html.count("alert-"), 35)
            for expected in ("192.0.2.17", "command-12", "user-11"):
                self.assertIn(expected, html)
            self.assertNotIn("OUTSIDE-PERIOD", html)
            self.assertNotIn("/ test", html)   # attempted passwords are never reported
            self.assertNotIn("Top Commands", html)
            preview = self.app.test_client().get("/api/report/preview?type=summary&start=100&end=200")
            self.assertEqual(len(preview.json["summary"]["latest_alerts"]), 35)

    def test_table_export_does_not_silently_stop_at_5000(self):
        alerts = [dict(ts=150, src_ip="192.0.2.1", risk_level="high", message=f"event-{i}", explanation=[])
                  for i in range(5001)]
        with patch.object(routes, "_rows", return_value=alerts) as query, patch.object(routes, "_count", return_value=5001):
            response = self.app.test_client().get("/api/report/download?type=alerts&format=html&start=100&end=200")
            self.assertEqual(response.status_code, 200)
            self.assertIn("event-5000", response.get_data(as_text=True))
            self.assertEqual(len(query.call_args.args), 4)


if __name__ == "__main__":
    unittest.main()
