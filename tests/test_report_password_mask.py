"""Reports must never contain an attempted honeypot password (same rule as the Honeypot page).
The raw password stays in the DB as evidence; reports show usernames only, or a fixed mask."""
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from database import db, log_handler
from review.reports import report_generator as rg

SECRET = "MyRealPass!42"
MASK = "•" * 6
SESSION = dict(session_id="s1", src_ip="192.0.2.9", started="2026-12-01T00:00:00Z", duration=5,
               commands=[dict(cmd="whoami")],
               credentials_tried=[dict(username="root", password=SECRET, success=False),
                                  dict(username="root", password="123456", success=False),
                                  dict(username="admin", password=SECRET, success=True)])


class ReportPasswordMaskTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(db.SCHEMA)
        self.addCleanup(self.connection.close)
        for name, fake in (("query", lambda sql, args=(): [dict(r) for r in self.connection.execute(sql, args)]),
                           ("query_one", lambda sql, args=(): dict(self.connection.execute(sql, args).fetchone()))):
            p = patch.object(db, name, side_effect=fake); p.start(); self.addCleanup(p.stop)

    def test_summary_counts_logins_by_username_only(self):
        with patch.object(log_handler, "get_sessions_between", return_value=[SESSION]):
            summary = log_handler.get_summary_between(0, 10 ** 10)
        self.assertEqual({c["value"]: c["count"] for c in summary["top_credentials"]}, {"root": 2, "admin": 1})
        html = rg.to_html_summary(summary, [], None, "test")
        self.assertNotIn(SECRET, html)
        self.assertNotIn("123456", html)

    def test_honeypot_report_masks_the_login_used(self):
        head, rows = rg.table_rows("honeypot", [SESSION])
        self.assertEqual(rows[0][head.index("Login used")], f"admin / {MASK}")
        for export in (rg.to_html_table("honeypot", [SESSION], "test"), rg.to_csv("honeypot", [SESSION], "test")):
            text = export if isinstance(export, str) else export.decode("utf-8-sig")
            self.assertNotIn(SECRET, text)


if __name__ == "__main__":
    unittest.main()
