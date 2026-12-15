import json
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from review.attacker_profile import abuseipdb as abuse
from review.attacker_profile.routes import bp
from flask import Flask


class AbuseRefreshTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(abuse.db.SCHEMA)
        self.db_patch = patch.object(abuse.db, "_conn", self.connection)
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)
        self.addCleanup(self.connection.close)
        self.key = patch.object(abuse, "ABUSEIPDB_API_KEY", "test-secret")
        self.key.start()
        self.addCleanup(self.key.stop)
        self.http = patch.object(abuse.requests, "get")
        self.get = self.http.start()
        self.addCleanup(self.http.stop)
        self.get.return_value = Mock(status_code=200)
        self.get.return_value.json.return_value = {"data": {"totalReports": 5, "abuseConfidenceScore": 25}}
        self.clock = patch.object(abuse.time, "time", return_value=200000)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def seed(self, age, days=60):
        abuse.db.execute("INSERT INTO abuseipdb_cache VALUES(?,?,?)",
                         ("8.8.8.8", 200000-age, json.dumps({"score": 10, "days": days})))

    def test_defaults_and_auto_cache(self):
        self.seed(3600)
        self.assertEqual(abuse.load_settings()["report_days"], 60)
        self.assertEqual(abuse.load_settings()["refresh_mode"], "auto")
        self.assertEqual(abuse.check("8.8.8.8")["score"], 10)
        self.get.assert_not_called()

    def test_auto_expired_refreshes(self):
        self.seed(86401)
        self.assertEqual(abuse.check("8.8.8.8")["reports"], 5)
        self.assertEqual(self.get.call_args.kwargs["params"]["maxAgeInDays"], 60)

    def test_manual_never_queries_until_forced(self):
        abuse.save_settings({"refresh_mode": "manual", "report_days": 30})
        self.assertTrue(abuse.check("8.8.8.8")["needs_refresh"])
        self.get.assert_not_called()
        self.assertEqual(abuse.check("8.8.8.8", force=True)["days"], 30)
        self.assertTrue(abuse.check("8.8.8.8")["manual"])
        self.get.assert_called_once()

    def test_manual_changed_window_does_not_relabel_old_cache(self):
        self.seed(99999, 60)
        abuse.save_settings({"refresh_mode": "manual", "report_days": 90})
        result = abuse.check("8.8.8.8")
        self.assertEqual(result["days"], 60)
        self.assertEqual(result["requested_days"], 90)
        self.get.assert_not_called()

    def test_auto_changed_window_refreshes(self):
        self.seed(10, 30)
        self.assertEqual(abuse.check("8.8.8.8")["days"], 60)
        self.get.assert_called_once()

    def test_disabled_and_private_never_query_even_forced(self):
        abuse.save_settings({"enabled": False})
        self.assertIn("error", abuse.check("8.8.8.8", force=True))
        self.assertIn("error", abuse.check("192.168.1.1", force=True))
        self.get.assert_not_called()

    def test_api_validation_persistence_and_secret_not_exposed(self):
        app = Flask(__name__)
        app.register_blueprint(bp)
        client = app.test_client()
        response = client.post("/api/abuseipdb-settings", json={"refresh_mode": "manual", "report_days": 60})
        self.assertEqual(response.status_code, 200)
        cfg = client.get("/api/abuseipdb-settings").json
        self.assertEqual(cfg["report_days"], 60)
        self.assertEqual(cfg["refresh_mode"], "manual")
        self.assertNotIn("test-secret", str(cfg))
        for invalid in ({"report_days": 7}, {"report_days": "60"}, {"refresh_mode": "always"}, {"enabled": "false"}, []):
            self.assertEqual(client.post("/api/abuseipdb-settings", json=invalid).status_code, 400)
        self.assertEqual(abuse.load_settings()["report_days"], 60)

    def test_threshold_reinterprets_cache_without_external_query(self):
        self.seed(60)
        attackers = [{"ip": "8.8.8.8", "risk_level": "high"}]
        self.assertEqual(abuse.load_settings()["threshold"], 25)
        self.assertEqual(abuse.agreement(attackers)["high"]["reported"], 0)
        abuse.save_settings({"threshold": 10})
        self.assertEqual(abuse.cached("8.8.8.8")["threshold"], 10)
        self.assertEqual(abuse.cached("8.8.8.8")["score"], 10)
        self.assertEqual(abuse.agreement(attackers)["high"]["reported"], 1)
        self.assertEqual(attackers[0]["risk_level"], "high")
        for threshold in (0, 100):
            abuse.save_settings({"threshold": threshold})
            self.assertEqual(abuse.load_settings()["threshold"], threshold)
        self.get.assert_not_called()

    def test_threshold_api_rejects_invalid_values_without_changing_saved_value(self):
        app = Flask(__name__)
        app.register_blueprint(bp)
        client = app.test_client()
        self.assertEqual(client.post("/api/abuseipdb-settings", json={"threshold": 50}).status_code, 200)
        self.assertEqual(client.get("/api/abuseipdb-settings").json["threshold"], 50)
        for value in (-1, 101, 2.5, "25", True, None):
            self.assertEqual(client.post("/api/abuseipdb-settings", json={"threshold": value}).status_code, 400)
        self.assertEqual(abuse.load_settings()["threshold"], 50)


if __name__ == "__main__":
    unittest.main()
