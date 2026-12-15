import sqlite3
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from database import db
from review.attacker_profile import profile


class ProfileSessionTests(unittest.TestCase):
    def test_list_and_profile_share_latest_activity_from_all_sources(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.row_factory = sqlite3.Row
        connection.executescript(db.SCHEMA)
        base = 1760486400
        cases = [
            ("192.0.2.1", [10,20], [(21,"cowrie.session.connect"),(30,"cowrie.session.closed")], None, 30),
            ("192.0.2.2", [10,50], [(21,"cowrie.session.connect"),(30,"cowrie.session.closed")], None, 50),
            ("192.0.2.3", [10,20], [], (21,60), 60),
            ("192.0.2.4", [10,20], [(21,"cowrie.login.failed"),(24,"cowrie.login.failed")], None, 24),
        ]
        for ip, flows, honeypot, redirect, expected in cases:
            for delta in flows:
                connection.execute("INSERT INTO flows(ts,src_ip,dst_port,risk_level,attack_type,attack_confidence) VALUES(?,?,22,'high','Brute Force',0.9)",(base+delta,ip))
            for delta,kind in honeypot:
                stamp=datetime.fromtimestamp(base+delta,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                connection.execute("INSERT INTO honeypot_events(session,src_ip,eventid,timestamp,username,password,duration) VALUES('s',?,?,?,'root','test',9)",(ip,kind,stamp))
            if redirect:
                connection.execute("INSERT INTO redirects(ip,since,released) VALUES(?,?,?)",(ip,base+redirect[0],base+redirect[1]))
        with patch.object(db,"query",side_effect=lambda sql,args=():[dict(row) for row in connection.execute(sql,args)]), \
                patch.object(profile.geo,"lookup",return_value={}), \
                patch.object(profile.ip_lists,"is_whitelisted",return_value=False), \
                patch.object(profile.ip_lists,"is_blocked",return_value=False):
            listed={r["ip"]:r for r in profile.attackers()}
            for ip,_,_,_,expected in cases:
                with self.subTest(ip=ip):
                    detail=profile.profile(ip)
                    self.assertEqual(listed[ip]["last_seen"],base+expected)
                    self.assertEqual(detail["last_seen"],listed[ip]["last_seen"])
                    self.assertEqual(detail["first_seen"],listed[ip]["first_seen"])

    def test_scan_event_retains_every_target_port(self):
        ports = [8080, 443, 22, 80, 21, 23, 110, 135]
        flows = [dict(ts=100+i, dst_port=p, risk_level="medium", attack_type="PortScan", attack_confidence=0.9)
                 for i, p in enumerate(ports)]
        with patch.object(db, "query", side_effect=lambda sql, args=(): flows if sql.startswith("SELECT ts, dst_port") else []), \
                patch.object(profile.geo, "lookup", return_value={}), \
                patch.object(profile.ip_lists, "is_whitelisted", return_value=False), \
                patch.object(profile.ip_lists, "is_blocked", return_value=False):
            result = profile.profile("192.0.2.1")
        self.assertEqual(result["timeline"][0]["ports"], sorted(ports))

    def test_session_ids_and_all_credentials_survive_interleaved_activity(self):
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.row_factory = sqlite3.Row
        connection.executescript(db.SCHEMA)
        events = [("a", "cowrie.session.connect", 1), ("b", "cowrie.session.connect", 2)]
        events += [("a", "cowrie.login.failed", i) for i in range(3, 9)]
        events += [("b", "cowrie.login.failed", 9), ("a", "cowrie.command.input", 10),
                   ("b", "cowrie.command.input", 11), ("a", "cowrie.session.closed", 12),
                   ("b", "cowrie.session.closed", 13)]
        for session, kind, second in events:
            connection.execute("INSERT INTO honeypot_events(session, src_ip, eventid, timestamp, username, password, input, duration) VALUES(?, '192.0.2.1', ?, ?, ?, 'test', 'uname -a', 10)",
                               (session, kind, f"2026-10-15T00:20:{second:02d}Z", f"user-{second}"))
        with patch.object(db, "query", side_effect=lambda sql, args=(): [dict(row) for row in connection.execute(sql, args)]), \
                patch.object(profile.geo, "lookup", return_value={}), \
                patch.object(profile.ip_lists, "is_whitelisted", return_value=False), \
                patch.object(profile.ip_lists, "is_blocked", return_value=False):
            result = profile.profile("192.0.2.1")
        self.assertEqual(result["sessions"], 2)
        self.assertEqual(result["commands"], 2)
        self.assertTrue(all(event["session_id"] in ("a", "b") for event in result["timeline"]))
        failures = [event for event in result["timeline"] if event["kind"] == "login-fail"]
        self.assertEqual([(event["session_id"], event["title"]) for event in failures], [("a", "6 failed logins"), ("b", "1 failed login")])
        for second in range(3, 9):
            self.assertIn(f"user-{second}/test", failures[0]["detail"])
        self.assertEqual([event["session_id"] for event in result["timeline"] if event["kind"] == "command"], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
