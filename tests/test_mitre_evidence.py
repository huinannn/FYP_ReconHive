import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from review.mitre_attack import mitre_map


class MitreEvidenceTests(unittest.TestCase):
    def test_every_mapping_has_a_short_description(self):
        for tid in mitre_map.TECHNIQUES:
            self.assertTrue(mitre_map.info(tid)["description"], tid)

    def test_cron_queries_do_not_claim_persistence(self):
        for cmd in ["crontab -l", "sudo crontab -u root -l", "cat /etc/crontab", "ls /etc/cron.d", "crontab --help", "crontab -r"]:
            self.assertNotIn("T1053.003", mitre_map.for_command(cmd), cmd)
        for cmd in ["crontab -e", "crontab /tmp/jobs", "crontab -u root /tmp/jobs", "echo '* * * * * /tmp/x' | crontab -", "echo job >> /etc/crontab", "tee /etc/cron.d/job"]:
            self.assertIn("T1053.003", mitre_map.for_command(cmd), cmd)

    def test_permissions_require_a_change_and_target(self):
        for cmd in ["chmod", "chmod --help", "chmod +x", "echo chmod", "chown --version", "chattr"]:
            self.assertNotIn("T1222.002", mitre_map.for_command(cmd), cmd)
        for cmd in ["chmod +x .x", "sudo chmod 755 /tmp/x", "chmod -R u+rw /tmp", "chown root:root /tmp/x", "chattr +i /tmp/x"]:
            self.assertIn("T1222.002", mitre_map.for_command(cmd), cmd)

    def test_port_scan_uses_attack_type_not_just_risk(self):
        direct = mitre_map.for_flow("medium", 80, "PortScan")
        self.assertEqual(direct[0], "T1595")
        self.assertFalse(direct[2])
        self.assertTrue(mitre_map.for_flow("medium", 80, None)[2])
        self.assertIsNone(mitre_map.for_flow("low", 80, "PortScan"))

    def test_cowrie_login_is_only_a_tentative_valid_accounts_mapping(self):
        events = [dict(src_ip="192.0.2.1", eventid="cowrie.login.success", timestamp="2026-10-15T00:20:50Z", input=None)]
        with patch.object(mitre_map.db, "query", side_effect=lambda sql: events if "FROM honeypot_events" in sql else []):
            observed, _, _ = mitre_map.observed()
        self.assertEqual(observed[0]["id"], "T1078")
        self.assertEqual(observed[0]["estimated"], 1)
        self.assertIn("real account validity is unverified", observed[0]["evidence"][0])

    def test_all_distinct_evidence_returned_with_repeated_events_counted(self):
        commands = ["uname -a", "uname -r", "lscpu", "hostname", "free -m", "uptime", "df -h"]
        events = [dict(src_ip="192.0.2.1", eventid="cowrie.command.input",
                       timestamp="2026-10-15T00:20:50Z", input=command)
                  for command in commands + [commands[0]]]
        with patch.object(mitre_map.db, "query", side_effect=lambda sql: events if "FROM honeypot_events" in sql else []):
            observed, unmapped, coverage = mitre_map.observed()
        technique = next(t for t in observed if t["id"] == "T1082")
        self.assertEqual(technique["events"], 8)
        self.assertEqual(len(technique["evidence"]), 7)
        self.assertEqual(set(technique["evidence"]), {f"$ {command}" for command in commands})
        self.assertEqual(unmapped, [])
        self.assertEqual(coverage["commands"], {"total": 8, "mapped": 8})


if __name__ == "__main__":
    unittest.main()
