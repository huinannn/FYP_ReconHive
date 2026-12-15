"""Block IP must really drop traffic: a block is recorded only when its iptables DROP rule is in place,
removed only when the rule is gone, re-applied at startup, and lifted on expiry. Unsafe targets
(your own IP, loopback / link-local, whitelisted IPs) are refused."""
import sqlite3
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from flask import Flask
from database import db
from respond.ip_manager import firewall, ip_lists, routes

ATTACKER = "203.0.113.7"


class BlockFirewallTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:", check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(db.SCHEMA)
        self.addCleanup(self.connection.close)
        fakes = {"query": lambda sql, args=(): [dict(r) for r in self.connection.execute(sql, args)],
                 "query_one": lambda sql, args=(): (lambda r: dict(r) if r else None)(self.connection.execute(sql, args).fetchone()),
                 "execute": lambda sql, args=(): self.connection.execute(sql, args)}
        for name, fake in fakes.items():
            p = patch.object(db, name, side_effect=fake); p.start(); self.addCleanup(p.stop)
        self.rules = set()   # the fake firewall
        for name, fake in (("drop", lambda ip: self.rules.add(ip) or True),
                           ("allow", lambda ip: self.rules.discard(ip) or True)):
            p = patch.object(firewall, name, side_effect=fake); p.start(); self.addCleanup(p.stop)
        app = Flask(__name__); app.register_blueprint(routes.bp)
        self.client = app.test_client()

    def post(self, action, ip, remote="198.51.100.1", **extra):
        return self.client.post(f"/api/ip-manager/{action}", json={"ip": ip, **extra},
                                environ_base={"REMOTE_ADDR": remote})

    def test_block_adds_the_drop_rule_and_unblock_removes_it(self):
        self.assertEqual(self.post("block", ATTACKER, hours=2).status_code, 200)
        self.assertIn(ATTACKER, self.rules)
        self.assertTrue(ip_lists.is_blocked(ATTACKER))
        self.assertEqual(self.post("unblock", ATTACKER).status_code, 200)
        self.assertNotIn(ATTACKER, self.rules)
        self.assertFalse(ip_lists.is_blocked(ATTACKER))

    def test_block_is_not_recorded_when_the_firewall_fails(self):
        with patch.object(firewall, "drop", return_value=False):
            response = self.post("block", ATTACKER)
        self.assertEqual(response.status_code, 500)
        self.assertIn("not blocked", response.get_json()["error"])
        self.assertFalse(ip_lists.is_blocked(ATTACKER))

    def test_unblock_keeps_the_record_when_the_rule_cannot_be_removed(self):
        self.post("block", ATTACKER)
        with patch.object(firewall, "allow", return_value=False):
            self.assertEqual(self.post("unblock", ATTACKER).status_code, 500)
        self.assertTrue(ip_lists.is_blocked(ATTACKER))

    def test_unsafe_targets_are_refused(self):
        ip_lists.whitelist_ip("192.0.2.50", "admin")
        for ip, remote in (("198.51.100.9", "198.51.100.9"),   # your own IP
                           ("127.0.0.1", "198.51.100.1"), ("169.254.169.254", "198.51.100.1"),
                           ("192.0.2.50", "198.51.100.1")):   # whitelisted
            with self.subTest(ip=ip):
                self.assertEqual(self.post("block", ip, remote=remote).status_code, 400)
        self.assertEqual(self.rules, set())
        self.assertEqual(self.post("block", ATTACKER, hours="abc").status_code, 400)

    def test_whitelisting_a_blocked_ip_lifts_the_block(self):
        self.post("block", ATTACKER)
        self.assertEqual(self.post("whitelist", ATTACKER).status_code, 200)
        self.assertNotIn(ATTACKER, self.rules)
        self.assertFalse(ip_lists.is_blocked(ATTACKER))

    def test_ip_added_by_hand_stays_as_normal_after_it_leaves_a_list(self):
        with patch.object(routes.pf, "attackers", return_value=[]):   # never seen in traffic
            for add, remove in (("whitelist", "unwhitelist"), ("block", "unblock")):
                with self.subTest(add=add):
                    self.post(add, ATTACKER); self.post(remove, ATTACKER)
                    rows = self.client.get("/api/ip-manager").get_json()["ips"]
                    self.assertEqual([(r["ip"], r["status"]) for r in rows], [(ATTACKER, "normal")])

    def test_expired_blocks_are_lifted_and_active_ones_restored(self):
        ip_lists.block_ip("203.0.113.8", "old", 1)
        ip_lists.block_ip(ATTACKER, "forever", 0)
        self.connection.execute("UPDATE ip_lists SET expires = ? WHERE ip = '203.0.113.8'", (time.time() - 1,))
        self.rules.clear()   # simulate a reboot: iptables is empty
        ip_lists.restore_blocks()
        self.assertEqual(self.rules, {ATTACKER})
        self.assertFalse(ip_lists.is_blocked("203.0.113.8"))


class FirewallCommandTests(unittest.TestCase):
    def test_rule_is_built_without_a_shell_for_ipv4_and_ipv6(self):
        self.assertEqual(firewall._cmd("-I", ATTACKER), ["iptables", "-I", "INPUT", "-s", ATTACKER, "-j", "DROP"])
        self.assertEqual(firewall._cmd("-C", "2001:db8::1")[0], "ip6tables")
        with self.assertRaises(ValueError):
            firewall._cmd("-I", "1.2.3.4; rm -rf /")


if __name__ == "__main__":
    unittest.main()
