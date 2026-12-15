"""End-to-end redirect-mitigation integration: the real RedirectRule and real redirect_ip, with only
iptables, SQLite and SMTP mocked. No production data, firewall rules or real emails are touched."""
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from database import db
from detect.live_monitor import monitor
from respond.honeypot import honeypot_redirect as hr
from respond.ip_manager import ip_lists

ADMIN, ATTACKER = '203.0.113.7', '198.51.100.66'
HIGH = {'risk_level': 'high', 'risk_score': 95, 'confidence': 1.0, 'explanation': []}
MEDIUM = {'risk_level': 'medium', 'risk_score': 50, 'confidence': 0.9, 'explanation': []}


class RedirectIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:', check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        for target, name, value in [(db, '_conn', self.conn), (monitor, '_rule', monitor.RedirectRule()),
                                    (monitor, '_last_medium_alert', {})]:
            p = patch.object(target, name, value); p.start(); self.addCleanup(p.stop)

    def alerts(self, ip):
        return [r['message'] for r in db.query('SELECT message FROM alerts WHERE src_ip=? ORDER BY id', (ip,))]

    # 1. RedirectRule fires on 3 High within 60 s, not on 3 spread over more
    def test_rule_triggers_after_three_high_in_60s(self):
        r = monitor.RedirectRule()
        self.assertIsNone(r.add(ATTACKER, 'high', 1000.0))
        self.assertIsNone(r.add(ATTACKER, 'high', 1020.0))
        self.assertTrue(r.add(ATTACKER, 'high', 1050.0))          # 3rd within 60 s → a reason string
        r2 = monitor.RedirectRule()
        r2.add(ATTACKER, 'high', 1000.0); r2.add(ATTACKER, 'high', 1100.0)
        self.assertIsNone(r2.add(ATTACKER, 'high', 1200.0))       # spread over 200 s → no burst trigger

    # 2. High → iptables success → recorded + success alert + email mitigated=True
    def test_high_success_end_to_end(self):
        with patch.object(hr, '_apply', return_value=True) as apply, patch.object(monitor, 'send_alert_email') as email:
            for _ in range(3):
                monitor._act_on(ATTACKER, HIGH)
        apply.assert_called_once_with(ATTACKER)
        self.assertTrue(hr.is_redirected(ATTACKER))               # firewall + DB agree: redirected
        self.assertTrue(any('redirected to honeypot' in m for m in self.alerts(ATTACKER)))
        self.assertIs(email.call_args[0][4], True)                # mitigated=True

    # 3. High → iptables failure → NOT recorded + failure alert + email mitigated=False
    def test_high_failure_end_to_end(self):
        with patch.object(hr, '_apply', return_value=False) as apply, patch.object(monitor, 'send_alert_email') as email:
            for _ in range(3):
                monitor._act_on(ATTACKER, HIGH)
        apply.assert_called_once_with(ATTACKER)
        self.assertFalse(hr.is_redirected(ATTACKER))              # no false redirect in the DB
        self.assertTrue(any('FAILED' in m for m in self.alerts(ATTACKER)))
        email.assert_called_once()                                # operator still emailed
        self.assertIs(email.call_args[0][4], False)               # mitigated=False

    # 4. Whitelisted management IP: never redirected, never emailed
    def test_whitelisted_never_redirected_or_emailed(self):
        ip_lists.whitelist_ip(ADMIN)
        with patch.object(hr, '_apply') as apply, patch.object(monitor, 'send_alert_email') as email:
            for _ in range(5):
                monitor._act_on(ADMIN, HIGH)
        apply.assert_not_called(); email.assert_not_called()
        self.assertFalse(hr.is_redirected(ADMIN))
        self.assertTrue(any('whitelisted' in m for m in self.alerts(ADMIN)))

    # 5. iptables succeeds but the DB write fails → roll back the rule so the two cannot disagree
    def test_db_failure_rolls_back_iptables(self):
        with patch.object(hr, '_apply', return_value=True), \
             patch.object(hr.db, 'execute', side_effect=sqlite3.OperationalError('disk I/O error')), \
             patch.object(hr, '_iptables', return_value=True) as ipt:
            self.assertFalse(hr.redirect_ip(ATTACKER))            # reported as failure, not a silent success
        ipt.assert_called_once_with('-D', ATTACKER)               # the installed rule is undone
        self.assertFalse(hr.is_redirected(ATTACKER))              # DB has no row → consistent with the firewall

    # 6. Already-active redirect: no duplicate rule, consistent state
    def test_already_active_is_consistent(self):
        db.execute("INSERT INTO redirects(ip, since, released) VALUES(?, 1, NULL)", (ATTACKER,))
        with patch.object(hr, '_apply') as apply, patch.object(monitor, 'send_alert_email') as email:
            for _ in range(3):
                monitor._act_on(ATTACKER, HIGH)
        apply.assert_not_called()                                 # guarded out before any iptables call
        email.assert_not_called()
        self.assertTrue(hr.is_redirected(ATTACKER))

    # 7. Medium recon redirect must NOT send a High email
    def test_medium_recon_redirect_sends_no_high_email(self):
        with patch.object(hr, '_apply', return_value=True) as apply, patch.object(monitor, 'send_alert_email') as email:
            for _ in range(monitor.RECON_MIN_MEDIUM):             # 20 Medium scans within the window
                monitor._act_on(ATTACKER, MEDIUM)
        apply.assert_called_once_with(ATTACKER)                   # recon redirect happened
        self.assertTrue(hr.is_redirected(ATTACKER))
        email.assert_not_called()                                 # Medium never emails


if __name__ == '__main__':
    unittest.main()
