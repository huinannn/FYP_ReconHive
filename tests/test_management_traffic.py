"""Dashboard traffic filtering, whitelist behaviour, redirect release and restart persistence."""
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from app import app
from database import db
from detect.live_monitor import feature_extractor as fx, monitor
from respond.honeypot import honeypot_redirect as hr
from respond.ip_manager import ip_lists

ADMIN, ATTACKER = '203.0.113.7', '198.51.100.66'
HIGH = {'risk_level': 'high', 'risk_score': 95, 'confidence': 1, 'explanation': []}


class ManagementTrafficTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:', check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        for target, name, value in [(db, '_conn', self.conn), (monitor, '_rule', monitor.RedirectRule()),
                                    (monitor, '_last_medium_alert', {})]:
            p = patch.object(target, name, value); p.start(); self.addCleanup(p.stop)
        fx._flows.clear(); self.addCleanup(fx._flows.clear)
        self.client = app.test_client()

    def redirect_row(self, ip):
        db.execute("INSERT INTO redirects(ip, since, released) VALUES(?, 1, NULL)", (ip,))

    # A. dashboard port 5000 is never turned into flows; SSH (22) still is
    def test_dashboard_port_is_not_captured(self):
        self.assertIn(5000, monitor.EXCLUDED_PORTS)
        monitor.process_packet(1.0, ADMIN, 51000, '10.0.0.5', 5000, 6, 300, 'S')
        monitor.process_packet(1.1, '10.0.0.5', 5000, ADMIN, 51000, 6, 900, 'SA')
        self.assertEqual(fx._flows, {})
        monitor.process_packet(2.0, ATTACKER, 52000, '10.0.0.5', 22, 6, 0, 'S')
        self.assertEqual(len(fx._flows), 1)

    # C. a whitelisted IP is still alerted on, but never redirected or emailed
    def test_whitelisted_high_alerts_but_is_not_redirected(self):
        ip_lists.whitelist_ip(ADMIN)
        with patch.object(monitor, 'redirect_ip') as redirect, patch.object(monitor, 'log_alert') as alert, \
             patch.object(monitor, 'send_alert_email') as email:
            for _ in range(5):
                monitor._act_on(ADMIN, HIGH)
        redirect.assert_not_called(); email.assert_not_called()
        self.assertEqual(alert.call_count, 1)                    # once a minute, not once per flow
        self.assertIn('whitelisted', alert.call_args[0][2])

    # a single HIGH below the redirect threshold still raises a visible alert + pop-up (no redirect / no email)
    def test_single_high_alerts_without_redirect(self):
        with patch.object(monitor, 'redirect_ip') as redirect, patch.object(monitor, 'log_alert') as alert, \
             patch.object(monitor, 'send_alert_email') as email:
            monitor._act_on(ATTACKER, HIGH)                      # one HIGH flow only
        redirect.assert_not_called(); email.assert_not_called()  # below 3-in-60s: no mitigation yet
        alert.assert_called_once()                               # but it IS surfaced to the dashboard
        self.assertEqual(alert.call_args[0][1], 'high')          # logged at HIGH severity → pops up
        self.assertIn('monitoring', alert.call_args[0][2])

    def test_attacker_is_still_redirected(self):
        with patch.object(monitor, 'redirect_ip') as redirect, patch.object(monitor, 'log_alert'), \
             patch.object(monitor, 'mark_redirected'), patch.object(monitor, 'send_alert_email'):
            for _ in range(3):
                monitor._act_on(ATTACKER, HIGH)
        redirect.assert_called_once_with(ATTACKER)

    # redirect SUCCESS: mark the flow, log a success alert, email says mitigation happened
    def test_high_redirect_success_marks_and_reports_success(self):
        with patch.object(monitor, 'redirect_ip', return_value=True), \
             patch.object(monitor, 'mark_redirected') as mark, patch.object(monitor, 'log_alert') as alert, \
             patch.object(monitor, 'send_alert_email') as email:
            for _ in range(3):
                monitor._act_on(ATTACKER, HIGH)
        mark.assert_called_once_with(ATTACKER)
        self.assertIn('redirected to honeypot', alert.call_args[0][2])
        self.assertIs(email.call_args[0][4], True)                 # mitigated=True

    # redirect FAILURE: do NOT mark, log a failure alert, still email but mitigated=False
    def test_high_redirect_failure_reports_failure_not_success(self):
        with patch.object(monitor, 'redirect_ip', return_value=False), \
             patch.object(monitor, 'mark_redirected') as mark, patch.object(monitor, 'log_alert') as alert, \
             patch.object(monitor, 'send_alert_email') as email:
            for _ in range(3):
                monitor._act_on(ATTACKER, HIGH)
        mark.assert_not_called()                                   # never falsely marked redirected
        self.assertIn('FAILED', alert.call_args[0][2])
        email.assert_called_once()                                 # High still alerts the operator
        self.assertIs(email.call_args[0][4], False)                # mitigated=False

    # honeypot_redirect: record a redirect ONLY when the iptables rule is really installed
    def test_redirect_ip_records_only_on_iptables_success(self):
        with patch.object(hr, '_apply', return_value=True):
            self.assertTrue(hr.redirect_ip(ATTACKER))
        self.assertTrue(hr.is_redirected(ATTACKER))
        with patch.object(hr, '_apply', return_value=False):       # iptables failed
            self.assertFalse(hr.redirect_ip('198.51.100.200'))
        self.assertFalse(hr.is_redirected('198.51.100.200'))       # not recorded → not falsely "redirected"

    def test_redirect_ip_noop_when_already_active(self):
        self.redirect_row(ATTACKER)
        with patch.object(hr, '_apply') as apply:
            self.assertFalse(hr.redirect_ip(ATTACKER))             # already redirected
        apply.assert_not_called()                                  # no duplicate rule installed

    # B. release: success only when the iptables rule is really gone
    def test_release_succeeds_when_rule_removed(self):
        self.redirect_row(ATTACKER)
        with patch.object(hr, '_rule_present', side_effect=[True, False, False]), patch.object(hr, '_iptables') as ipt:
            self.assertTrue(hr.remove_redirect(ATTACKER))
        ipt.assert_called_with('-D', ATTACKER)
        self.assertFalse(hr.is_redirected(ATTACKER))

    def test_release_fails_honestly_when_rule_stays(self):
        self.redirect_row(ATTACKER)
        with patch.object(hr, '_rule_present', return_value=True), patch.object(hr, '_iptables'):
            self.assertFalse(hr.remove_redirect(ATTACKER))
        self.assertTrue(hr.is_redirected(ATTACKER))              # not reported as released
        with patch.object(hr, '_rule_present', return_value=True), patch.object(hr, '_iptables'):
            r = self.client.post(f'/api/unblock/{ATTACKER}', json={})
        self.assertEqual(r.status_code, 500)

    def test_whitelisting_releases_existing_redirect(self):
        self.redirect_row(ADMIN)
        with patch.object(hr, '_rule_present', side_effect=[True, False, False]), patch.object(hr, '_iptables'):
            r = self.client.post('/api/ip-manager/whitelist', json={'ip': ADMIN})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(ip_lists.is_whitelisted(ADMIN))
        self.assertFalse(hr.is_redirected(ADMIN))

    # restart: released or whitelisted IPs are not put back into Cowrie
    def test_restart_does_not_restore_released_or_whitelisted(self):
        self.redirect_row(ATTACKER); self.redirect_row(ADMIN)
        ip_lists.whitelist_ip(ADMIN)
        with patch.object(hr, '_apply') as apply, patch.object(hr, '_rule_present', return_value=False):
            hr.restore_rules()
        apply.assert_called_once_with(ATTACKER)                  # the attacker's rule comes back
        self.assertFalse(hr.is_redirected(ADMIN))                # the trusted IP is released instead


if __name__ == '__main__':
    unittest.main()
