"""Automatic email policy with isolated SQLite and mocked delivery/firewall."""
import sqlite3
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from database import db
from respond.alerts import email_sender as es
from detect.live_monitor import monitor


class EmailPolicyTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:', check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        self.cfg = {**es.DEFAULT_SETTINGS, 'enabled': True, 'recipient_email': 'test@example.com'}
        for target, name, value in [(db, '_conn', self.conn)]:
            p = patch.object(target, name, value); p.start(); self.addCleanup(p.stop)
        for name, value in [('load_settings', self.cfg), ('_mail_configured', True),
                            ('_reasons', ''), ('_send', {'status': 'sent'})]:
            p = patch.object(es, name, return_value=value)
            mock = p.start(); self.addCleanup(p.stop)
            if name == '_send': self.delivery = mock
        p = patch('review.attack_map.geo_lookup.lookup', return_value={})
        p.start(); self.addCleanup(p.stop)

    def send(self, score=70, flow_id=1, ip='192.0.2.1', level='high', kind='high_risk', mitigated=True):
        return es.send_alert_email(ip, {'risk_level': level, 'risk_score': score, 'confidence': .67,
                                   'attack_type': 'Brute Force'}, {},
                                   '3 HIGH flows in 60 s' if kind == 'containment' else '', mitigated,
                                   flow_id=flow_id, event_type=kind)

    def test_boundary_scores_69_70_71(self):
        for score, expected in [(69, 'skipped'), (70, 'sent'), (71, 'sent')]:
            with self.subTest(score=score):
                self.assertEqual(self.send(score, score, f'192.0.2.{score}')['status'], expected)
        self.assertEqual(self.delivery.call_count, 2)

    def test_configured_threshold_instead_of_fixed_70(self):
        self.cfg['threshold'] = 80
        self.assertEqual(self.send(79)['status'], 'skipped')
        self.assertEqual(self.send(80)['status'], 'sent')

    def test_disabled_and_unconfigured_both_types(self):
        self.cfg['enabled'] = False
        for kind in ('high_risk', 'containment'):
            self.assertEqual(self.send(kind=kind)['status'], 'disabled')
        self.cfg['enabled'] = True
        with patch.object(es, '_mail_configured', return_value=False):
            for kind in ('high_risk', 'containment'):
                self.assertEqual(self.send(kind=kind)['status'], 'disabled')
        self.cfg['recipient_email'] = ''
        self.assertEqual(self.send()['status'], 'disabled')
        self.delivery.assert_not_called()

    def test_non_high_never_gets_standard_email(self):
        for level in ('low', 'medium'):
            self.assertEqual(self.send(100, level=level)['status'], 'skipped')
        self.delivery.assert_not_called()

    def test_standard_does_not_claim_redirection(self):
        self.send()
        args = self.delivery.call_args.args
        self.assertEqual(args[3], 'high_risk')
        self.assertNotIn('It was redirected', args[2])
        self.assertIn('Flow ID', args[2])

    def test_duplicate_is_persistent_not_a_module_cache(self):
        self.assertEqual(self.send()['status'], 'sent')
        self.assertEqual(db.query_one('SELECT status FROM email_events')['status'], 'sent')
        with patch.object(es.time, 'time', return_value=9999999999):
            self.assertEqual(self.send()['status'], 'duplicate')
        self.delivery.assert_called_once()

    def test_throttle_and_expiry_per_ip(self):
        with patch.object(es.time, 'time', return_value=1000):
            self.assertEqual(self.send()['status'], 'sent')
        with patch.object(es.time, 'time', return_value=1299):
            self.assertEqual(self.send(flow_id=2)['status'], 'throttled')
            self.assertEqual(self.send(flow_id=3, ip='192.0.2.2')['status'], 'sent')
        with patch.object(es.time, 'time', return_value=1300):
            self.assertEqual(self.send(flow_id=4)['status'], 'sent')
            self.assertEqual(self.send(flow_id=2)['status'], 'duplicate')

    def test_containment_bypasses_threshold_and_standard_cooldown(self):
        self.send(flow_id=1)
        self.assertEqual(self.send(67, 2, kind='containment')['status'], 'sent')
        self.assertEqual(self.delivery.call_args.args[3], 'containment')
        self.assertIn('Containment successful', self.delivery.call_args.args[1])
        self.assertEqual(self.send(67, 2, kind='containment')['status'], 'duplicate')
        self.assertEqual(self.send(71, 2)['status'], 'duplicate')

    def test_failed_containment_and_one_minute_throttle(self):
        with patch.object(es.time, 'time', return_value=1000):
            self.assertEqual(self.send(67, 1, kind='containment', mitigated=False)['status'], 'sent')
            self.assertIn('Containment FAILED', self.delivery.call_args.args[1])
        with patch.object(es.time, 'time', return_value=1059):
            self.assertEqual(self.send(67, 2, kind='containment')['status'], 'throttled')
        with patch.object(es.time, 'time', return_value=1060):
            self.assertEqual(self.send(67, 3, kind='containment')['status'], 'sent')

    def test_ambiguous_provider_failure_not_retried(self):
        self.delivery.return_value = {'status': 'error'}
        self.assertEqual(self.send()['status'], 'error')
        self.assertEqual(self.send()['status'], 'duplicate')
        self.delivery.assert_called_once()

    def test_atomic_concurrent_claims(self):
        def claim(_):
            return db.claim_email_event(1, '192.0.2.1', 'high_risk', 1000, 300, 70, 70, '')
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(claim, range(16)))
        self.assertEqual(results.count('pending'), 1)
        self.assertEqual(results.count('duplicate'), 15)

    def test_monitor_selects_one_type_after_response(self):
        class ImmediateThread:
            def __init__(self, target, args, kwargs, **unused):
                self.call = lambda: target(*args, **kwargs)
            def start(self): self.call()
        result = {'risk_level': 'high', 'risk_score': 71}
        with patch.object(monitor.threading, 'Thread', ImmediateThread), \
             patch.object(monitor, 'send_alert_email') as send, \
             patch.object(monitor, '_respond_to_flow', return_value=None) as response, \
             patch.object(monitor.config, 'DETECTION_ONLY', False), \
             patch.object(monitor, 'is_whitelisted', return_value=False):
            monitor._act_on('192.0.2.1', result, {}, 1)
            self.assertEqual(send.call_args.kwargs['event_type'], 'high_risk')
            response.return_value = ('3 HIGH flows in 60 s', True)
            monitor._act_on('192.0.2.1', result, {}, 2)
            self.assertEqual(send.call_args.kwargs['event_type'], 'containment')
            self.assertEqual(send.call_count, 2)

    def test_real_monitor_burst_keeps_67_high_containment(self):
        class ImmediateThread:
            def __init__(self, target, args, kwargs, **unused):
                self.call = lambda: target(*args, **kwargs)
            def start(self): self.call()
        result = {'risk_level': 'high', 'risk_score': 67, 'confidence': .667, 'explanation': []}
        with patch.object(monitor.threading, 'Thread', ImmediateThread), \
             patch.object(monitor, '_rule', monitor.RedirectRule()), \
             patch.object(monitor, '_last_medium_alert', {}), \
             patch.object(monitor.config, 'DETECTION_ONLY', False), \
             patch.object(monitor, 'is_whitelisted', return_value=False), \
             patch.object(monitor, 'is_redirected', return_value=False), \
             patch.object(monitor, 'redirect_ip', return_value=True) as redirect, \
             patch.object(monitor, 'mark_redirected'), patch.object(monitor, 'log_alert'):
            for flow_id in (1, 2, 3):
                monitor._act_on('192.0.2.1', result, {}, flow_id)
        redirect.assert_called_once_with('192.0.2.1')
        self.delivery.assert_called_once()
        self.assertEqual(self.delivery.call_args.args[3], 'containment')
        self.assertEqual(db.query_one('SELECT flow_id FROM email_events')['flow_id'], 3)

    def test_real_monitor_standard_then_containment_without_duplicate_flow(self):
        class ImmediateThread:
            def __init__(self, target, args, kwargs, **unused):
                self.call = lambda: target(*args, **kwargs)
            def start(self): self.call()
        result = {'risk_level': 'high', 'risk_score': 71, 'confidence': .71, 'explanation': []}
        with patch.object(monitor.threading, 'Thread', ImmediateThread), \
             patch.object(monitor, '_rule', monitor.RedirectRule()), \
             patch.object(monitor, '_last_medium_alert', {}), \
             patch.object(monitor.config, 'DETECTION_ONLY', False), \
             patch.object(monitor, 'is_whitelisted', return_value=False), \
             patch.object(monitor, 'is_redirected', return_value=False), \
             patch.object(monitor, 'redirect_ip', return_value=True), \
             patch.object(monitor, 'mark_redirected'), patch.object(monitor, 'log_alert'):
            for flow_id in (1, 2, 3):
                monitor._act_on('192.0.2.1', result, {}, flow_id)
        self.assertEqual([c.args[3] for c in self.delivery.call_args_list], ['high_risk', 'containment'])
        self.assertEqual([r['status'] for r in db.query('SELECT status FROM email_events ORDER BY flow_id')],
                         ['sent', 'throttled', 'sent'])


if __name__ == '__main__':
    unittest.main()
