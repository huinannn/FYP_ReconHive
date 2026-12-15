import json
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from flask import Flask
from database import db, log_handler as lh
from detect.ml_classifier import predictor
from detect.explainable_ai.routes import bp as xai_bp
from respond.alerts.routes import bp as alert_bp
from respond.alerts.email_sender import _reasons


class AlertFlowTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:')
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        p = patch.object(db, '_conn', self.conn)
        p.start()
        self.addCleanup(p.stop)
        self.app = Flask(__name__)
        self.app.register_blueprint(alert_bp)
        self.app.register_blueprint(xai_bp)
        self.client = self.app.test_client()
        self.features = {'Bwd Packets/s': 2.7}
        self.result = {'risk_level': 'high', 'risk_score': 95, 'confidence': .95,
                       'probabilities': {'low': .05, 'medium': 0, 'high': .95},
                       'explanation': ['saved prediction']}
        self.flow_id = lh.log_traffic('192.0.2.1', 22, 'TCP', self.result, self.features)

    def test_new_alert_keeps_exact_flow_even_after_newer_flows(self):
        lh.log_alert('192.0.2.1', 'high', 'redirected', self.result['explanation'], flow_id=self.flow_id)
        lh.log_traffic('192.0.2.1', 80, 'TCP', self.result, {'Bwd Packets/s': 999})
        expected = [{'name': 'Bwd Packets/s', 'value': 2.7, 'high': .12}]
        with patch.object(predictor, 'top_contributions', return_value=expected) as top:
            response = self.client.get('/api/alerts/1/explanation').get_json()
        self.assertEqual(response['flow_id'], self.flow_id)
        self.assertEqual(response['features'], expected)
        top.assert_called_once_with(self.features, 'high')

    def test_legacy_requires_exact_unambiguous_record(self):
        ts = db.query_one('SELECT ts FROM flows WHERE id = ?', (self.flow_id,))['ts']
        alert = {'src_ip': '192.0.2.1', 'risk_level': 'high', 'ts': ts,
                 'explanation': self.result['explanation']}
        self.assertEqual(lh.alert_flow(alert)['id'], self.flow_id)
        self.assertIsNone(lh.alert_flow({**alert, 'ts': ts + 100}))
        db.execute('INSERT INTO flows(ts,src_ip,risk_level,explanation) VALUES(?,?,?,?)',
                   (ts, '192.0.2.1', 'high', json.dumps(self.result['explanation'])))
        self.assertIsNone(lh.alert_flow(alert))

    def test_xai_can_open_old_exact_flow_and_rejects_wrong_ip(self):
        for _ in range(51):
            lh.log_traffic('192.0.2.1', 80, 'TCP', self.result, {})
        with patch.object(predictor, 'explain_flow', return_value=None):
            response = self.client.get(f'/api/analysis/192.0.2.1?flow={self.flow_id}')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['flow']['id'], self.flow_id)
        self.assertEqual(self.client.get(f'/api/analysis/192.0.2.2?flow={self.flow_id}').status_code, 404)
        self.assertEqual(self.client.get('/api/analysis/192.0.2.1?flow=99999').status_code, 404)

    def test_email_and_alert_share_top_four_positive_contributions(self):
        features = [{'name': f'Feature {i}', 'value': i, 'high': i / 100} for i in range(-1, 7)]
        with patch.object(predictor, 'explain_flow', return_value={'features': features}):
            top = predictor.top_contributions(self.features, 'high')
            html = _reasons(self.features)
        self.assertEqual([f['name'] for f in top], ['Feature 6', 'Feature 5', 'Feature 4', 'Feature 3'])
        self.assertEqual(html.count('<tr>'), 4)
        self.assertNotIn('Feature 2:', html)

    def test_missing_saved_flow_does_not_substitute_latest(self):
        lh.log_alert('192.0.2.1', 'high', 'redirected', flow_id=99999)
        response = self.client.get('/api/alerts/1/explanation').get_json()
        self.assertIsNone(response['flow_id'])
        self.assertFalse(response['available'])


if __name__ == '__main__':
    unittest.main()


class ContainmentEmailThresholdTests(unittest.TestCase):
    """A honeypot redirect must email even when the flow score is below the alert threshold;
    the threshold only gates lower-priority alerts that are not a containment event (no `why`)."""
    def setUp(self):
        from respond.alerts import email_sender as es
        self.es = es
        self.cfg = {"enabled": True, "threshold": 70, "recipient_email": "x@y.com",
                    "sender_email": "a@b.com", "sender_name": "RH", "resend_api_key": ""}
        for target, val in (("load_settings", self.cfg), ("_mail_configured", True),
                            ("_send", {"status": "sent"})):
            p = patch.object(es, target, (lambda v: (lambda *a, **k: v))(val))
            p.start(); self.addCleanup(p.stop)
        self.low = {"risk_level": "high", "attack_type": "Brute Force", "risk_score": 67,
                    "confidence": 0.67, "explanation": "t"}

    def test_redirect_emails_even_below_threshold(self):
        out = self.es.send_alert_email("1.2.3.4", self.low, {}, "3 HIGH flows in 60 s", True)
        self.assertEqual(out["status"], "sent")        # containment (why set) overrides the threshold

    def test_failed_redirect_still_emails_below_threshold(self):
        out = self.es.send_alert_email("1.2.3.4", self.low, {}, "3 HIGH flows in 60 s", False)
        self.assertEqual(out["status"], "sent")        # even a FAILED redirect must notify the operator

    def test_non_containment_below_threshold_is_skipped(self):
        out = self.es.send_alert_email("1.2.3.4", self.low, {}, "", True)
        self.assertEqual(out["status"], "skipped")     # no `why` → threshold still applies
