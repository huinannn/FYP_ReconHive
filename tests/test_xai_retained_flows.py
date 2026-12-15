"""XAI exposes saved attack predictions and can reach flows older than its former 50-row limit."""
import json
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from database import db
from detect.explainable_ai.routes import bp
from detect.ml_classifier import predictor


class XaiRetainedFlowTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:')
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        active = patch.object(db, '_conn', self.conn)
        active.start(); self.addCleanup(active.stop)
        self.features = {'Flow Duration': 714444.8}
        self.conn.execute('''INSERT INTO flows(id,ts,src_ip,dst_port,risk_level,confidence,
            prob_low,prob_medium,prob_high,attack_type,attack_confidence,features)
            VALUES(1,100,'192.0.2.1',22,'high',.5,.47,.03,.5,'Bot',.88,?)''', (json.dumps(self.features),))
        self.conn.executemany('''INSERT INTO flows(ts,src_ip,dst_port,risk_level,confidence,
            prob_low,prob_medium,prob_high,features) VALUES(?,'192.0.2.1',22,'low',.99,.99,.005,.005,'{}')''',
            [(200 + i,) for i in range(75)])
        self.conn.execute("INSERT INTO flows(ts,src_ip,risk_level) VALUES(100,'192.0.2.2','high')")
        self.conn.commit()
        app = Flask(__name__); app.register_blueprint(bp); self.client = app.test_client()

    def test_all_saved_flows_include_old_bot_with_separate_confidences(self):
        before = '\n'.join(self.conn.iterdump())
        with patch.object(predictor, 'explain_flow', return_value=None) as explain:
            response = self.client.get('/api/analysis/192.0.2.1')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['flow_count'], 76)
        self.assertEqual(len(data['flows']), 76)
        self.assertEqual(data['flows'][-1]['id'], 1)
        self.assertEqual(data['flows'][-1]['attack_type'], 'Bot')
        self.assertEqual(data['flows'][-1]['attack_confidence'], .88)
        self.assertEqual(data['flows'][-1]['confidence'], .5)
        self.assertEqual(data['flow']['id'], 1)
        self.assertEqual(data['worst'], 'high')
        self.assertEqual(data['flow']['attack_confidence'], .88)
        self.assertNotIn('features', data['flows'][-1], 'only the selected flow needs a full feature vector')
        self.assertIsNone(data['flows'][0]['attack_type'])
        self.assertIsNone(data['flows'][0]['attack_confidence'])
        explain.assert_called_once_with(self.features)
        self.assertEqual(before, '\n'.join(self.conn.iterdump()))

    def test_exact_selected_flow_and_ip_ownership_are_preserved(self):
        with patch.object(predictor, 'explain_flow', return_value=None):
            selected = self.client.get('/api/analysis/192.0.2.1?flow=2').get_json()
            self.assertEqual(selected['flow']['id'], 2)
            self.assertEqual(selected['flow']['risk_level'], 'low')
            self.assertEqual(self.client.get('/api/analysis/192.0.2.2?flow=1').status_code, 404)
            self.assertEqual(self.client.get('/api/analysis/192.0.2.3').status_code, 404)


if __name__ == '__main__':
    unittest.main()
