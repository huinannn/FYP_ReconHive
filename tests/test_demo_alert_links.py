"""Demo regeneration must preserve real rows and exact triggering-flow links."""
import json
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import pandas as pd
from database import db, demo_data
from detect.ml_classifier import predictor


class DemoLinkTests(unittest.TestCase):
    def test_generated_alerts_link_exact_predictions_and_preserve_real_flow(self):
        with sqlite3.connect(':memory:') as conn:
            conn.row_factory = sqlite3.Row
            conn.executescript(db.SCHEMA)
            conn.execute("INSERT INTO flows(ts,src_ip,risk_level) VALUES(1,'192.0.2.123','low')")
            feats = {name: .123456789 for name in demo_data.FEATURES}
            sample = pd.DataFrame([{**feats, 'Label': 'test'}])
            result = {'risk_level':'medium','risk_score':50,'confidence':.9,
                      'probabilities':{'low':.05,'medium':.9,'high':.05},
                      'explanation':['model reason'],'attack_type':'PortScan','attack_confidence':.88}
            with patch.object(demo_data,'PROFILES',{'198.51.100.1':('test',2,22)}), \
                    patch.object(predictor,'predict',return_value=result), \
                    patch.object(demo_data,'add_honeypot_sessions',return_value=0):
                demo_data._populate(sample,conn)
            alerts = conn.execute('SELECT * FROM alerts').fetchall()
            self.assertTrue(alerts)
            for alert in alerts:
                flow = conn.execute('SELECT * FROM flows WHERE id=?',(alert['flow_id'],)).fetchone()
                self.assertEqual((flow['src_ip'],flow['ts'],flow['risk_level'],flow['explanation']),
                                 (alert['src_ip'],alert['ts'],alert['risk_level'],alert['explanation']))
                self.assertEqual(flow['attack_type'],'PortScan')
                self.assertEqual(json.loads(flow['features']),feats)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM flows WHERE src_ip='192.0.2.123'").fetchone()[0],1)


if __name__ == '__main__':
    unittest.main()
