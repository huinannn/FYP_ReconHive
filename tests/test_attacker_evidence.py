import json
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from flask import Flask
from database import db
from review.attacker_profile.routes import bp
from detect.http_inspection.evidence import request_snapshot
from detect.http_inspection import store


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.conn=sqlite3.connect(':memory:');self.conn.row_factory=sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        self.patch=patch.object(db,'_conn',self.conn);self.patch.start();self.addCleanup(self.patch.stop)
        app=Flask(__name__);app.register_blueprint(bp);self.client=app.test_client()

    def test_all_attack_types_and_source_scope_with_pagination(self):
        types=['Benign','PortScan','Brute Force','DoS','DDoS','Web Attack','Heartbleed','Bot','Infiltration']
        for i,kind in enumerate(types):
            db.execute("INSERT INTO flows(ts,src_ip,risk_level,attack_type,features) VALUES(?,'192.0.2.1','high',?,?)",(i,kind,json.dumps({'Flow Duration':123})))
        db.execute("INSERT INTO flows(ts,src_ip,risk_level) VALUES(99,'192.0.2.2','low')")
        data=self.client.get('/api/attacker/192.0.2.1/evidence').get_json()
        self.assertEqual(data['total'],9)
        self.assertEqual({r['attack_type'] for r in data['rows']},set(types))
        self.assertTrue(all(r['features']=={'Flow Duration':123} and not r['has_pcap'] for r in data['rows']))
        self.assertEqual(self.client.get('/api/attacker/192.0.2.1/evidence?page=2').get_json()['rows'],[])

    def test_http_evidence_persists_and_old_rows_are_explicitly_missing(self):
        snapshot=request_snapshot('/search?q=%27+OR+1%3D1+--+','GET','HTTP/1.1')
        finding=dict(request_key='one',ts=123,src_ip='192.0.2.1',src_port=1234,dst_ip='192.0.2.2',dst_port=8080,
                     method='GET',endpoint='/search',source='http_libinjection',severity='high',category='Web Attack',
                     subtype='SQL Injection',evidence=[{'parameter':'q','fingerprint':'s&1c'}],parser_version='4.0.1',request_evidence=snapshot)
        store.save(finding)
        store.save({**finding,'request_key':'old','request_evidence':None})
        rows=self.client.get('/api/attacker/192.0.2.1/evidence?kind=http').get_json()['rows']
        self.assertIsNone(rows[0]['request_evidence'])
        self.assertEqual(rows[1]['request_evidence'],snapshot)
        self.assertEqual(rows[1]['request_evidence']['parameters'][0]['value'],"' OR 1=1 -- ")
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM alerts')['n'],0)

    def test_secrets_redacted_and_bounds(self):
        result=request_snapshot('/search?q=test&access_token=hidden&password=guess','GET','HTTP/1.1')
        self.assertNotIn('hidden',json.dumps(result));self.assertNotIn('guess',json.dumps(result))
        self.assertTrue(result['modified'])
        long=request_snapshot('/search?q='+'a'*6000,'GET','HTTP/1.1')
        self.assertTrue(long['modified']);self.assertLessEqual(len(long['request_target']),4096)
        self.assertLessEqual(len(long['parameters'][0]['value']),512)

    def test_bad_arguments(self):
        for path in ['/api/attacker/no-ip/evidence','/api/attacker/192.0.2.1/evidence?kind=wrong','/api/attacker/192.0.2.1/evidence?page=x']:
            self.assertEqual(self.client.get(path).status_code,400)


if __name__=='__main__':unittest.main()
