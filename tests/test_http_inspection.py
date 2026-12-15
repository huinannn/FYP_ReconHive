"""HTTP capture/store integration; isolated SQLite, no firewall/email actions."""
import json
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from scapy.all import IP,TCP,Raw
from flask import Flask
from database import db,log_handler
from detect.http_inspection.stream import HTTPStreams
from detect.http_inspection.detector import SQLDetector
from detect.http_inspection.build_native import build
from detect.http_inspection import runtime,store
from detect.live_monitor import monitor,feature_extractor as fx,packet_store
from respond.alerts.routes import bp
from review.reports.routes import bp as report_bp

SRC,DST='192.0.2.10','192.0.2.20'
URI='/search?q=%27+UNION+SELECT+body+FROM+records+--+'
REQUEST=f'GET {URI} HTTP/1.1\r\nHost: fixture\r\n\r\n'.encode()


def packet(seq,body=b'',flags='PA',sport=45000,dport=8080):
    p=IP(src=SRC,dst=DST)/TCP(sport=sport,dport=dport,seq=seq,flags=flags)
    if body:p/=Raw(body)
    return bytes(p)


class StreamsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):build()

    def setUp(self):
        self.saved=[];self.stream=HTTPStreams(SQLDetector(),self.saved.append)
        self.feed(100,b'',flags='S',ts=1000)

    def feed(self,seq,body=b'',flags='PA',ts=1000.01,sport=45000,dport=8080):
        self.stream.feed(ts,SRC,sport,DST,dport,6,packet(seq,body,flags,sport,dport))

    def test_reordering_and_retransmission_emit_one_finding_with_request_evidence(self):
        split=len(REQUEST)//2
        self.feed(101+split,REQUEST[split:])
        self.feed(101,REQUEST[:split])
        self.feed(101,REQUEST)
        self.assertEqual(len(self.saved),1)
        f=self.saved[0]
        self.assertEqual((f['severity'],f['category'],f['subtype']),('high','Web Attack','SQL Injection'))
        self.assertEqual(f['endpoint'],'/search')
        self.assertIn('UNION',f['request_evidence']['request_line'])
        self.assertEqual(f['request_evidence']['parameters'][0]['name'],'q')
        self.assertNotIn('confidence',f)

    def test_benign_requests_with_quotes_or_sql_words(self):
        for value in ('public','O%27Reilly','select+a+holiday','union+membership'):
            self.stream=HTTPStreams(SQLDetector(),self.saved.append)
            self.feed(100,flags='S')
            self.feed(101,f'GET /search?q={value} HTTP/1.1\r\nHost: fixture\r\n\r\n'.encode())
        self.assertEqual(self.saved,[])

    def test_pipelined_requests_are_distinct_but_retransmissions_are_not(self):
        self.feed(101,REQUEST+REQUEST)
        self.feed(101,REQUEST+REQUEST)
        self.assertEqual(len(self.saved),2)
        self.assertNotEqual(self.saved[0]['request_key'],self.saved[1]['request_key'])

    def test_gap_is_not_inspected_and_conflicting_retransmission_stops(self):
        self.feed(105,REQUEST[4:])
        self.assertFalse(self.saved)
        self.feed(105,b'XXXX')
        self.feed(101,REQUEST[:4])
        self.assertFalse(self.saved)
        self.assertGreater(self.stream.snapshot()['unsupported'],0)

    def test_http_body_does_not_become_another_request(self):
        body=REQUEST
        self.feed(101,f'POST /submit HTTP/1.1\r\nHost: fixture\r\nContent-Length: {len(body)}\r\n\r\n'.encode()+body)
        self.assertEqual(self.saved,[])

    def test_ambiguous_framing_is_not_inspected(self):
        self.feed(101,f'GET {URI} HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n'.encode())
        self.assertEqual(self.saved,[])
        self.assertEqual(self.stream.snapshot()['unsupported'],1)

    def test_memory_limits_expiry_and_tls(self):
        self.stream=HTTPStreams(SQLDetector(),self.saved.append,max_connections=2,max_header=128)
        for port in (45000,45001,45002):self.feed(100,flags='S',sport=port)
        self.feed(101,b'x'*129,sport=45002)
        snapshot=self.stream.snapshot()
        self.assertEqual(snapshot['active_connections'],2)
        self.assertEqual(snapshot['evicted'],1)
        self.assertLessEqual(snapshot['buffer_bytes'],512)
        self.stream.expire(1010)
        self.assertEqual(self.stream.snapshot()['active_connections'],0)
        self.feed(100,flags='S',dport=443)
        self.feed(101,b'\x16\x03\x03encrypted',dport=443)
        self.assertEqual(self.saved,[])

    def test_tcp_sequence_wrap(self):
        self.stream=HTTPStreams(SQLDetector(),self.saved.append)
        self.feed(0xfffffff0,flags='S')
        self.feed(0xfffffff1,REQUEST[:20])
        self.feed((0xfffffff1+20)&0xffffffff,REQUEST[20:])
        self.assertEqual(len(self.saved),1)


class HTTPIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):build()

    def setUp(self):
        self.conn=sqlite3.connect(':memory:');self.conn.row_factory=sqlite3.Row
        self.conn.executescript(db.SCHEMA);self.addCleanup(self.conn.close)
        for target,name,value in ((db,'_conn',self.conn),(runtime,'_engine',None),
                (runtime,'_initialised',False),(runtime,'_failure',None),
                (monitor.config,'HTTP_INSPECTION_ENABLED',True),
                (packet_store,'PCAP_ENABLED',False),(monitor,'_local_ips',set())):
            patcher=patch.object(target,name,value);patcher.start();self.addCleanup(patcher.stop)
        fx._flows.clear();self.addCleanup(fx._flows.clear)
        app=Flask(__name__);app.register_blueprint(bp);app.register_blueprint(report_bp);self.client=app.test_client()
        self.result={'risk_level':'low','risk_score':8,'confidence':.9,
                     'probabilities':{'low':.9,'medium':.05,'high':.05},'explanation':[],
                     'attack_type':None,'attack_confidence':None}

    def send(self,raw,ts):
        p=IP(raw);t=p[TCP]
        monitor.process_packet(ts,p.src,t.sport,p.dst,t.dport,6,len(t.payload),str(t.flags),packet_bytes=raw)

    def session(self):
        self.send(packet(100,flags='S'),1000)
        self.send(packet(101,REQUEST),1000.01)
        self.send(packet(101+len(REQUEST),flags='R'),1000.02)

    def test_high_http_finding_preserves_low_ml_and_never_sends_actions(self):
        with patch.object(monitor,'predict',return_value=self.result), \
             patch.object(monitor,'redirect_ip') as redirect,patch.object(monitor,'send_alert_email') as email:
            self.session()
        flow=db.query_one('SELECT * FROM flows')
        self.assertEqual((flow['risk_level'],flow['risk_score'],flow['confidence']),('low',8,.9))
        f=self.client.get('/api/http-findings').get_json()['rows'][0]
        self.assertEqual(f['severity'],'high');self.assertEqual(f['ml_risk'],'low')
        self.assertEqual(f['ml_score'],8);self.assertEqual(f['flow_id'],flow['id'])
        self.assertFalse(f['ml_prediction_modified'])
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM alerts')['n'],0)
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM notifications')['n'],0)
        redirect.assert_not_called();email.assert_not_called()

    def test_finding_persists_even_when_ml_prediction_fails(self):
        with patch.object(monitor,'predict',side_effect=RuntimeError('model unavailable')):
            self.session()
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM http_findings')['n'],1)
        self.assertIsNone(db.query_one('SELECT flow_id FROM http_findings')['flow_id'])

    def test_library_failure_does_not_break_ml(self):
        with patch.object(runtime,'SQLDetector',side_effect=OSError('unavailable')), \
             patch.object(monitor,'predict',return_value=self.result):
            self.session()
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM flows')['n'],1)
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM http_findings')['n'],0)
        self.assertEqual(self.client.get('/api/http-inspection/status').get_json()['state'],'unavailable')

    def test_disabled_and_excluded_ports_do_not_emit_findings(self):
        with patch.object(monitor.config,'HTTP_INSPECTION_ENABLED',False),patch.object(monitor,'predict',return_value=self.result):
            self.session()
        self.assertEqual(db.query_one('SELECT COUNT(*) n FROM http_findings')['n'],0)
        self.send(packet(100,flags='S',dport=5000),2000)
        self.send(packet(101,REQUEST,dport=5000),2000.01)
        self.assertEqual(len(fx._flows),0)

    def test_store_deduplication_filters_and_api_validation(self):
        with patch.object(monitor,'predict',return_value=self.result):self.session()
        f=db.query_one('SELECT * FROM http_findings');f['evidence']=json.loads(f['evidence'])
        self.assertFalse(store.save(f))
        self.assertEqual(self.client.get('/api/http-findings?src_ip=192.0.2.99').get_json()['total'],0)
        self.assertEqual(self.client.get('/api/http-findings?limit=bad').status_code,400)
        status=self.client.get('/api/http-inspection/status').get_json()
        self.assertEqual(status['state'],'ready');self.assertFalse(status['automatic_actions'])

    def test_reports_keep_http_severity_separate_from_ml_risk(self):
        with patch.object(monitor,'predict',return_value=self.result):self.session()
        data=self.client.get('/api/report/preview?type=http&start=999&end=1001').get_json()
        self.assertEqual(data['total'],1)
        row=dict(zip(data['columns'],data['rows'][0]))
        self.assertEqual(row['Severity'],'HIGH')
        self.assertEqual(row['ML risk'],'LOW');self.assertEqual(row['ML score'],8)
        response=self.client.get('/api/report/download?type=http&format=html&start=999&end=1001')
        self.assertEqual(response.status_code,200)
        self.assertIn(b'not the ML risk score',response.data)
        self.assertIn(b'libinjection',response.data)
        self.assertEqual(self.client.get('/api/report/preview?type=http&start=1001&end=1002').get_json()['total'],0)


if __name__=='__main__':unittest.main()
