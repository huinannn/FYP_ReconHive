"""Explicit real-capture integration check, isolated DB and no outward actions.

Run from project root; writes only the NEW --out directory. Does not start sniffing.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import pickle
import sqlite3
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from scapy.all import PcapReader,IP,TCP,Ether
from flask import Flask
from database import db
from detect.http_inspection import runtime
from detect.http_inspection.build_native import build
from detect.live_monitor import monitor,feature_extractor as fx,packet_store
from detect.ml_classifier import predictor
from respond.alerts.routes import bp
from review.reports.routes import bp as report_bp


def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collection',type=Path,default=ROOT/'models/experiments/http_pressure_20261116/collection')
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args();out=args.out.resolve()
    if not out.is_relative_to(ROOT/'models/evaluations'):raise ValueError('Output must be a new evaluation directory')
    out.mkdir(parents=True,exist_ok=False)
    build()
    files={n:ROOT/'src/detect/ml_classifier/models'/(n+'.pkl') for n in ('classifier','scaler','attack_classifier')}
    protected={n:sha(path) for n,path in files.items()}
    loaded={}
    for name,path in files.items():
        with path.open('rb') as handle:loaded[name]=pickle.load(handle)
        if hasattr(loaded[name],'n_jobs'):loaded[name].n_jobs=1
    conn=sqlite3.connect(out/'replay_validation.db');conn.row_factory=sqlite3.Row
    conn.executescript(db.SCHEMA)
    app=Flask(__name__);app.register_blueprint(bp);app.register_blueprint(report_bp)
    capture=args.collection/'traffic.pcapng'
    evidence=[json.loads(line) for line in (args.collection/'http_events.jsonl').read_text().splitlines()]
    positive={(e['client_ip'],e['client_port']) for e in evidence if e['private_synthetic_record_returned']}
    try:
        with ExitStack() as stack:
            for target,name,value in ((db,'_conn',conn),(runtime,'_engine',None),(runtime,'_initialised',False),
                    (runtime,'_failure',None),(monitor.config,'HTTP_INSPECTION_ENABLED',True),
                    (packet_store,'PCAP_ENABLED',False),(monitor,'_local_ips',{'192.168.136.141'}),
                    (predictor,'_model',loaded['classifier']),(predictor,'_scaler',loaded['scaler']),
                    (predictor,'_attack',loaded['attack_classifier'])):
                stack.enter_context(patch.object(target,name,value))
            actions=stack.enter_context(patch.object(monitor,'_act_on'))
            redirect=stack.enter_context(patch.object(monitor,'redirect_ip'))
            mail=stack.enter_context(patch.object(monitor,'send_alert_email'))
            fx._flows.clear();last=0.;packets=0
            with PcapReader(str(capture)) as reader:
                for packet in reader:
                    if IP not in packet or TCP not in packet:continue
                    ip,tcp=packet[IP],packet[TCP];ts=float(packet.time);last=max(last,ts);packets+=1
                    for done in fx.expire(ts):monitor._classify(done)
                    frame_len=len(packet) if Ether in packet else len(ip)+14
                    length=fx.cic_payload_len(frame_len,ip.ihl*4,tcp.dataofs*4)
                    monitor.process_packet(ts,ip.src,tcp.sport,ip.dst,tcp.dport,6,length,str(tcp.flags),packet_bytes=bytes(ip))
            for done in fx.expire(last+fx.IDLE_TIMEOUT+1):monitor._classify(done)
            response=app.test_client().get('/api/http-findings?limit=500')
            assert response.status_code==200
            findings=response.get_json()
            actual={(r['src_ip'],r['src_port']) for r in findings['rows']}
            assert actual==positive,(len(actual),len(positive))
            assert findings['total']==60
            assert all(r['flow_id'] is not None for r in findings['rows'])
            assert all(r['severity']=='high' and not r['ml_prediction_modified'] for r in findings['rows'])
            assert db.query_one('SELECT COUNT(*) n FROM alerts')['n']==0
            assert db.query_one('SELECT COUNT(*) n FROM notifications')['n']==0
            redirect.assert_not_called();mail.assert_not_called()
            report=app.test_client().get('/api/report/download?type=http&format=html&start=0&end=9999999999')
            assert report.status_code==200
            (out/'http_findings_report.html').write_bytes(report.data)
            (out/'findings.json').write_text(json.dumps(findings,indent=2),encoding='utf-8')
            result={'scope':'Isolated replay through integrated monitor, native parser, SQLite and report API; no live sniffing or outward response',
                'packets':packets,'http_findings':findings['total'],'verified_sql_request_connections':len(positive),
                'false_http_findings_on_other_connections':len(actual-positive),'all_linked_to_saved_flows':True,
                'http_severity':'high','ml_risk_counts':dict(Counter(r['ml_risk'] for r in findings['rows'])),
                'ml_flow_count':db.query_one('SELECT COUNT(*) n FROM flows')['n'],
                'ml_actions_disabled_in_replay':True,'redirect_calls':0,'email_calls':0,
                'capture_sha256':sha(capture),'production_artifact_sha256':protected,
                'http_status':runtime.status()}
            assert protected=={n:sha(path) for n,path in files.items()}
            (out/'summary.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
            print(json.dumps({k:v for k,v in result.items() if k!='http_status'},indent=2))
    finally:
        fx._flows.clear();conn.close()


if __name__=='__main__':main()
