import io
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
from scapy.all import IP, TCP, Raw, PcapReader
from app import app
from database import db
from detect.live_monitor import feature_extractor as fx, monitor, packet_store as ps


class LivePacketTests(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.conn=sqlite3.connect(':memory:')
        self.conn.row_factory=sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.addCleanup(self.conn.close)
        for target,name,value in [(db,'_conn',self.conn),(ps,'PCAP_DIR',self.folder.name),(ps,'PCAP_ENABLED',True),(ps,'_last_cleanup',0)]:
            mock=patch.object(target,name,value);mock.start();self.addCleanup(mock.stop)
        fx._flows.clear()
        self.addCleanup(fx._flows.clear)
        self.client=app.test_client()
        self.result={'risk_level':'high','risk_score':100,'confidence':1,
                     'probabilities':{'low':0,'medium':0,'high':1},'explanation':[]}

    def capture(self, level='high'):
        now=time.time()
        packets=[IP(src='192.0.2.1',dst='198.51.100.2')/TCP(sport=45000,dport=22,flags='S'),
                 IP(src='198.51.100.2',dst='192.0.2.1')/TCP(sport=22,dport=45000,flags='SA')/Raw(b'reply'),
                 IP(src='192.0.2.1',dst='198.51.100.2')/TCP(sport=45000,dport=22,flags='R')]
        with patch.object(monitor,'predict',return_value={**self.result,'risk_level':level}), \
             patch.object(monitor,'_act_on') as action:
            for index,p in enumerate(packets):
                ip=IP(bytes(p));tcp=ip[TCP]
                monitor.process_packet(now+index/100,ip.src,tcp.sport,ip.dst,tcp.dport,6,len(tcp.payload),str(tcp.flags),packet_bytes=bytes(ip))
            action.assert_called_once()
        return packets, db.query_one('SELECT MAX(id) AS id FROM flows')['id']

    def test_download_is_exact_real_bidirectional_packets(self):
        packets,flow_id=self.capture()
        meta=self.client.get(f'/api/flows/{flow_id}/pcap?info=1').get_json()
        self.assertTrue(meta['available']);self.assertFalse(meta['partial'])
        self.assertEqual(meta['packets'],3)
        response=self.client.get(f'/api/flows/{flow_id}/pcap')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.headers['Cache-Control'],'no-store')
        with PcapReader(io.BytesIO(response.data)) as reader:
            decoded=list(reader)
        self.assertEqual([bytes(p) for p in decoded],[bytes(p) for p in packets])
        self.assertAlmostEqual(float(decoded[-1].time)-float(decoded[0].time),.02,places=4)
        self.assertEqual(ps._used,0)

    def test_low_and_old_demo_have_no_fabricated_pcap(self):
        _,flow_id=self.capture('low')
        self.assertFalse(self.client.get(f'/api/flows/{flow_id}/pcap?info=1').get_json()['available'])
        self.assertEqual(self.client.get(f'/api/flows/{flow_id}/pcap').status_code,404)
        self.assertEqual(list(Path(self.folder.name).glob('*.pcap')),[])
        self.assertEqual(ps._used,0)

    def test_limits_mark_partial_and_release_memory(self):
        with patch.object(ps,'FLOW_PACKETS',1):
            _,flow_id=self.capture()
        meta=ps.info(flow_id)
        self.assertTrue(meta['partial']);self.assertEqual(meta['packets'],1);self.assertEqual(meta['flow_packets'],3)
        self.assertEqual(ps._used,0)
        with patch.object(ps,'BUFFER_BYTES',0):
            _,second=self.capture()
        self.assertFalse(ps.info(second)['available']);self.assertEqual(ps._used,0)

    def test_expiry_and_disk_eviction(self):
        _,first=self.capture()
        with patch.object(ps,'FILE_COUNT',1):
            _,second=self.capture()
        self.assertFalse(ps.info(first)['available']);self.assertTrue(ps.info(second)['available'])
        db.execute('UPDATE flow_pcaps SET created = ?', (time.time()-ps.KEEP_SECONDS-1,))
        ps.cleanup(force=True)
        self.assertFalse(ps.info(second)['available'])
        self.assertEqual(list(Path(self.folder.name).glob('*.pcap')),[])

    def test_storage_failure_does_not_prevent_response_or_leak_buffer(self):
        with patch.object(ps,'preserve',side_effect=OSError('disk full')):
            self.capture()
        self.assertEqual(ps._used,0)

    def test_idle_timeout_retains_packets_and_finishes_flow(self):
        p=IP(src='192.0.2.3',dst='198.51.100.2')/TCP(sport=40000,dport=80)
        now=time.time()
        monitor.process_packet(now,p.src,40000,p.dst,80,6,0,packet_bytes=bytes(p))
        done=fx.expire(now+fx.IDLE_TIMEOUT+1)
        self.assertEqual(len(done),1)
        with patch.object(monitor,'predict',return_value={**self.result,'risk_level':'medium'}),patch.object(monitor,'_act_on'):
            monitor._classify(done[0])
        flow_id=db.query_one('SELECT MAX(id) AS id FROM flows')['id']
        self.assertEqual(ps.info(flow_id)['packets'],1);self.assertEqual(ps._used,0)


if __name__=='__main__':unittest.main()
