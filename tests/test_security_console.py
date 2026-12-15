import sqlite3
import sys
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from app import app
from database import db
from shared.security_console import diagnostics


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:', check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        self.saved = db._conn
        db._conn = self.conn
        self.client = app.test_client()
        self.conn.execute("INSERT INTO flows(ts,src_ip,risk_level,dst_port) VALUES(100,'192.0.2.1','high',22)")
        self.conn.execute("INSERT INTO alerts(ts,src_ip,risk_level,message) VALUES(101,'192.0.2.1','high','Redirect recorded')")
        self.conn.execute("INSERT INTO honeypot_events(session,src_ip,eventid,timestamp,input,password) VALUES('a','192.0.2.1','cowrie.command.input','1970-01-01T00:01:42Z','<script>bad()</script>','secret')")
        self.conn.commit()

    def tearDown(self):
        db._conn = self.saved
        self.conn.close()

    def test_feed_orders_sources_and_is_read_only(self):
        with patch.object(db, 'execute', side_effect=AssertionError('Unexpected write')):
            data = self.client.get('/api/console/events').get_json()
        self.assertEqual([e['source'] for e in data['events']], ['ml', 'alert', 'cowrie'])
        self.assertNotIn('secret', str(data))
        self.assertIn('Recorded alert', data['events'][1]['message'])
        query = '&'.join(f'{k}={v}' for k, v in data['cursors'].items())
        self.assertEqual(self.client.get('/api/console/events?'+query).get_json()['events'], [])

    def test_catchup_pages_do_not_skip_events(self):
        self.conn.executemany("INSERT INTO flows(ts,src_ip,risk_level) VALUES(?,'192.0.2.1','low')", [(i,) for i in range(102, 207)])
        data = self.client.get('/api/console/events?ml=1&alert=1&cowrie=1').get_json()
        self.assertTrue(data['more'])
        self.assertEqual(len(data['events']), 100)
        follow = self.client.get('/api/console/events?ml='+str(data['cursors']['ml'])+'&alert=1&cowrie=1').get_json()
        self.assertEqual(len(follow['events']), 5)
        self.assertFalse(follow['more'])

    def test_ip_summary_and_invalid_inputs(self):
        data = self.client.get('/api/console/ip/192.0.2.1').get_json()
        self.assertEqual((data['flows'], data['worst_risk'], data['sessions'], data['alerts']), (1, 'High', 1, 1))
        self.assertEqual(self.client.get('/api/console/ip/unknown').status_code, 400)
        self.assertEqual(self.client.get('/api/console/events?ml=-1').status_code, 400)
        self.assertEqual(self.client.get('/api/console/events?ml=abc').status_code, 400)
        self.assertEqual(self.client.post('/api/console/events', json={}).status_code, 405)

    def test_source_queries_are_separate_and_bounded(self):
        for source in ('ml', 'alert', 'cowrie'):
            data = self.client.get('/api/console/events?source='+source).get_json()
            self.assertEqual(len(data['events']), 1)
            self.assertEqual(data['events'][0]['source'], source)
        self.assertEqual(self.client.get('/api/console/events?source=unknown').status_code, 400)

    def test_dashboard_renders_console(self):
        text = self.client.get('/honeypot').get_data(as_text=True)
        self.assertIn('id="sc-panel"', text)
        self.assertIn('const SECURITY_CONSOLE', text)

    def test_investigation_aggregates_without_external_lookups_or_writes(self):
        self.conn.execute("INSERT INTO honeypot_events(session,src_ip,eventid,timestamp,username,password) VALUES('a','192.0.2.1','cowrie.login.success','1970-01-01T00:01:43Z','root','secret')")
        self.conn.execute("INSERT INTO redirects(ip,since) VALUES('192.0.2.1',101)")
        with patch.object(db, 'execute', side_effect=AssertionError('Unexpected write')), \
             patch('review.attacker_profile.abuseipdb.requests.get', side_effect=AssertionError('Unexpected lookup')):
            data = self.client.get('/api/console/investigate/192.0.2.1').get_json()
        self.assertEqual((data['high_flows'], data['sessions'], data['login_attempts'], data['commands']), (1, 1, 1, 1))
        self.assertEqual(data['redirect']['since'], 101)
        self.assertIsNone(data['reputation'])
        self.assertIn('T1078', data['techniques'])
        self.assertNotIn('secret', str(data))
        self.assertEqual(self.client.get('/api/console/investigate/not-an-ip').status_code, 400)

    def diagnose_with_rules(self, output='', returncode=0, error=None, listener=True):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder)/'cowrie.json'
            log.write_text('{}')
            with patch.object(diagnostics, 'HONEYPOT_LOG', str(log)), \
                 patch.object(diagnostics, '_port_listening', return_value=listener), \
                 patch.object(diagnostics.sys, 'platform', 'linux'), \
                 patch.object(diagnostics.shutil, 'which', return_value='/usr/sbin/iptables'), \
                 patch.object(diagnostics.subprocess, 'run', return_value=subprocess.CompletedProcess([], returncode, output, ''), side_effect=error) as run:
                result = self.client.get('/api/console/diagnose/honeypot').get_json()
                args, kwargs = run.call_args
                self.assertEqual(args[0], ['/usr/sbin/iptables', '-w', '2', '-t', 'nat', '-S', 'PREROUTING'])
                self.assertIs(kwargs['shell'], False)
                self.assertEqual(kwargs['timeout'], 5)
                return result

    def test_diagnostics_verify_rules_and_report_missing(self):
        self.conn.execute("INSERT INTO redirects(ip,since) VALUES('192.0.2.1',101)")
        data = self.diagnose_with_rules('-A PREROUTING -s 192.0.2.1/32 -p tcp -m tcp --dport 22 -j REDIRECT --to-ports 2222')
        self.assertEqual([c['status'] for c in data['checks']], ['Pass', 'Pass', 'Pass'])
        self.assertEqual(self.diagnose_with_rules()['checks'][2]['status'], 'Fail')
        # A different port or conditional rule cannot validate the configured redirect.
        self.assertEqual(self.diagnose_with_rules('-A PREROUTING -s 192.0.2.1/32 -i eth1 -p tcp --dport 80 -j REDIRECT --to-ports 2222')['checks'][2]['status'], 'Fail')

    def test_diagnostics_unknown_is_not_failure_or_success(self):
        self.assertEqual(self.diagnose_with_rules()['checks'][2]['status'], 'Unknown')
        self.assertEqual(self.diagnose_with_rules(returncode=1)['checks'][2]['status'], 'Unknown')
        self.assertEqual(self.diagnose_with_rules(error=subprocess.TimeoutExpired('iptables', 5))['checks'][2]['status'], 'Unknown')
        with patch.object(diagnostics.sys, 'platform', 'win32'), \
             patch.object(diagnostics, '_port_listening', return_value=None), \
             patch.object(diagnostics, 'HONEYPOT_LOG', 'nonexistent-console-test-log'), \
             patch.object(diagnostics.subprocess, 'run', side_effect=AssertionError('Not Linux')):
            data = self.client.get('/api/console/diagnose/honeypot').get_json()
        self.assertEqual([c['status'] for c in data['checks']], ['Unknown', 'Fail', 'Unknown'])


if __name__ == '__main__':
    unittest.main()
