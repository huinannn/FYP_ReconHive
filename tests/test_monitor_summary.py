import sqlite3
import sys
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from database import db, log_handler


class MonitorSummaryTests(unittest.TestCase):
    def test_all_time_includes_old_history_without_changing_dates(self):
        connection = sqlite3.connect(':memory:')
        self.addCleanup(connection.close)
        connection.row_factory = sqlite3.Row
        connection.executescript(db.SCHEMA)

        def query(sql, args=()):
            return [dict(row) for row in connection.execute(sql, args).fetchall()]

        def query_one(sql, args=()):
            rows = query(sql, args)
            return rows[0] if rows else None

        now = 1_800_000_000
        with ExitStack() as stack:
            stack.enter_context(patch.object(log_handler.db, 'query', side_effect=query))
            stack.enter_context(patch.object(log_handler.db, 'query_one', side_effect=query_one))
            stack.enter_context(patch.object(log_handler.time, 'time', return_value=now))
            stack.enter_context(patch.object(log_handler.time, 'localtime', side_effect=time.gmtime))
            empty = log_handler.get_monitor_summary('all')
            self.assertEqual(sum(empty['flows_by_risk'].values()), 0)
            self.assertGreaterEqual(len(empty['labels']), 1)
            oldest = now - 400 * 86400
            connection.executemany('INSERT INTO flows(ts,src_ip,risk_level) VALUES(?,?,?)', [
                (oldest, '192.0.2.1', 'high'),
                (oldest + 86400, '192.0.2.2', 'medium'),
                (now - 86400, '192.0.2.3', 'low'),
            ])
            connection.execute('INSERT INTO alerts(ts,src_ip,risk_level) VALUES(?,?,?)',
                               (now - 800 * 86400, '192.0.2.1', 'high'))
            connection.execute('INSERT INTO honeypot_events(session,src_ip,eventid,timestamp) VALUES(?,?,?,?)',
                               ('old', '192.0.2.1', 'cowrie.session.connect', log_handler._iso(now - 900 * 86400) + 'Z'))
            result = log_handler.get_monitor_summary('all')
            self.assertEqual(result['range'], 'all')
            self.assertEqual(result['flows_by_risk'], {'low': 1, 'medium': 1, 'high': 1})
            self.assertEqual(result['response']['alerts'], 1)
            self.assertEqual(result['response']['sessions'], 1)
            self.assertLessEqual(len(result['labels']), 61)
            self.assertEqual(sum(sum(v) for v in result['series'].values()), 3)
            self.assertEqual(result['data_span']['first'], oldest)
            recent = log_handler.get_monitor_summary('30d')
            self.assertEqual(sum(recent['flows_by_risk'].values()), 1)
            self.assertEqual(connection.execute('SELECT min(ts) FROM flows').fetchone()[0], oldest)

    def test_period_counts_deduplicate_ips_and_count_session_starts(self):
        connection = sqlite3.connect(':memory:')
        self.addCleanup(connection.close)
        connection.row_factory = sqlite3.Row
        connection.executescript(db.SCHEMA)

        def query(sql, args=()):
            return [dict(row) for row in connection.execute(sql, args).fetchall()]

        def query_one(sql, args=()):
            rows = query(sql, args)
            return rows[0] if rows else None

        with ExitStack() as stack:
            stack.enter_context(patch.object(log_handler.db, 'query', side_effect=query))
            stack.enter_context(patch.object(log_handler.db, 'query_one', side_effect=query_one))
            stack.enter_context(patch.object(log_handler.time, 'time', return_value=1_800_000_000))
            stack.enter_context(patch.object(log_handler.time, 'localtime', side_effect=time.gmtime))
            baseline = log_handler.get_monitor_summary('24h')
            self.assertEqual(baseline['response']['sessions'], 0)
            self.assertEqual(baseline['redirected_ips'], 0)
            start, end = baseline['start'], baseline['end']
            self.assertEqual(end, 1_800_000_001)
            self.assertEqual(end - start, 86400)
            for key, seconds in [('7d', 7 * 86400), ('30d', 30 * 86400)]:
                period = log_handler.get_monitor_summary(key)
                self.assertEqual(period['end'], end)
                self.assertEqual(period['end'] - period['start'], seconds)
            today = log_handler.get_monitor_summary('today')
            self.assertEqual(today['range'], 'today')
            self.assertEqual(today['start'], (1_800_000_000 // 86400) * 86400)
            self.assertEqual(today['end'], end)
            previous_start = start - (end - start)
            connection.executemany('INSERT INTO flows(ts,src_ip,risk_level,redirected) VALUES(?,?,?,?)', [
                (start + 10, '192.0.2.1', 'high', 1),
                (start + 20, '192.0.2.1', 'low', 0),
                (start + 30, '192.0.2.2', 'medium', 1),
                (previous_start + 10, '192.0.2.3', 'low', 0),
                (previous_start + 20, '192.0.2.3', 'high', 0),
            ])
            connection.executemany('INSERT INTO redirects(ip,since) VALUES(?,?)', [
                ('192.0.2.1', start + 10),
                ('192.0.2.3', previous_start + 30),
            ])
            connection.executemany('INSERT INTO honeypot_events(session,src_ip,eventid,timestamp) VALUES(?,?,?,?)', [
                ('current', '192.0.2.99', 'cowrie.session.connect', log_handler._iso(start + 50) + 'Z'),
                ('current', '192.0.2.99', 'cowrie.login.failed', log_handler._iso(start + 55) + 'Z'),
                ('previous', '192.0.2.1', 'cowrie.session.connect', log_handler._iso(start - 20) + 'Z'),
                ('previous', '192.0.2.1', 'cowrie.command.input', log_handler._iso(start + 5) + 'Z'),
                ('', '192.0.2.1', 'cowrie.session.connect', log_handler._iso(start + 40) + 'Z'),
            ])
            result = log_handler.get_monitor_summary('24h')
            self.assertEqual(sum(result['flows_by_risk'].values()), 3)
            self.assertEqual(result['ips_by_risk']['high'] + result['ips_by_risk']['medium'], 2)
            self.assertEqual(result['redirected_ips'], 2)
            self.assertEqual(result['response']['sessions'], 1)
            self.assertEqual(result['previous']['risky_ips'], 1)
            self.assertEqual(result['previous']['high_ips'], 1)
            self.assertEqual(result['previous']['redirected_ips'], 1)
            self.assertEqual(result['previous']['sessions'], 1)


if __name__ == '__main__':
    unittest.main()
