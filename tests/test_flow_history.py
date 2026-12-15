"""History reads all retained flows with exact filters and bounded pages, without writes."""
import sqlite3
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from flask import Flask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from database import db, log_handler
from detect.live_monitor.routes import bp


class FlowHistoryTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(':memory:')
        self.addCleanup(self.connection.close)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(db.SCHEMA)
        self.start = datetime(2026, 11, 15, tzinfo=timezone(timedelta(hours=8))).timestamp()
        self.connection.executemany('INSERT INTO flows(ts,src_ip,risk_level) VALUES(?,?,?)',
            [(self.start - 40 * 86400 - i, '192.0.2.1', 'low') for i in range(211)])
        self.connection.executemany('''INSERT INTO flows
            (id,ts,src_ip,dst_port,protocol,risk_level,confidence,attack_type,attack_confidence)
            VALUES(?,?,?,?,?,?,?,?,?)''', [
            (2512, self.start, '42.188.105.73', 22, 'TCP', 'high', .5, 'Bot', .87),
            (2513, self.start + 86399.8, '42.188.105.73', 22, 'TCP', 'high', .5, 'Bot', .88),
            (2514, self.start - .1, '192.0.2.2', 2222, 'TCP', 'medium', .9, 'Brute Force', .95),
            (2515, self.start + 86400, '192.0.2.2', 2222, 'TCP', 'medium', .9, 'Brute Force', .95),
        ])
        self.connection.commit()

        def query(sql, args=()):
            return [dict(row) for row in self.connection.execute(sql, args).fetchall()]

        def query_one(sql, args=()):
            rows = query(sql, args)
            return rows[0] if rows else None

        for name, implementation in [('query', query), ('query_one', query_one)]:
            active = patch.object(log_handler.db, name, side_effect=implementation)
            active.start(); self.addCleanup(active.stop)
        app = Flask(__name__)
        app.register_blueprint(bp)
        self.client = app.test_client()

    def get(self, **filters):
        response = self.client.get('/api/flow-history', query_string=filters)
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def test_all_history_is_reachable_and_paginated_beyond_live_log_window(self):
        first = self.get()
        self.assertEqual(first['total'], 215)
        self.assertEqual(first['page_size'], 10)
        self.assertEqual(len(first['rows']), 10)
        ids = []
        for page in range(1, first['pages'] + 1):
            ids += [row['id'] for row in self.get(page=page)['rows']]
        self.assertEqual(len(ids), 215)
        self.assertEqual(len(set(ids)), 215)
        self.assertEqual(self.get(page=999)['page'], first['pages'])
        self.assertEqual(self.get(page=-1)['page'], 1)

    def test_bot_filters_preserve_saved_values_and_do_not_write(self):
        before = '\n'.join(self.connection.iterdump())
        data = self.get(risk='high', attack_type='Bot', source_ip='42.188', day='2026-11-15')
        self.assertEqual(data['total'], 2)
        self.assertEqual([r['id'] for r in data['rows']], [2513, 2512])
        self.assertEqual(data['rows'][0]['attack_confidence'], .88)
        self.assertEqual(data['rows'][0]['confidence'], .5)
        self.assertEqual(data['rows'][0]['dst_port'], 22)
        self.assertEqual(data['rows'][0]['ts'], self.start + 86399.8)
        options = self.client.get('/api/flow-history/options').get_json()
        self.assertEqual(options['attack_types'], ['Bot', 'Brute Force'])
        self.assertEqual(options['source_ips'], ['192.0.2.1', '192.0.2.2', '42.188.105.73'])
        self.assertNotIn('rows', options, 'filter options do not prefetch the history table')
        self.assertEqual(before, '\n'.join(self.connection.iterdump()))

    def test_malaysia_date_boundaries_null_types_and_literal_ip_search(self):
        self.assertEqual(self.get(day='2026-11-15')['total'], 2)
        self.assertEqual(self.get(attack_type='__unclassified__')['total'], 211)
        self.assertEqual(self.get(source_ip="' OR 1=1 --")['total'], 0)
        self.assertEqual(self.get(source_ip='%')['total'], 0)
        self.assertEqual(self.get(risk='low', attack_type='Bot')['total'], 0)
        empty = self.get(attack_type='not present', page=99)
        self.assertEqual((empty['total'], empty['page'], empty['pages'], empty['rows']), (0, 1, 1, []))

    def test_invalid_filters_return_400(self):
        for filters in [dict(page='bad'), dict(risk='critical'), dict(day='2026-02-30'),
                        dict(day='15 Nov'), dict(source_ip='a' * 65), dict(attack_type='a' * 81),
                        dict(start='nan', end=100), dict(start=0, end='inf'), dict(start=10, end=1),
                        dict(start=0), dict(end=100), dict(start=-1, end=100)]:
            with self.subTest(filters=filters):
                self.assertEqual(self.client.get('/api/flow-history', query_string=filters).status_code, 400)

    def test_period_bounds_and_exact_selected_ip(self):
        result = self.get(start=self.start, end=self.start + 86400,
                          source_ip='42.188.105.73', source_exact='1')
        self.assertEqual(result['total'], 2)
        self.assertEqual(self.get(source_ip='192.0.2', source_exact='1')['total'], 0)
        self.assertEqual(self.get(source_ip='192.0.2')['total'], 213)
        self.assertEqual(self.get(start=self.start, end=self.start + 86400)['total'], 2)


if __name__ == '__main__':
    unittest.main()
