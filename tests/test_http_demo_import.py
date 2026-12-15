import sqlite3
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from database.db import SCHEMA
from detect.http_inspection.import_demo import merge


class DemoImportTests(unittest.TestCase):
    def setUp(self):
        self.source = sqlite3.connect(':memory:')
        self.target = sqlite3.connect(':memory:')
        for conn in (self.source, self.target):
            conn.executescript(SCHEMA)
            conn.execute("INSERT INTO flows(ts,src_ip,risk_level,risk_score) VALUES(123,'192.0.2.1','low',8)")
            conn.commit()
        self.source.execute("""INSERT INTO http_findings
            (request_key,ts,flow_id,src_ip,src_port,dst_ip,dst_port,method,endpoint,source,severity,category,subtype,evidence,parser_version)
            VALUES('request-one',123,1,'192.0.2.1',45000,'192.0.2.2',8080,'GET','/search','http_libinjection','high','Web Attack','SQL Injection','[]','4.0.1')""")
        self.source.commit()

    def tearDown(self):
        self.source.close()
        self.target.close()

    def test_preserve_values_remap_links_and_idempotency(self):
        self.assertEqual(merge(self.source, self.target)['findings'], 1)
        self.assertEqual(self.target.execute('SELECT flow_id FROM http_findings').fetchone()[0], 2)
        self.assertEqual(self.target.execute('SELECT ts,risk_level,risk_score FROM flows WHERE id=2').fetchone(), (123,'low',8))
        self.assertTrue(merge(self.source, self.target)['already_imported'])
        self.assertEqual(self.target.execute('SELECT COUNT(*) FROM flows').fetchone()[0], 2)

    def test_failed_write_rolls_back_flows(self):
        self.target.execute("CREATE TRIGGER reject_findings BEFORE INSERT ON http_findings BEGIN SELECT RAISE(ABORT,'test'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            merge(self.source, self.target)
        self.assertEqual(self.target.execute('SELECT COUNT(*) FROM flows').fetchone()[0], 1)
        self.assertEqual(self.target.execute('SELECT COUNT(*) FROM settings').fetchone()[0], 0)

    def test_broken_link_rejected(self):
        self.source.execute('UPDATE http_findings SET flow_id=999')
        self.source.commit()
        with self.assertRaises(ValueError):
            merge(self.source, self.target)


if __name__ == '__main__':
    unittest.main()
