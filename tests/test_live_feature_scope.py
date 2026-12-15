"""The dashboard exposes the live workflow, with no offline PCAP importer."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from app import app, PAGE_PATHS


class LiveFeatureScopeTests(unittest.TestCase):
    def test_offline_routes_are_removed(self):
        client = app.test_client()
        for path in ('/pcap-replay', '/api/replay/sample.pcap', '/api/replay/old-job/results'):
            self.assertEqual(client.get(path).status_code, 404)
        self.assertFalse(any(rule.endpoint.startswith('replay.') for rule in app.url_map.iter_rules()))

    def test_remaining_dashboard_pages_render(self):
        client = app.test_client()
        for page in PAGE_PATHS:
            self.assertEqual(client.get('/'+page).status_code, 200, page)
        html = client.get('/honeypot').get_data(as_text=True)
        self.assertNotIn('data-page="replay"', html)
        self.assertNotIn('PCAP_REPLAY', html)
        self.assertIn('id="hp-replay"', html)
        self.assertIn('id="sc-panel"', html)


if __name__ == '__main__':
    unittest.main()
