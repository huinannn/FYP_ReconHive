import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from flask import Flask
from settings import routes


class SettingsStatusTests(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.register_blueprint(routes.bp)
        app.testing = True
        self.client = app.test_client()

    def test_failed_metrics_and_port_check_remain_unknown(self):
        unavailable = SimpleNamespace(
            cpu_percent=lambda **kwargs: (_ for _ in ()).throw(PermissionError()),
            net_connections=lambda *args: (_ for _ in ()).throw(PermissionError()),
        )
        with patch.dict(sys.modules, {'psutil': unavailable}), patch.object(routes.os.path, 'isfile', return_value=False):
            data = self.client.get('/api/health').get_json()
        self.assertIsNone(data['cpu'])
        self.assertIsNone(data['memory'])
        self.assertIsNone(data['cowrie_listening'])
        self.assertEqual(data['cowrie'], 'Unable to check')
        self.assertFalse(data['cowrie_log_available'])

    def test_listening_port_and_readable_log_are_reported_independently(self):
        with patch.object(routes, '_port_listening', return_value=False), \
             patch.object(routes.os.path, 'isfile', return_value=True), \
             patch.object(routes.os, 'access', return_value=True):
            data = self.client.get('/api/health').get_json()
        self.assertFalse(data['cowrie_listening'])
        self.assertTrue(data['cowrie_log_available'])
        self.assertEqual(data['cowrie'], 'Not listening')

    def test_status_endpoint_survives_a_missing_model(self):
        with patch.object(routes.predictor, '_load', side_effect=FileNotFoundError()), \
             patch.object(routes.predictor, '_model', None), \
             patch.object(routes.predictor, '_attack', None), \
             patch.object(routes.platform, 'system', return_value='Windows'):
            response = self.client.get('/api/system')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertFalse(data['model_loaded'])
        self.assertFalse(data['attack_model_loaded'])
        self.assertFalse(data['firewall_available'])
        self.assertIsNone(data['model'])


if __name__ == '__main__':
    unittest.main()
