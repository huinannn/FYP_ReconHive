import base64
import io
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from flask import Flask
from review.reports import routes
from respond.alerts import email_sender


class ReportEmailTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        def capture(cfg, subject, html, kind, attachments=None):
            self.sent.append((subject, html, attachments))
            return {'status': 'sent'}
        for target, value in [('load_settings', {**email_sender.DEFAULT_SETTINGS,
                'resend_api_key': 'test', 'recipient_email': 'analyst@example.com'}),
                ('_send', capture)]:
            p = patch.object(email_sender, target, return_value=value) if target == 'load_settings' else patch.object(email_sender, target, side_effect=value)
            p.start()
            self.addCleanup(p.stop)
        self.options = {'type': 'traffic', 'start': 1761955200, 'end': 1762560000,
                        'label': '1 - 7 Nov 2025', 'range': '7d', 'format': 'html',
                        'risk': 'high', 'q': 'port:22'}

    def test_weekly_html_preserves_report_selection(self):
        with patch.object(routes, '_rows', return_value=[]) as rows, patch.object(routes, '_count', return_value=0):
            routes.build_report_email(self.options)
        subject, html, attachments = self.sent[0]
        self.assertIn('Weekly report', subject)
        self.assertIn('ATTACHED REPORT', html)
        self.assertIn('HTML report', html)
        self.assertNotIn('Flows analysed', html)
        self.assertNotIn('Save as PDF', html)
        self.assertTrue(attachments[0]['filename'].endswith('.html'))
        self.assertIn(b'Network Flows', base64.b64decode(attachments[0]['content']))
        self.assertEqual(rows.call_args.args[3], {'risk': 'high', 'q': 'port:22'})

    def test_monthly_excel_is_a_real_workbook(self):
        with patch.object(routes, '_rows', return_value=[]):
            result = routes.build_report_email({**self.options, 'range': '30d', 'format': 'xlsx'})
        subject, html, attachments = self.sent[0]
        self.assertIn('Monthly report', subject)
        self.assertIn('Excel workbook', html)
        self.assertEqual(result['format'], 'Excel')
        data = base64.b64decode(attachments[0]['content'])
        with zipfile.ZipFile(io.BytesIO(data)) as workbook:
            self.assertIn('xl/workbook.xml', workbook.namelist())

    def test_pdf_bytes_not_html_renamed(self):
        pdf = b'%PDF-1.7\nexample'
        with patch.object(routes, '_rows', return_value=[]), patch.object(routes, '_count', return_value=0), \
                patch('review.reports.pdf_export.to_pdf', return_value=pdf):
            routes.build_report_email({**self.options, 'format': 'pdf'})
        attachment = self.sent[0][2][0]
        self.assertTrue(attachment['filename'].endswith('.pdf'))
        self.assertEqual(base64.b64decode(attachment['content']), pdf)

    def test_preview_uses_selection_without_rendering_pdf(self):
        with patch('review.reports.pdf_export.to_pdf') as pdf:
            routes.build_report_email({**self.options, 'range': '30d', 'format': 'pdf'}, preview=True)
        pdf.assert_not_called()
        self.assertIn('Monthly report', self.sent[0][0])
        self.assertIn('PDF document', self.sent[0][1])

    def test_summary_excel_and_unknown_format_rejected(self):
        for options in ({**self.options, 'type': 'summary', 'format': 'xlsx'},
                        {**self.options, 'format': 'unknown'}):
            with self.assertRaises(ValueError):
                routes.build_report_email(options)
        self.assertEqual(self.sent, [])

    def test_pdf_error_returns_error_and_never_sends(self):
        app = Flask(__name__)
        app.register_blueprint(routes.bp)
        with patch.object(routes, '_rows', return_value=[]), patch.object(routes, '_count', return_value=0), \
                patch('review.reports.pdf_export.to_pdf', side_effect=ValueError('Browser unavailable')):
            response = app.test_client().post('/api/report/email', json={**self.options, 'format': 'pdf'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.sent, [])


if __name__ == '__main__':
    unittest.main()
