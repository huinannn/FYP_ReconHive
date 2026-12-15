import csv
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openpyxl import load_workbook
from flask import Flask
from review.reports import report_generator as reports, routes


class ReportExportTests(unittest.TestCase):
    def test_network_flows_keep_attack_and_risk_confidence_separate_in_all_formats(self):
        flow = dict(ts=1794676152.9081976, src_ip='42.188.105.73', dst_port=22, port_name='SSH',
                    protocol='TCP', risk_level='high', risk_score=52, confidence=.5,
                    attack_type='Bot', attack_confidence=.88, redirected=False,
                    explanation=['Model predicts HIGH risk (50% confidence)',
                                 'Total Fwd Packets = 291 (model weight 13%)'])
        head, rows = reports.table_rows('traffic', [flow])
        values = dict(zip(head, rows[0]))
        self.assertEqual(values['Attack type'], 'Bot')
        self.assertEqual(values['Attack confidence'], '88%')
        self.assertEqual(values['Risk confidence'], '50%')
        self.assertEqual(head[head.index('Risk') + 1], 'Risk Score')
        self.assertEqual(values['Risk Score'], 52)
        self.assertNotIn('Confidence', head)
        csv_rows = list(csv.DictReader(io.StringIO(reports.to_csv('traffic', [flow], 'All time').decode('utf-8-sig'))))
        self.assertEqual(csv_rows[0]['Attack type'], 'Bot')
        self.assertEqual(csv_rows[0]['Attack confidence'], '88%')
        self.assertEqual(csv_rows[0]['Risk confidence'], '50%')
        self.assertEqual(csv_rows[0]['Risk Score'], '52')
        self.assertEqual(csv_rows[0]['Total Fwd Packets'], '291')
        sheet = load_workbook(io.BytesIO(reports.to_xlsx('traffic', [flow], 'All time'))).active
        workbook_values = dict(zip([cell.value for cell in sheet[5]], [cell.value for cell in sheet[6]]))
        self.assertEqual(workbook_values['Attack type'], 'Bot')
        self.assertEqual(workbook_values['Attack confidence'], '88%')
        self.assertEqual(workbook_values['Risk confidence'], '50%')
        self.assertEqual(workbook_values['Risk Score'], 52)
        for auto_print in (False, True):
            html = reports.to_html_table('traffic', [flow], 'All time', auto_print=auto_print)
            for text in ('Attack type', 'Attack confidence', 'Risk confidence', 'Risk Score', 'Bot', '88%', '50%', '>52<'):
                self.assertIn(text, html)
            self.assertIn('size:A4 portrait', html)

    def test_network_flows_do_not_invent_attack_labels_or_confidence(self):
        base = dict(ts=1794676152, src_ip='192.0.2.1', dst_port=22, port_name='SSH', protocol='TCP',
                    risk_level='low', risk_score=0, confidence=None, redirected=False, explanation=[])
        head, rows = reports.table_rows('traffic', [base, dict(base, attack_type='Bot', attack_confidence=0)])
        missing, zero = [dict(zip(head, row)) for row in rows]
        self.assertEqual(missing['Attack type'], 'Unclassified')
        self.assertEqual(missing['Attack confidence'], '–')
        self.assertEqual(missing['Risk confidence'], '–')
        self.assertEqual(zero['Attack confidence'], '0%')
        self.assertEqual(missing['Risk Score'], 0)
        head, rows = reports.table_rows('traffic', [dict(base, risk_score=None)])
        self.assertEqual(dict(zip(head, rows[0]))['Risk Score'], '–')

    def session(self, commands):
        return dict(started="2026-10-15T00:20:50Z", session_id="001234567890",
                    src_ip="185.220.101.45", duration=64.9,
                    credentials_tried=[dict(username="root", password="123456", success=True)],
                    commands=[dict(cmd=command) for command in commands])

    def test_styled_workbook_preserves_all_commands_and_text_ids(self):
        commands = ["uname -a", "cat /proc/cpuinfo | grep name | wc -l",
                    '=HYPERLINK("https://example.com")', "echo \x01control"]
        commands += [f"echo command {i}" for i in range(42)]
        raw = reports.to_xlsx("honeypot", [self.session(commands)], "Test")
        sheet = load_workbook(io.BytesIO(raw)).active
        self.assertEqual(sheet.freeze_panes, "A6")
        self.assertTrue(sheet["A5"].fill.fgColor.rgb.endswith("19365B"))
        self.assertEqual(sheet["B6"].value, "001234567890")
        self.assertEqual(sheet["B6"].data_type, "s")
        self.assertEqual(sheet["A6"].data_type, "s")
        self.assertEqual(sheet["C6"].value, "185.220.101.45")
        self.assertGreaterEqual(sheet.column_dimensions["A"].width, 22)
        self.assertEqual(sheet["D6"].value, 64.9)
        self.assertEqual(sheet["G6"].font.sz, 11)
        self.assertEqual(sheet["G6"].alignment.vertical, "top")
        exported = "\n".join(sheet.cell(row, 7).value for row in range(6, sheet.max_row + 1))
        self.assertEqual(exported, "\n".join(commands).replace("\x01", "\ufffd"))
        self.assertFalse(any(cell.data_type == "f" for row in sheet for cell in row))
        self.assertEqual(sheet.auto_filter.ref, f"A5:G{sheet.max_row}")
        for row in range(6, sheet.max_row + 1):
            self.assertLessEqual(sheet.row_dimensions[row].height, 409)

    def test_risk_styles_and_formula_text(self):
        alert = dict(ts=1791994805, src_ip="192.0.2.1", risk_level="high", message="=2+2",
                     explanation=["HIGH", "Total Fwd Packets = 21 (model weight 0.2)"])
        sheet = load_workbook(io.BytesIO(reports.to_xlsx("alerts", [alert], "Test"))).active
        self.assertEqual(sheet["D6"].value, "=2+2")
        self.assertEqual(sheet["D6"].data_type, "s")
        self.assertTrue(sheet["C6"].fill.fgColor.rgb.endswith("FCECEE"))

    def test_workbook_does_not_import_openpyxl(self):
        import builtins
        original_import = builtins.__import__
        def without_openpyxl(name, *args, **kwargs):
            if name.startswith("openpyxl"):
                raise ModuleNotFoundError(name)
            return original_import(name, *args, **kwargs)
        with patch("builtins.__import__", side_effect=without_openpyxl):
            raw = reports.to_xlsx("honeypot", [self.session(["uname -a"])], "Test")
        self.assertEqual(load_workbook(io.BytesIO(raw)).active["G6"].value, "uname -a")

    def test_empty_workbooks(self):
        for kind in ("traffic", "alerts", "honeypot"):
            with self.subTest(kind=kind):
                sheet = load_workbook(io.BytesIO(reports.to_xlsx(kind, [], "Test"))).active
                self.assertEqual(sheet.max_row, 5)

    def test_csv_remains_a_flat_table(self):
        commands = ["uname -a", 'echo "hello, world"', "whoami"]
        raw = reports.to_csv("honeypot", [self.session(commands)], "Test").decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(raw)))
        self.assertEqual(len(raw.splitlines()), 2)
        self.assertEqual(rows[0][0], "Started")
        self.assertEqual(rows[1][-1], " ; ".join(commands))

    def test_excel_download(self):
        app = Flask(__name__)
        app.register_blueprint(routes.bp)
        with patch.object(routes, "_rows", return_value=[self.session(["uname -a"])]) as query:
            response = app.test_client().get("/api/report/download?type=honeypot&format=xlsx&start=1&end=2&label=Test")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            self.assertTrue(response.headers["Content-Disposition"].endswith(".xlsx"))
            load_workbook(io.BytesIO(response.data))
            self.assertEqual(query.call_args.kwargs, {})
        self.assertEqual(app.test_client().get("/api/report/download?type=summary&format=xlsx").status_code, 400)

    def test_csv_features_use_separate_aligned_columns(self):
        base = dict(ts=1791994805, src_ip="192.0.2.1", risk_level="high", message="Example")
        first = dict(base, explanation=["HIGH", "Total Fwd Packets = 21 (model weight 0.2)",
                                        "Bwd Packets/s = 2.49 (model weight 0.1)"])
        second = dict(base, explanation=["HIGH", "Bwd Packets/s = 3.7 (model weight 0.1)"])
        raw = reports.to_csv("alerts", [first, second], "Test").decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(raw)))
        self.assertEqual(rows[0][-2:], ["Total Fwd Packets", "Bwd Packets/s"])
        self.assertEqual(rows[1][-2:], ["21", "2.49"])
        self.assertEqual(rows[2][-2:], ["", "3.7"])
        self.assertEqual(len(raw.splitlines()), 3)

    def test_unfamiliar_features_are_preserved(self):
        alert = dict(ts=1791994805, src_ip="192.0.2.1", risk_level="high", message="Example",
                     explanation=["HIGH", "Unfamiliar explanation"])
        rows = list(csv.reader(io.StringIO(reports.to_csv("alerts", [alert], "Test").decode("utf-8-sig"))))
        self.assertEqual(rows[0][-1], "Key feature values")
        self.assertEqual(rows[1][-1], "Unfamiliar explanation")

    def test_oversize_excel_cells_return_an_error_instead_of_truncating(self):
        app = Flask(__name__)
        app.register_blueprint(routes.bp)
        with patch.object(routes, "_rows", return_value=[self.session(["x" * 32768])]):
            response = app.test_client().get("/api/report/download?type=honeypot&format=xlsx")
        self.assertEqual(response.status_code, 400)
        self.assertIn("Export as CSV", response.json["error"])


if __name__ == "__main__":
    unittest.main()
