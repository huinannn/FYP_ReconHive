"""Check generated session timing without loading models or changing the database."""
import ast
from datetime import datetime
from pathlib import Path
import random
import time
import unittest
from unittest.mock import Mock


class DemoSessionDurationTests(unittest.TestCase):
    def test_both_sessions_measure_from_connection_not_redirect(self):
        source = Path(__file__).resolve().parents[1] / "src/database/demo_data.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                        and n.name == "add_honeypot_sessions")
        namespace = {"random": random.Random(7), "time": time,
                     "USERS": [("root", str(i)) for i in range(6)],
                     "COMMANDS": ["whoami"] * 5}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), "exec"), namespace)
        database = Mock()
        # Force two sessions to cover the additional 40-second start offset.
        namespace["random"].randint = lambda low, high: high
        self.assertEqual(namespace["add_honeypot_sessions"](
            database, [("192.0.2.1", 1792010000)]), 2)
        rows = database.executemany.call_args.args[1]
        starts = {}
        for row in rows:
            timestamp = datetime.fromisoformat(row[3].replace("Z", "+00:00"))
            if row[2] == "cowrie.session.connect":
                starts[row[0]] = timestamp
            elif row[2] == "cowrie.session.closed":
                self.assertEqual(row[7], round((timestamp - starts[row[0]]).total_seconds(), 1))


if __name__ == "__main__":
    unittest.main()
