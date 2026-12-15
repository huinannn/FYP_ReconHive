"""Run every test with one command:  python tests/run_all.py
Python tests (unittest, tests/test_*.py) first, then every frontend test (node tests/test_*.js).
Exit code 0 only when everything passed, so it can also be used before a deploy."""
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def main():
    print("== Python tests")
    result = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover(str(TESTS), "test_*.py"))
    py_ok = result.wasSuccessful()

    print("\n== JavaScript tests")
    js_failed = []
    scripts = sorted(TESTS.glob("test_*.js"))
    for script in scripts:
        run = subprocess.run(["node", str(script)], capture_output=True, text=True, encoding="utf-8", errors="replace")
        print(("PASS " if run.returncode == 0 else "FAIL ") + script.name)
        if run.returncode != 0:
            js_failed.append(script.name)
            output = (run.stderr or run.stdout).strip()
            reason = next((line for line in output.splitlines() if "Error" in line), output.splitlines()[-1] if output else "")
            print("  " + reason[:300])

    print(f"\nPython: {result.testsRun} run, {len(result.failures)} failed, {len(result.errors)} errors")
    print(f"JavaScript: {len(scripts)} files, {len(js_failed)} failed {js_failed or ''}")
    return 0 if py_ok and not js_failed else 1


if __name__ == "__main__":
    sys.exit(main())
