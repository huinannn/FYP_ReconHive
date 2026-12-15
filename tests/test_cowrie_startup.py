"""cowrie_ctl.sh: virtualenv on PATH, runs as the cowrie user, no duplicate start, success only when the port listens.
Runs the real script with bash and small stand-ins for sudo / ss / the cowrie launcher (no Cowrie, no root needed)."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'src' / 'aws_setup' / 'cowrie_ctl.sh'
BASH = shutil.which('bash')


def write(path, text, exe=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, newline='\n')
    if exe: path.chmod(0o755)


@unittest.skipUnless(BASH, 'bash not available')
class CowrieStartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dir = self.tmp / 'cowrie'; self.state = self.tmp / 'listening'; self.calls = self.tmp / 'calls.log'
        stubs = self.tmp / 'stubs'
        # sudo: check the user, then run the command (drops "-u cowrie -H")
        write(stubs / 'sudo', '#!/usr/bin/env bash\n[ "$1" = -u ] && [ "$2" = cowrie ] || { echo "not as cowrie" >&2; exit 9; }\n'
                              'shift 2; [ "$1" = -H ] && shift; exec "$@"\n', True)
        # ss: "listening" while the state file exists
        write(stubs / 'ss', f'#!/usr/bin/env bash\n[ -f "{self.state.as_posix()}" ] && echo "LISTEN 0 50 0.0.0.0:2222 0.0.0.0:*"\nexit 0\n', True)
        venv = self.dir / 'cowrie-env' / 'bin'
        # twistd exists only inside the virtualenv, like on EC2
        write(venv / 'twistd', '#!/usr/bin/env bash\nexit 0\n', True)
        # the launcher: like Cowrie, it needs twistd on PATH (os.execvp) to start
        write(venv / 'cowrie', '#!/usr/bin/env bash\n'
                               f'echo "$1 VIRTUAL_ENV=$VIRTUAL_ENV" >> "{self.calls.as_posix()}"\n'
                               'case "$1" in\n'
                               f'  start) command -v twistd >/dev/null || {{ echo "FileNotFoundError" >&2; exit 1; }}; touch "{self.state.as_posix()}" ;;\n'
                               f'  stop) rm -f "{self.state.as_posix()}" ;;\n'
                               'esac\n', True)
        # on Windows (Git Bash) a "C:/..." path would break the PATH list: use bash's own path form
        posix = subprocess.run([BASH, '-c', 'cygpath -u "$1" 2>/dev/null || printf %s "$1"', '_', str(self.dir)],
                               capture_output=True, text=True).stdout.strip()
        self.env = {**os.environ, 'PATH': str(stubs) + os.pathsep + os.environ['PATH'],
                    'COWRIE_DIR': posix, 'COWRIE_WAIT_S': '2'}

    def ctl(self, cmd):
        return subprocess.run([BASH, SCRIPT.as_posix(), cmd], env=self.env, capture_output=True, text=True, timeout=60)

    def calls_made(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_start_uses_virtualenv_and_reports_listening(self):
        r = self.ctl('start')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('listening on port 2222', r.stdout)
        self.assertEqual(len(self.calls_made()), 1)
        self.assertIn('cowrie-env', self.calls_made()[0])          # VIRTUAL_ENV set → twistd found

    def test_no_duplicate_start_when_running(self):
        self.state.touch()
        r = self.ctl('start')
        self.assertEqual(r.returncode, 0)
        self.assertIn('Already running', r.stdout)
        self.assertEqual(self.calls_made(), [])                     # launcher not called again

    def test_failure_is_reported_when_port_never_opens(self):
        (self.dir / 'cowrie-env' / 'bin' / 'twistd').unlink()      # the original bug: twistd not found
        r = self.ctl('start')
        self.assertEqual(r.returncode, 1)
        self.assertIn('FAILED to start', r.stdout)

    def test_stale_pid_file_is_removed_before_start(self):
        pid = self.dir / 'var' / 'run' / 'cowrie.pid'
        write(pid, '999999\n')                                      # process from before a reboot
        r = self.ctl('start')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(pid.exists())

    def test_stop_and_status(self):
        self.ctl('start')
        self.assertEqual(self.ctl('status').returncode, 0)
        r = self.ctl('stop')
        self.assertEqual(r.returncode, 0); self.assertIn('Stopped', r.stdout)
        self.assertEqual(self.ctl('status').returncode, 3)
        self.assertIn('Not running', self.ctl('stop').stdout)        # stopping twice is harmless

    def test_not_installed(self):
        shutil.rmtree(self.dir)
        self.assertEqual(self.ctl('start').returncode, 2)


if __name__ == '__main__':
    unittest.main()
