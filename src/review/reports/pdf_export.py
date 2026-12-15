"""Render the existing self-contained report HTML to an actual PDF attachment."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def to_pdf(html):
    candidates = [os.environ.get('CHROME_BIN'), shutil.which('chromium'),
                  shutil.which('chromium-browser'), shutil.which('google-chrome'),
                  'C:/Program Files/Google/Chrome/Application/chrome.exe',
                  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe']
    browser = next((p for p in candidates if p and Path(p).is_file()), None)
    if not browser:
        raise ValueError('PDF email requires Chrome or Chromium on the backend host. Choose HTML or Excel, or configure CHROME_BIN.')
    with tempfile.TemporaryDirectory(prefix='reconhive-pdf-') as folder:
        folder = Path(folder)
        source, target = folder / 'report.html', folder / 'report.pdf'
        source.write_text(html, encoding='utf-8')
        # '--no-sandbox': Ubuntu 24.04 restricts unprivileged user namespaces, so the Chrome sandbox
        # can't start without it. The input HTML is our own generated report, not untrusted content.
        args = [browser, '--headless=new', '--disable-gpu', '--no-first-run', '--no-sandbox',
                '--disable-crash-reporter', '--no-pdf-header-footer',
                f'--print-to-pdf={target}', source.as_uri()]
        env = {**os.environ}
        if os.name == 'nt':
            args.insert(-2, f'--user-data-dir={folder / "profile"}')   # works on Windows and keeps the dev machine's real Chrome profile untouched
        else:
            # Chrome 158 headless on Linux crashes with "Failed to create headless user data directory
            # container" when given --user-data-dir. Point HOME at this temp folder instead so its
            # default profile is created here and isolated per call.
            env['HOME'] = str(folder)
        try:
            subprocess.run(args, capture_output=True, timeout=180, check=True, env=env,
                           creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError('Unable to create the PDF attachment. Check the backend browser setup or choose HTML.') from exc
        content = target.read_bytes() if target.exists() else b''
        if not content.startswith(b'%PDF-'):
            raise ValueError('The browser did not produce a PDF attachment. Choose HTML or check the backend browser setup.')
        return content
