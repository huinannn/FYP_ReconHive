"""Local, read-only checks. No repair commands or user-supplied shell input."""
import ipaddress
import shlex
import shutil
import subprocess
import sys
import time
from config import HONEYPOT_LOG, HONEYPOT_PORT, REAL_SSH_PORT
from database import db
from settings.routes import _port_listening


def _rule_sources(text):
    sources = set()
    for line in text.splitlines():
        try:
            parts = shlex.split(line)
            if len(parts) % 2:
                continue
            pairs = dict(zip(parts[::2], parts[1::2]))
            if pairs.pop('-m', 'tcp') != 'tcp':
                continue
            target = pairs.pop('--to-ports', pairs.pop('--to-port', None))
            source = pairs.pop('-s', None)
            if pairs != {'-A': 'PREROUTING', '-p': 'tcp', '--dport': str(REAL_SSH_PORT), '-j': 'REDIRECT'} or target != str(HONEYPOT_PORT):
                continue
            network = ipaddress.ip_network(source, strict=False)
            if network.num_addresses == 1:
                sources.add(str(network.network_address))
        except (ValueError, TypeError):
            continue
    return sources


def honeypot_checks():
    checks = []
    listening = _port_listening(HONEYPOT_PORT)
    checks.append(dict(name=f'TCP port {HONEYPOT_PORT}', status='Unknown' if listening is None else 'Pass' if listening else 'Fail',
                       detail='Unable to inspect listening sockets.' if listening is None else 'A TCP listener is present; this alone does not identify Cowrie.' if listening else 'No TCP listener found on the configured Cowrie port.'))
    try:
        with open(HONEYPOT_LOG, 'rb') as stream:
            stream.read(1)
        checks.append(dict(name='Cowrie log', status='Pass', detail='Configured log file is readable.'))
    except OSError as error:
        checks.append(dict(name='Cowrie log', status='Fail', detail='Configured log file is missing or unreadable ('+type(error).__name__+').'))
    expected = [r['ip'] for r in db.query('SELECT ip FROM redirects WHERE released IS NULL')]
    binary = shutil.which('iptables') if sys.platform.startswith('linux') else None
    rule = dict(name=f'SSH {REAL_SSH_PORT} → Cowrie {HONEYPOT_PORT}', status='Unknown', detail='Linux iptables is unavailable on this host.')
    if binary:
        try:
            result = subprocess.run([binary, '-w', '2', '-t', 'nat', '-S', 'PREROUTING'],
                                    capture_output=True, text=True, timeout=5, shell=False)
            if result.returncode:
                rule['detail'] = 'Unable to read NAT rules; check firewall permissions or backend availability.'
            else:
                sources = _rule_sources(result.stdout)
                missing = [ip for ip in expected if ip not in sources]
                if not expected:
                    rule['detail'] = 'NAT rules were readable. No active redirect records to verify; rules are created per IP when the response policy triggers.'
                elif missing:
                    rule.update(status='Fail', detail=f'{len(missing)} of {len(expected)} recorded active IPs have no matching redirect rule. Examples: '+', '.join(missing[:5]))
                else:
                    rule.update(status='Pass', detail=f'Matching per-IP rules found for all {len(expected)} active redirect records. End-to-end packet delivery is not tested.')
        except (OSError, subprocess.TimeoutExpired):
            rule['detail'] = 'NAT rule inspection failed or timed out.'
    checks.append(rule)
    recommendations = []
    if listening is False:
        recommendations.append('Check that Cowrie is started and configured to listen on the expected port.')
    if checks[1]['status'] == 'Fail':
        recommendations.append('Check the configured Cowrie JSON log path and file permissions.')
    if rule['status'] == 'Fail':
        recommendations.append('Review the recorded redirects and firewall configuration on the ReconHive host.')
    if any(c['status'] == 'Unknown' for c in checks):
        recommendations.append('Unknown checks need verification on the EC2 host with the required permissions.')
    return dict(checks=checks, recommendations=recommendations, checked_at=time.time())
