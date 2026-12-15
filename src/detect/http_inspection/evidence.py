"""Bounded request evidence, without authentication headers or secret query values."""
import re
from urllib.parse import unquote_plus, urlsplit

SECRET = re.compile(r'password|passwd|pwd|secret|token|auth|cookie|session|api.?key|signature|credential', re.I)


def request_snapshot(uri, method, version):
    parsed = urlsplit(uri)
    parts, parameters = [], []
    modified = False
    for pair in parsed.query.split('&')[:64] if parsed.query else []:
        key, sep, value = pair.partition('=')
        name = unquote_plus(key)
        hidden = bool(SECRET.search(name))
        decoded = unquote_plus(value)
        clipped = len(pair) > 512 or len(decoded) > 512 or len(name) > 64
        safe = key[:192] + '=%5BREDACTED%5D' if hidden else pair[:512]
        parts.append(safe)
        parameters.append({'name': name[:64], 'value': '[REDACTED]' if hidden else decoded[:512],
                           'redacted': hidden, 'truncated': clipped})
        modified |= hidden or clipped
    target = parsed.path + ('?' + '&'.join(parts) if parts else '')
    modified |= len(target) > 4096
    target = target[:4096]
    return {'request_line': f'{method} {target} {version}', 'request_target': target,
            'parameters': parameters, 'modified': modified,
            'scope': 'Query only; headers and body are not stored'}
