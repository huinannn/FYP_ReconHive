"""Bounded query inspection: libinjection for SQL injection, plus conservative pattern checks for
XSS, path traversal and command injection. Application-layer only (not ML); plain HTTP query values."""
import ctypes
import hashlib
import json
import re
from urllib.parse import parse_qsl,urlsplit,unquote_plus
from .build_native import library_path

# High-signal patterns (validated for 0 false positives on benign query values). Each matched value
# becomes a Web Attack finding of the given subtype, reported alongside libinjection's SQL injection.
_XSS=re.compile(r'<\s*/?\s*(script|svg|img|iframe|body|object|embed|details|marquee|input)\b[^>]*|javascript:|vbscript:|on(error|load|click|mouseover|focus|submit|toggle|animationstart)\s*=',re.I)
_TRAV=re.compile(r'\.\.[\\/]|%2e%2e(%2f|%5c|/|\\)|/etc/(passwd|shadow)|boot\.ini|\\windows\\|%2f%2e%2e',re.I)
_CMDI=re.compile(r'(?:[;&|]|\|\||&&|\$\(|`)\s*/?(?:bin/)?(?:cat|ls|id|whoami|uname|wget|curl|ncat|nc|bash|sh|pwd|ifconfig|ping|chmod|echo)\b|\$\([^)]+\)|`[^`]+`',re.I)
PATTERN_CHECKS=[('XSS',_XSS),('Path Traversal',_TRAV),('Command Injection',_CMDI)]


class SQLDetector:
    def __init__(self):
        path=library_path()
        manifest=json.loads(path.with_suffix('.json').read_text())
        if hashlib.sha256(path.read_bytes()).hexdigest()!=manifest['sha256']:
            raise RuntimeError('Native HTTP parser integrity check failed')
        self.lib=ctypes.CDLL(str(path))
        self.lib.libinjection_sqli.argtypes=[ctypes.c_char_p,ctypes.c_size_t,ctypes.c_char_p]
        self.lib.libinjection_sqli.restype=ctypes.c_int
        self.lib.libinjection_version.restype=ctypes.c_char_p
        self.version=self.lib.libinjection_version().decode('ascii')
        if self.version!=manifest['expected_version']:raise RuntimeError('Unexpected HTTP parser version')

    def inspect(self,uri):
        if len(uri)>8192:return {'status':'unsupported','reason':'uri_limit'}
        try:
            parsed=urlsplit(uri)
            fields=parse_qsl(parsed.query,keep_blank_values=True,max_num_fields=64)
        except ValueError:return {'status':'unsupported','reason':'query_format'}
        findings=[]
        for name,value in fields:
            for candidate in sorted({value,unquote_plus(value)}):
                encoded=candidate.encode('utf-8')
                if len(encoded)>16384:return {'status':'unsupported','reason':'parameter_limit'}
                fingerprint=ctypes.create_string_buffer(32)
                result=self.lib.libinjection_sqli(encoded,len(encoded),fingerprint)
                if result not in (0,1):return {'status':'error','reason':'parser_error'}
                if result==1:
                    item={'parameter':name[:64],'subtype':'SQL Injection','fingerprint':fingerprint.value.decode('ascii')}
                    if item not in findings:findings.append(item)
                for subtype,rx in PATTERN_CHECKS:
                    match=rx.search(candidate)
                    if match:
                        item={'parameter':name[:64],'subtype':subtype,'match':match.group(0)[:80]}
                        if item not in findings:findings.append(item)
        return {'status':'inspected','endpoint':parsed.path[:256] or '/',
                'findings':findings,'source':'http_libinjection','parser_version':self.version}
