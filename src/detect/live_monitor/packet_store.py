"""Bounded live IPv4 evidence. PCAP contains actual captured IP bytes, never reconstructed features."""
import io
import math
import os
from collections import deque
from pathlib import Path
import re
import struct
import threading
import time
import uuid
from config import PCAP_DIR, PCAP_ENABLED
from database import db

BUFFER_BYTES = 32 * 1024 * 1024
FLOW_BYTES = 2 * 1024 * 1024
FLOW_PACKETS = 2000
DISK_BYTES = 100 * 1024 * 1024
FILE_COUNT = 1000
KEEP_SECONDS = 30 * 24 * 3600   # keep PCAP evidence 30 days, aligned with the flow retention (KEEP_FLOWS_DAYS); size caps below still bound disk use
_used = 0
_lock = threading.RLock()
_last_cleanup = 0
_NAME = re.compile(r'^[0-9a-f]{32}\.pcap$')

# Bounded forensic sampling of trivial PortScan probes (SYN/RST): one port scan keeps only a few
# representative capture files per source IP instead of hundreds of near-identical ones. The flow
# row + 21 features are still logged — detection is unchanged; only redundant PCAP evidence is capped.
PROBE_MAX_PACKETS = 3        # a SYN(+RST) probe
PROBE_MAX_PAYLOAD = 64       # bytes (a probe carries ~0-6 payload bytes)
PROBE_PCAP_PER_IP = 5        # keep this many probe PCAPs per source IP …
PROBE_PCAP_WINDOW = 120.0    # … within this rolling window (same gap as a scan session)
_probe_pcaps = {}            # src_ip -> deque[timestamps of PRESERVED probe PCAPs] (in-memory)


def _is_probe_flow(flow):
    """A tiny no-payload flow typical of a port-scan probe (1 SYN out, maybe 1 RST back)."""
    n = len(flow.fwd_lens) + len(flow.bwd_lens)
    return n <= PROBE_MAX_PACKETS and (sum(flow.fwd_lens) + sum(flow.bwd_lens)) <= PROBE_MAX_PAYLOAD


class PacketBuffer:
    def __init__(self):
        self.packets = []
        self.size = 0

    def add(self, ts, raw):
        global _used
        if raw is None or not math.isfinite(ts) or ts < 0 or ts >= 2**32:
            return
        raw = bytes(raw)
        if not raw or len(raw) > 65535:
            return
        cost = len(raw) + 48
        with _lock:
            if len(self.packets) >= FLOW_PACKETS or self.size + cost > FLOW_BYTES or _used + cost > BUFFER_BYTES:
                return
            self.packets.append((ts, raw))
            self.size += cost
            _used += cost

    def release(self):
        global _used
        with _lock:
            _used -= self.size
            self.size = 0
            self.packets.clear()


def _path(name):
    if not _NAME.fullmatch(name):
        raise ValueError('Invalid capture filename')
    root = Path(PCAP_DIR).resolve()
    path = root / name
    if path.resolve().parent != root or path.is_symlink():
        raise ValueError('Invalid capture location')
    return path


def _remove(row):
    _path(row['filename']).unlink(missing_ok=True)
    db.execute('DELETE FROM flow_pcaps WHERE flow_id = ?', (row['flow_id'],))


def cleanup(force=False):
    global _last_cleanup
    with _lock:
        now = time.time()
        if not force and now - _last_cleanup < 60:
            return
        for row in db.query('SELECT * FROM flow_pcaps ORDER BY created'):
            if row['created'] < now - KEEP_SECONDS or not _path(row['filename']).is_file() or not db.query_one('SELECT id FROM flows WHERE id = ?', (row['flow_id'],)):
                _remove(row)
        root = Path(PCAP_DIR)
        if root.is_dir():
            known = {r['filename'] for r in db.query('SELECT filename FROM flow_pcaps')}
            for file in root.glob('*.pcap'):
                if _NAME.fullmatch(file.name) and file.name not in known:
                    _path(file.name).unlink(missing_ok=True)
        _last_cleanup = now


def preserve(flow_id, flow, attack_type=None):
    """Called only for Medium/High live flows. Store PCAP before alert handling. Confirmed PortScan
    probe flows are sampled: at most PROBE_PCAP_PER_IP representative PCAPs per source IP per window.
    Other attack types and non-trivial flows are always preserved (unchanged)."""
    if not PCAP_ENABLED or not flow.packet_capture or not flow.packet_capture.packets:
        return
    probe = (attack_type == 'PortScan') and _is_probe_flow(flow)
    with _lock:
        cleanup()
        if probe:                                   # bounded sampling, decided under the lock
            now = time.time()
            dq = _probe_pcaps.setdefault(flow.src, deque())
            while dq and now - dq[0] > PROBE_PCAP_WINDOW:
                dq.popleft()
            if len(dq) >= PROBE_PCAP_PER_IP:
                return                               # enough representative probe PCAPs for this IP
        packets = flow.packet_capture.packets
        payload = io.BytesIO()
        # LINKTYPE_RAW (101): real IPv4 bytes without invented Ethernet headers.
        payload.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for ts, raw in packets:
            seconds = int(ts)
            micros = min(999999, max(0, int((ts-seconds)*1000000)))
            payload.write(struct.pack('<IIII', seconds, micros, len(raw), len(raw)))
            payload.write(raw)
        data = payload.getvalue()
        if len(data) > DISK_BYTES:
            return
        rows = db.query('SELECT * FROM flow_pcaps ORDER BY created')
        total = sum(r['file_bytes'] for r in rows)
        while rows and (total + len(data) > DISK_BYTES or len(rows) >= FILE_COUNT):
            old = rows.pop(0)
            _remove(old)
            total -= old['file_bytes']
        root = Path(PCAP_DIR)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        name = uuid.uuid4().hex + '.pcap'
        path = _path(name)
        try:
            with path.open('xb') as output:
                os.chmod(path, 0o600)
                output.write(data)
            db.execute('''INSERT INTO flow_pcaps(flow_id,filename,created,first_packet,last_packet,packets,flow_packets,file_bytes)
                VALUES(?,?,?,?,?,?,?,?)''', (flow_id, name, time.time(), packets[0][0], packets[-1][0],
                len(packets), len(flow.times), len(data)))
            if probe:
                dq.append(time.time())              # count only this successfully preserved probe PCAP
        except Exception:
            path.unlink(missing_ok=True)
            raise


def info(flow_id):
    cleanup()
    row = db.query_one('SELECT * FROM flow_pcaps WHERE flow_id = ?', (flow_id,))
    if not row or row['created'] < time.time() - KEEP_SECONDS or not _path(row['filename']).is_file():
        return {'available': False, 'reason': 'No retained live packets. Demo/older flows are not reconstructed.'}
    return {'available': True, 'partial': row['packets'] < row['flow_packets'],
            'packets': row['packets'], 'flow_packets': row['flow_packets'], 'bytes': row['file_bytes'],
            'first_packet': row['first_packet'], 'last_packet': row['last_packet'],
            'expires': row['created'] + KEEP_SECONDS}


def download(flow_id):
    with _lock:
        meta = info(flow_id)
        if not meta['available']:
            return None
        row = db.query_one('SELECT filename FROM flow_pcaps WHERE flow_id = ?', (flow_id,))
        return _path(row['filename']).read_bytes()
