# ============================================================
# feature_extractor.py — Group packets into flows and compute
# the same features as CIC-IDS2017 (CICFlowMeter).
# ============================================================
# A flow = all packets between two endpoints (IP:port ↔ IP:port, protocol).
# "Forward" = the direction of the flow's first packet (the initiator).
# A TCP flow ends on RST, on a clean close (both directions FIN + the final ACK),
# after IDLE_TIMEOUT without packets, or after ACTIVE_TIMEOUT; a fresh SYN on a
# reused 4-tuple finalises the old flow and starts a new one. Its features are
# then computed and sent to the model. (A single FIN no longer ends the flow —
# that split one SSH connection into several ML flows with wrong attribution.)
#
# Units and definitions follow the CIC-IDS2017 CSV columns:
#   times in microseconds, rates per second,
#   packet length = transport payload incl. Ethernet padding (frames < 60 bytes).
# CIC columns with known CICFlowMeter bugs (flag counts, header lengths,
# Packet Length Mean, Average Packet Size) and tool-specific ones
# (Init_Win_bytes, Destination Port) are deliberately not used.
# ============================================================
import threading
from statistics import mean

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s",
    "Flow IAT Mean", "Flow IAT Max", "Flow IAT Min",
    "Min Packet Length", "Max Packet Length",
    "Down/Up Ratio",
]

IDLE_TIMEOUT   = 5.0     # seconds without packets → flow finished
ACTIVE_TIMEOUT = 120.0   # CIC-IDS2017 flow timeout

_flows = {}
_lock  = threading.Lock()


class Flow:
    __slots__ = ("src", "sport", "dst", "dport", "proto", "first", "last",
                 "times", "fwd_lens", "bwd_lens", "packet_capture", "fin")

    def __init__(self, ts, src, sport, dst, dport, proto):
        self.src, self.sport, self.dst, self.dport, self.proto = src, sport, dst, dport, proto
        self.first = self.last = ts
        self.times, self.fwd_lens, self.bwd_lens = [], [], []
        self.packet_capture = None
        self.fin = 0   # bitmask of FIN seen per direction: 1 = forward, 2 = backward


def cic_payload_len(frame_len: int, ip_header_len: int, l4_header_len: int) -> int:
    """Payload length the way CICFlowMeter measured it: Ethernet frames shorter
    than 60 bytes are padded on the wire, and that padding counts as payload."""
    return max(frame_len, 60) - 14 - ip_header_len - l4_header_len


def add_packet(ts, src, sport, dst, dport, proto, payload_len, flags="", packet_bytes=None):
    """Add one packet to its flow. Returns a finished Flow ready to classify if this packet completed
    one, else None. TCP flows end on RST, on a clean FIN/FIN/ACK close, or on the active timeout; a
    single FIN does NOT end the flow (it waits for the other direction + final ACK, or the idle sweep)."""
    key = (proto,) + tuple(sorted([(src, sport), (dst, dport)]))
    with _lock:
        f = _flows.get(key)
        # TCP connection reuse: a fresh SYN (not SYN-ACK) on a 4-tuple whose previous flow already saw a
        # reply means the old connection is finished — finalise it and start a new flow for this SYN.
        reused = None
        if f is not None and proto == 6 and "S" in flags and "A" not in flags and f.bwd_lens:
            reused = _flows.pop(key); f = None
        if f is None:
            f = _flows[key] = Flow(ts, src, sport, dst, dport, proto)
        fwd = (src, sport) == (f.src, f.sport)
        (f.fwd_lens if fwd else f.bwd_lens).append(payload_len)
        f.times.append(ts)
        if packet_bytes is not None:
            from detect.live_monitor import packet_store
            if packet_store.PCAP_ENABLED:
                if f.packet_capture is None:
                    f.packet_capture = packet_store.PacketBuffer()
                f.packet_capture.add(ts, packet_bytes)
        f.last = ts
        done = None
        if proto == 6:
            if "R" in flags:                 # reset → the connection is dead now
                done = _flows.pop(key)
            elif "F" in flags:               # FIN this direction; keep the flow until the other side closes
                f.fin |= 1 if fwd else 2
            elif f.fin == 3:                 # both directions already FIN'd → this trailing ACK closes it cleanly
                done = _flows.pop(key)
        if done is None and ts - f.first >= ACTIVE_TIMEOUT:
            done = _flows.pop(key)
        return reused or done


def expire(now: float) -> list:
    """Remove and return flows idle for longer than IDLE_TIMEOUT."""
    with _lock:
        done = [k for k, f in _flows.items() if now - f.last >= IDLE_TIMEOUT]
        return [_flows.pop(k) for k in done]


def compute_features(f: Flow) -> dict:
    fwd, bwd = f.fwd_lens, f.bwd_lens
    n_f, n_b = len(fwd), len(bwd)
    dur_us = (f.last - f.first) * 1e6
    dur_s  = dur_us / 1e6
    iats   = [(b - a) * 1e6 for a, b in zip(f.times, f.times[1:])]
    lens   = fwd + bwd
    rate   = lambda x: x / dur_s if dur_s > 0 else 0.0
    return {
        "Flow Duration":               dur_us,
        "Total Fwd Packets":           n_f,
        "Total Backward Packets":      n_b,
        "Total Length of Fwd Packets": sum(fwd),
        "Total Length of Bwd Packets": sum(bwd),
        "Fwd Packet Length Max":       max(fwd) if fwd else 0,
        "Fwd Packet Length Min":       min(fwd) if fwd else 0,
        "Fwd Packet Length Mean":      mean(fwd) if fwd else 0.0,
        "Bwd Packet Length Max":       max(bwd) if bwd else 0,
        "Bwd Packet Length Min":       min(bwd) if bwd else 0,
        "Bwd Packet Length Mean":      mean(bwd) if bwd else 0.0,
        "Flow Bytes/s":                rate(sum(lens)),
        "Flow Packets/s":              rate(n_f + n_b),
        "Fwd Packets/s":               rate(n_f),
        "Bwd Packets/s":               rate(n_b),
        "Flow IAT Mean":               mean(iats) if iats else 0.0,
        "Flow IAT Max":                max(iats) if iats else 0.0,
        "Flow IAT Min":                min(iats) if iats else 0.0,
        "Min Packet Length":           min(lens) if lens else 0,
        "Max Packet Length":           max(lens) if lens else 0,
        "Down/Up Ratio":               n_b // n_f if n_f else 0,
    }


def get_ml_vector(features: dict) -> list:
    """Feature values in the fixed order used for training (FEATURES)."""
    return [features[name] for name in FEATURES]
