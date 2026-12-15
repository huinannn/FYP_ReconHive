# monitor.py — Live packet capture (Scapy) → flows → ML
# Packets → flows → 21 CIC-IDS2017 features → ML model → Low / Medium / High.
# The ML result alone decides what happens:
#   HIGH   → dashboard alert + standard email if the configured score permits;
#            RedirectRule separately decides honeypot response + containment email.
#   MEDIUM → alert (at most once a minute per IP), keep monitoring;
#            persistent reconnaissance (many MEDIUM flows in a short time) → redirect to honeypot
#            early, before the exploit stage (pre-exploit mitigation)
#   LOW    → logged only
import time, threading
from collections import defaultdict, deque
import config
from config import MONITOR_INTERFACE, EXCLUDED_PORTS
from detect.live_monitor.feature_extractor import add_packet, expire, compute_features, get_ml_vector, cic_payload_len
from detect.ml_classifier.predictor import predict
from database.log_handler          import log_traffic, log_alert, mark_redirected
from respond.honeypot.honeypot_redirect  import redirect_ip, is_redirected
from respond.ip_manager.ip_lists          import is_whitelisted
from respond.alerts.email_sender          import send_alert_email
from detect.http_inspection import runtime as http_inspection

REDIRECT_AFTER_HIGH = 3      # HIGH flows needed before an IP is redirected …
HIGH_WINDOW         = 60     # … within this many seconds (one misjudged flow is not enough)
SLOW_MIN_HIGH       = 5      # slow ("low-and-slow") attackers: this many HIGH flows …
SLOW_WINDOW         = 3600   # … within this many seconds …
SLOW_MIN_SHARE      = 0.5    # … that are at least this share of the IP's flows (a busy normal client's few misjudged flows don't count)
RECON_MIN_MEDIUM    = 20     # persistent reconnaissance: this many MEDIUM (scanning) flows …
RECON_WINDOW        = 600    # … within this many seconds → honeypot before any exploit (a one-off scanner stays monitored)
MEDIUM_ALERT_EVERY  = 60     # seconds between MEDIUM alerts for the same IP
PROTO_NAMES = {6: "TCP", 17: "UDP"}

class RedirectRule:
    """When an IP goes to the honeypot (live capture and demo_data.py use the same rule):
    burst = REDIRECT_AFTER_HIGH HIGH flows within HIGH_WINDOW s (brute force, DoS);
    slow  = SLOW_MIN_HIGH HIGH flows within SLOW_WINDOW s, at least SLOW_MIN_SHARE of that IP's flows;
    recon = RECON_MIN_MEDIUM MEDIUM flows within RECON_WINDOW s (persistent scanning, before an exploit)."""
    def __init__(self):
        self.high = defaultdict(deque)     # per IP: times of recent HIGH flows
        self.medium = defaultdict(deque)   # per IP: times of recent MEDIUM (reconnaissance) flows
        self.recent = defaultdict(deque)   # per IP: (time, is HIGH) of every flow in the last SLOW_WINDOW

    def add(self, ip, level, ts):
        """Record one rated flow. Returns why the IP should be redirected now, or None."""
        r = self.recent[ip]; r.append((ts, level == "high"))
        while r and ts - r[0][0] > SLOW_WINDOW: r.popleft()
        if level == "medium":
            m = self.medium[ip]; m.append(ts)
            while m and ts - m[0] > RECON_WINDOW: m.popleft()
            return f"persistent reconnaissance: {len(m)} Medium flows in {RECON_WINDOW // 60} min" if len(m) >= RECON_MIN_MEDIUM else None
        if level != "high": return None
        q = self.high[ip]; q.append(ts)
        while q and ts - q[0] > HIGH_WINDOW: q.popleft()
        if len(q) >= REDIRECT_AFTER_HIGH: return f"{len(q)} HIGH flows in {HIGH_WINDOW} s"
        highs = sum(h for _, h in r)
        if highs >= SLOW_MIN_HIGH and highs / len(r) >= SLOW_MIN_SHARE:
            return f"slow attack: {highs} of {len(r)} flows HIGH in {SLOW_WINDOW // 60} min"
        return None


_running = False
_lock = threading.Lock()
_rule = RedirectRule()
_last_medium_alert = {}
_local_ips = set()           # flows started by this host itself are not classified
capture_status = {"running": False, "error": None}

# ── Packet → flow → prediction ─────────────────────────────────
def process_packet(ts, src, sport, dst, dport, proto, payload_len, flags="", packet_bytes=None):
    if proto == 6 and (sport in EXCLUDED_PORTS or dport in EXCLUDED_PORTS):
        return   # dashboard management traffic (port 5000): not part of the detection scope
    if src not in _local_ips:
        http_inspection.observe(ts,src,sport,dst,dport,proto,packet_bytes)
    flow = add_packet(ts, src, sport, dst, dport, proto, payload_len, flags, packet_bytes=packet_bytes)
    if flow: _classify(flow)

def _classify(flow):
    try:
        _rate_flow(flow)
    except Exception as e:   # one bad flow must never stop packet capture
        print(f"[MONITOR] error rating flow from {flow.src}: {type(e).__name__}: {e}")
    finally:
        if flow.packet_capture:
            flow.packet_capture.release()

def _rate_flow(flow):
    if flow.src in _local_ips: return
    feats  = compute_features(flow)
    result = predict(get_ml_vector(feats), feats)
    flow_id = log_traffic(flow.src, flow.dport, PROTO_NAMES.get(flow.proto, "OTHER"), result,
                features=feats,
                pkts=len(flow.fwd_lens) + len(flow.bwd_lens),
                nbytes=sum(flow.fwd_lens) + sum(flow.bwd_lens))
    http_inspection.link_flow(flow,flow_id)
    if result['risk_level'] in ('medium', 'high'):
        try:
            from detect.live_monitor.packet_store import preserve
            preserve(flow_id, flow, result.get('attack_type'))
        except Exception as error:
            print(f'[MONITOR] PCAP evidence not saved: {type(error).__name__}')
    _act_on(flow.src, result, feats, flow_id)

def _act_on(src_ip, result, feats=None, flow_id=None):
    # Complete response decisions first: the triggering flow gets containment
    # mail instead of a second standard High-risk email. Existing response rules
    # do not depend on notification eligibility or delivery.
    event = _respond_to_flow(src_ip, result, feats, flow_id)
    if event:
        why, ok = event
        threading.Thread(target=send_alert_email, daemon=True,
                         args=(src_ip, result, feats, why, ok),
                         kwargs={'flow_id': flow_id, 'event_type': 'containment'}).start()
    elif (flow_id is not None and result['risk_level'] == 'high'
          and not config.DETECTION_ONLY and not is_whitelisted(src_ip)):
        threading.Thread(target=send_alert_email, daemon=True,
                         args=(src_ip, result, feats),
                         kwargs={'flow_id': flow_id, 'event_type': 'high_risk'}).start()


def _respond_to_flow(src_ip, result, feats=None, flow_id=None):
    level, now, recon, mitigate = result["risk_level"], time.time(), False, False
    with _lock:
        why = _rule.add(src_ip, level, now)
        if level == "high":
            if is_redirected(src_ip): return                 # already in the honeypot: no repeat
            # Redirect + email fire ONLY on a real burst (REDIRECT_AFTER_HIGH in HIGH_WINDOW),
            # never for a whitelisted IP or in detection-only mode.
            mitigate = bool(why) and not is_whitelisted(src_ip) and not config.DETECTION_ONLY
            if not mitigate:
                # Every other HIGH flow still raises a visible alert + dashboard pop-up (so HIGH is never
                # quieter than MEDIUM), at most once a minute per IP to avoid flooding.
                if now - _last_medium_alert.get(("high", src_ip), 0) < MEDIUM_ALERT_EVERY: return
                _last_medium_alert[("high", src_ip)] = now
        elif level == "medium":
            recon = bool(why) and not is_redirected(src_ip) and not is_whitelisted(src_ip)
            if not recon:
                if now - _last_medium_alert.get(src_ip, 0) < MEDIUM_ALERT_EVERY: return
                _last_medium_alert[src_ip] = now
        else:
            return
    if level == "high":
        if mitigate:
            ok = redirect_ip(src_ip)   # only honest on the real iptables result
            if ok:
                mark_redirected(src_ip)
                log_alert(src_ip, "high", f"HIGH RISK — {src_ip} redirected to honeypot ({why})", result["explanation"], flow_id=flow_id)
            else:
                log_alert(src_ip, "high", f"HIGH RISK — {src_ip} detected but honeypot redirect FAILED — not contained ({why})", result["explanation"], flow_id=flow_id)
            return why, ok
        elif is_whitelisted(src_ip):   # trusted: alerted + popped, never redirected or emailed
            log_alert(src_ip, "high", f"HIGH RISK — {src_ip} is whitelisted: monitored only, not redirected",
                      result["explanation"], flow_id=flow_id)
        elif config.DETECTION_ONLY:    # detection-only: dashboard alert + pop-up, no redirect / no email
            log_alert(src_ip, "high", f"HIGH RISK — {src_ip} detected (DETECTION-ONLY: no redirect, no email)",
                      result["explanation"], flow_id=flow_id)
        else:                          # HIGH below the redirect threshold: visible alert + pop-up, no redirect yet
            log_alert(src_ip, "high", f"HIGH RISK — {src_ip} detected — monitoring "
                      f"(honeypot redirect after {REDIRECT_AFTER_HIGH} HIGH in {HIGH_WINDOW}s)",
                      result["explanation"], flow_id=flow_id)
        return
    if recon:   # pre-exploit mitigation: a persistent scanner meets the honeypot before it attacks
        if config.DETECTION_ONLY:
            log_alert(src_ip, "medium", f"MEDIUM RISK — {src_ip} scanning detected (DETECTION-ONLY: no redirect) ({why})",
                      result["explanation"], flow_id=flow_id)
            return
        if redirect_ip(src_ip):
            mark_redirected(src_ip)
            log_alert(src_ip, "medium", f"MEDIUM RISK — {src_ip} redirected to honeypot ({why})", result["explanation"], flow_id=flow_id)
        else:
            log_alert(src_ip, "medium", f"MEDIUM RISK — {src_ip} scanning detected but honeypot redirect FAILED ({why})", result["explanation"], flow_id=flow_id)
    else:
        log_alert(src_ip, "medium", f"MEDIUM RISK — {src_ip} under monitoring", result["explanation"], flow_id=flow_id)

def _sweeper():
    """Flows without FIN/RST finish after IDLE_TIMEOUT — classify them too."""
    while _running:
        http_inspection.expire(time.time())
        for flow in expire(time.time()):
            _classify(flow)
        try:
            from detect.live_monitor.packet_store import cleanup
            cleanup()
        except Exception as error:
            print(f'[MONITOR] PCAP cleanup unavailable: {type(error).__name__}')
        time.sleep(1)

# ── Real Scapy capture ─────────────────────────────────────────
def _start_real_capture():
    from scapy.all import sniff, Ether, IP, TCP, UDP
    import psutil, socket
    _local_ips.update(a.address for addrs in psutil.net_if_addrs().values()
                      for a in addrs if a.family == socket.AF_INET)
    def handle(pkt):
        if IP not in pkt: return
        ip = pkt[IP]
        if TCP in pkt:   l4 = pkt[TCP]; flags = str(l4.flags); l4_len = l4.dataofs * 4
        elif UDP in pkt: l4 = pkt[UDP]; flags = "";            l4_len = 8
        else: return
        frame_len = len(pkt) if Ether in pkt else len(ip) + 14
        process_packet(float(pkt.time), ip.src, l4.sport, ip.dst, l4.dport, ip.proto,
                       cic_payload_len(frame_len, ip.ihl * 4, l4_len), flags, packet_bytes=bytes(ip))
    sniff(iface=MONITOR_INTERFACE, prn=handle, store=False)

def _capture_thread():
    try:
        capture_status["running"] = True
        _start_real_capture()
    except Exception as e:   # e.g. Scapy missing, no root/admin rights, wrong interface
        capture_status["error"] = f"{type(e).__name__}: {e}"
        print(f"[MONITOR] Packet capture not running - {capture_status['error']}")
    finally:
        capture_status["running"] = False

def start():
    global _running
    _running = True
    threading.Thread(target=_capture_thread, daemon=True).start()
    threading.Thread(target=_sweeper, daemon=True).start()
    # one line only: "Capturing on …" once capture has really started, or the error from _capture_thread
    threading.Timer(3, lambda: capture_status["running"] and print(f"[MONITOR] Capturing on interface {MONITOR_INTERFACE}")).start()

def stop():
    global _running
    _running = False
