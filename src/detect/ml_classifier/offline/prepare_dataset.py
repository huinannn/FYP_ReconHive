"""Offline modern-SSH dataset preparation — READ-ONLY.

Replays experiment PCAPs through ReconHive's OWN live feature extractor
(detect.live_monitor.feature_extractor), so every exported row carries exactly the
21 features, in the same order, that the live model sees — no separate / divergent
extraction. It then writes a labelled CSV with the features and SEPARATE metadata.

Design points (map to the task requirements):
- Ground truth comes from an explicit JSON MANIFEST (per-session campaign label +
  train/val/test split), never from folder names.
- Multiple PCAPs per session and multiple sessions are supported.
- Optional OpenSSH auth-log evidence is matched per (source IP, source port), so a
  flow records how many authentications failed / whether one succeeded INSIDE that one
  TCP connection. A single failed login is labelled 'failed_login' — never auto-HIGH.
- Campaign-level and per-flow labels are kept in separate columns.
- Overlapping captures / duplicate flows are de-duplicated by fingerprint.
- Metadata (5-tuple, timestamps, pcap filename, session id, split) is preserved.

It does NOT train models, run the app, touch the production train/predict code, or
modify the source PCAPs / auth logs. Run it offline to build a CSV for a later retrain.

Usage:
    PYTHONPATH=src .venv/bin/python -m detect.ml_classifier.offline.prepare_dataset \
        --manifest src/detect/ml_classifier/data/ssh/manifest.json \
        --base-dir . --out src/detect/ml_classifier/data/ssh/ssh_dataset.csv
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

# Reuse the live extractor UNCHANGED (same 21 features, same order, same flow lifecycle).
_SRC = Path(__file__).resolve().parents[3]
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
from detect.live_monitor import feature_extractor as fx

# Metadata columns written AFTER the 21 feature columns (features first, metadata separate).
# conn_id / subflow_index / direction_reversed group idle-split subflows back to ONE physical TCP
# connection and flag reverse-oriented subflows — metadata only, the 21 features are never touched.
META_COLUMNS = ["campaign_label", "flow_label", "auth_failures", "auth_success",
                "session_id", "scenario", "split", "src_ip", "src_port",
                "dst_ip", "dst_port", "protocol", "flow_start", "flow_end",
                "pcap_file", "flow_fingerprint",
                "conn_id", "subflow_index", "direction_reversed",
                "client_ip", "client_port", "auth_attributed"]

# OpenSSH auth line, e.g. "Failed password for invalid user root from 192.168.154.128 port 37812 ssh2"
AUTH_RE = re.compile(r"(Failed|Accepted)\s+password\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+"
                     r"(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)")
# rsyslog collapses identical lines: "message repeated 5 times: [ <the original message> ]".
# The original line is still printed once, so N here = N *additional* occurrences.
REPEAT_RE = re.compile(r"message repeated (\d+) times:\s*\[(.*?)\]")


def parse_auth_log(path):
    """OpenSSH auth log → {(src_ip, src_port): {'failures': n, 'success': bool, 'user': str}}.
    Several 'Failed password' lines sharing one source port = repeated auth attempts inside the
    same TCP connection (requirement 7). Handles rsyslog-compressed 'message repeated N times:
    [ ... ]' lines by adding N occurrences, without double counting the original."""
    evidence = {}

    def record(match, count):
        outcome, user, ip, port = match.group(1), match.group(2), match.group(3), int(match.group(4))
        entry = evidence.setdefault((ip, port), {"failures": 0, "success": False, "user": user})
        if outcome == "Failed":
            entry["failures"] += count
        else:
            entry["success"] = True

    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            rep = REPEAT_RE.search(line)
            if rep:                                   # compressed: add the N suppressed duplicates
                inner = AUTH_RE.search(rep.group(2))
                if inner:
                    record(inner, int(rep.group(1)))
                continue
            m = AUTH_RE.search(line)                  # ordinary single occurrence
            if m:
                record(m, 1)
    return evidence


def _pcap_packets(pcap_path):
    """Yield (ts, src, sport, dst, dport, proto, payload_len, flags) tuples from a PCAP, measuring
    payload exactly as the live capture path does (CIC padding rule, same header maths)."""
    from scapy.all import PcapReader, IP, TCP, UDP, Ether
    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue
            ip = pkt[IP]
            if TCP in pkt:
                l4 = pkt[TCP]; flags = str(l4.flags); l4_len = l4.dataofs * 4
            elif UDP in pkt:
                l4 = pkt[UDP]; flags = ""; l4_len = 8
            else:
                continue
            frame_len = len(pkt) if Ether in pkt else len(ip) + 14
            plen = fx.cic_payload_len(frame_len, ip.ihl * 4, l4_len)
            yield (float(pkt.time), ip.src, l4.sport, ip.dst, l4.dport, ip.proto, plen, flags)


def segment_flows(packets, idle_expiry=True):
    """Group pre-parsed packets into finished Flow objects through the SHARED live extractor.

    idle_expiry=True (default, LIVE-ACCURATE): the monitor's idle sweeper is reproduced from the
    capture clock — expire() runs at each packet's own timestamp BEFORE the packet is added — so a
    gap longer than IDLE_TIMEOUT splits the connection into CIC subflows exactly as live Shadow Mode
    / the production monitor would. (Previously expire() ran only once at the end, so a mid-capture
    idle gap never split offline, and the same connection became one LOW flow offline but a short,
    bursty first subflow — often MEDIUM — live. That was a segmentation mismatch, not a model error.)

    idle_expiry=False (legacy WHOLE-CONNECTION): idle expiry is applied only once at the end, so each
    TCP connection stays a single flow regardless of internal pauses. Kept for explicit comparison.

    The production extractor itself is untouched; this only controls WHEN expire() is invoked."""
    fx._flows.clear()
    flows = []
    last_ts = 0.0
    try:
        for ts, src, sport, dst, dport, proto, plen, flags in packets:
            if idle_expiry:
                flows.extend(fx.expire(ts))               # sweep idle flows at capture time, like live
            done = fx.add_packet(ts, src, sport, dst, dport, proto, plen, flags)
            if done is not None:
                flows.append(done)
            last_ts = ts
        flows.extend(fx.expire(last_ts + fx.IDLE_TIMEOUT + 1))   # flush flows still open at capture end
    finally:
        fx._flows.clear()
    return flows


def extract_flows(pcap_path, idle_expiry=True):
    """Replay one PCAP through the live extractor and return finished Flow objects. By default the
    idle sweeper is reproduced from packet timestamps so offline segmentation matches live capture
    (see segment_flows)."""
    return segment_flows(_pcap_packets(pcap_path), idle_expiry=idle_expiry)


def flow_label(auth, campaign_label, guess_threshold):
    """Per-flow ground truth — SEPARATE from the campaign label. Derived from auth evidence when
    present; a single failed login is 'failed_login', never assumed HIGH."""
    if auth is None:
        return "benign" if campaign_label == "benign" else "unlabelled"
    if auth["success"]:
        return "benign_login"
    if auth["failures"] >= guess_threshold:
        return "password_guessing"      # repeated failures in one connection → HIGH candidate
    if auth["failures"] >= 1:
        return "failed_login"           # one / few failures → NOT assumed malicious
    return "no_auth_record"


def flow_fingerprint(flow):
    """Stable id for a flow so overlapping captures don't count it twice."""
    feats = fx.compute_features(flow)
    key = (flow.proto, flow.src, flow.sport, flow.dst, flow.dport,
           round(flow.first, 3), len(flow.fwd_lens), len(flow.bwd_lens),
           sum(flow.fwd_lens), sum(flow.bwd_lens), round(feats["Flow Duration"], 1))
    return hashlib.sha1(repr(key).encode()).hexdigest()


def _norm_key(flow):
    """Direction-normalised identifier of the physical connection a subflow belongs to."""
    return (flow.proto,) + tuple(sorted([(flow.src, flow.sport), (flow.dst, flow.dport)]))


def annotate_connections(flows, pcap_file):
    """Group idle-split subflows of the SAME physical TCP connection and derive, per subflow:
      - conn_id: a stable id for the physical connection (direction-normalised 4-tuple within one
        PCAP), so subflows can be regrouped later (requirement 6);
      - client_ip/client_port: the connection's CLIENT, taken as the higher (ephemeral) port of the
        pair — stable regardless of which direction a subflow happens to start with;
      - direction_reversed: 1 when THIS subflow's forward direction is server→client (it started
        with a reverse-direction packet after an idle split), which flips its Fwd/Bwd features
        relative to the physical connection (requirement 2);
      - subflow_index: order within the connection (by start time);
      - auth_primary: True for exactly ONE subflow per connection — the earliest CLIENT-forward one —
        the only subflow that carries the connection's auth evidence, so one authentication event is
        never counted across several subflows (requirement 8).

    Pure metadata: the 21 features are not modified, nothing is re-oriented, no column is swapped,
    and the production extractor is not touched (requirements 3, 4). Deterministic and read-only."""
    groups = {}
    for i, f in enumerate(flows):
        groups.setdefault(_norm_key(f), []).append(i)
    ann = {}
    for key, idxs in groups.items():
        idxs.sort(key=lambda i: (flows[i].first, i))
        endpoints = [key[1], key[2]]
        client = max(endpoints, key=lambda e: e[1])          # ephemeral (higher) port = client
        conn_id = hashlib.sha1(repr((pcap_file, key)).encode()).hexdigest()[:16]
        # the auth-bearing subflow = earliest client-forward one; fall back to the earliest subflow
        forward = [i for i in idxs if (flows[i].src, flows[i].sport) == client]
        primary = forward[0] if forward else idxs[0]
        for sub_index, i in enumerate(idxs):
            f = flows[i]
            ann[i] = {
                "conn_id": conn_id, "subflow_index": sub_index,
                "direction_reversed": 0 if (f.src, f.sport) == client else 1,
                "client_ip": client[0], "client_port": client[1],
                "auth_primary": i == primary,
            }
    return ann


def build_rows(manifest, base_dir):
    """Turn a manifest into (rows, stats). Read-only. Rows = feature dict + metadata."""
    base = Path(base_dir)
    guess_threshold = int(manifest.get("guess_threshold", 3))
    rows, seen = [], set()
    stats = {"flows": 0, "duplicates": 0, "by_split": {}, "by_flow_label": {}, "warnings": []}
    pcap_owner, session_split = {}, {}
    for camp in manifest["campaigns"]:
        sid = camp["session_id"]; split = camp.get("split", "train")
        clabel = camp["campaign_label"]; scenario = camp.get("scenario", "")
        if session_split.get(sid, split) != split:
            stats["warnings"].append(f"session {sid} is in both '{session_split[sid]}' and '{split}' splits")
        session_split[sid] = split
        auth = parse_auth_log(base / camp["auth_log"]) if camp.get("auth_log") else None
        for rel in camp["pcaps"]:
            if rel in pcap_owner and pcap_owner[rel] != sid:
                stats["warnings"].append(f"pcap '{rel}' is used by sessions '{pcap_owner[rel]}' and '{sid}'")
            pcap_owner[rel] = sid
            flows = extract_flows(base / rel)
            ann = annotate_connections(flows, rel)
            for i, flow in enumerate(flows):
                fp = flow_fingerprint(flow)
                if fp in seen:
                    stats["duplicates"] += 1
                    continue
                seen.add(fp)
                a = ann[i]
                client_ep = (a["client_ip"], a["client_port"])
                # Auth evidence belongs to the PHYSICAL connection (keyed by its CLIENT, never the
                # subflow's possibly-reversed source) and is attributed to ONE subflow only, so a
                # single authentication event is not multiplied across idle-split subflows.
                ev = auth.get(client_ep) if (auth and a["auth_primary"]) else None
                attributed = 1 if ev else 0
                feats = fx.compute_features(flow)
                row = {name: feats[name] for name in fx.FEATURES}
                row.update({
                    "campaign_label": clabel,
                    "flow_label": flow_label(ev, clabel, guess_threshold),
                    "auth_failures": ev["failures"] if ev else "",
                    "auth_success": (1 if ev["success"] else 0) if ev else "",
                    "session_id": sid, "scenario": scenario, "split": split,
                    "src_ip": flow.src, "src_port": flow.sport,
                    "dst_ip": flow.dst, "dst_port": flow.dport, "protocol": flow.proto,
                    "flow_start": f"{flow.first:.6f}", "flow_end": f"{flow.last:.6f}",
                    "pcap_file": rel, "flow_fingerprint": fp,
                    "conn_id": a["conn_id"], "subflow_index": a["subflow_index"],
                    "direction_reversed": a["direction_reversed"],
                    "client_ip": a["client_ip"], "client_port": a["client_port"],
                    "auth_attributed": attributed,
                })
                rows.append(row)
                stats["flows"] += 1
                stats["by_split"][split] = stats["by_split"].get(split, 0) + 1
                fl = row["flow_label"]
                stats["by_flow_label"][fl] = stats["by_flow_label"].get(fl, 0) + 1
    return rows, stats


def dataset_columns():
    return list(fx.FEATURES) + META_COLUMNS


def write_csv(rows, out_path):
    columns = dataset_columns()
    with open(out_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    return columns


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline modern-SSH dataset prep (read-only)")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--base-dir", default=".", help="manifest paths are relative to this")
    args = ap.parse_args(argv)
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    rows, stats = build_rows(manifest, args.base_dir)
    write_csv(rows, args.out)
    print(f"flows written     : {stats['flows']}")
    print(f"duplicates skipped: {stats['duplicates']}")
    print(f"by split          : {stats['by_split']}")
    print(f"by flow label     : {stats['by_flow_label']}")
    for w in stats["warnings"]:
        print(f"WARNING: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
