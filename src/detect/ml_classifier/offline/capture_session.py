"""Isolated-VMware SSH capture helper — READ-ONLY toward production, operator-driven.

Records ONE experiment session at a time: a tcpdump PCAP of Kali↔Ubuntu SSH traffic on a
chosen interface, the matching OpenSSH auth-log window, and metadata — then appends a manifest
entry that `prepare_dataset.py` can consume directly.

It does NOT generate SSH attacks / run Hydra (you run those manually from Kali between start and
stop), does NOT run the ReconHive app, and does NOT touch the model, extractor, training scripts,
mitigation, DB or AWS config. Captures must stay inside the isolated lab.

Flow:
    sudo ... capture_session.py start --scenario password_guessing --split train \
        --attacker 192.168.154.128 --target 192.168.154.129
    # (now run your SSH / failed-login / guessing attempts from Kali, by hand)
    sudo ... capture_session.py stop <session_id>

The pure helpers (id generation, BPF build, auth-window filter, manifest entry, duplicate
detection) are importable and unit-tested; the tcpdump start/stop is a thin subprocess wrapper.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# scenario → default campaign label. A single failed login is a BENIGN campaign, not an attack.
SCENARIOS = {
    "quick_login":          "benign",
    "interactive_login":    "benign",
    "isolated_failed_auth": "benign",
    "password_guessing":    "attack",
}
SPLITS = ("train", "val", "test")
DEFAULT_IFACE = "ens33"
DEFAULT_OUT = "src/detect/ml_classifier/data/ssh"
DEFAULT_AUTH_LOG = "/var/log/auth.log"

_AUTH_LINE = re.compile(r"sshd.*\b(Failed|Accepted)\s+password\b")


def make_session_id(scenario, now=None):
    """Unique id per experiment: scenario + UTC timestamp + random suffix."""
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d%H%M%S")
    return f"ssh_{scenario}_{stamp}_{secrets.token_hex(2)}"


def build_tcpdump_cmd(iface, attacker_ip, target_ip, pcap_path):
    """BPF that captures ONLY SSH between the two lab hosts on the chosen interface."""
    bpf = f"tcp port 22 and host {attacker_ip} and host {target_ip}"
    return ["tcpdump", "-i", iface, "-n", "-w", str(pcap_path), bpf]


def filter_auth_window(text, attacker_ip):
    """Keep only the sshd Failed/Accepted-password lines from this attacker IP (preserves source
    port, which prepare_dataset keys on). `text` is the auth-log slice captured during the session."""
    want = re.compile(rf"from {re.escape(attacker_ip)} port \d+")
    lines = [ln for ln in text.splitlines() if _AUTH_LINE.search(ln) and want.search(ln)]
    return ("\n".join(lines) + "\n") if lines else ""


def read_auth_slice(auth_path, offset):
    """Bytes appended to the auth log since `offset` (handles rotation: if the file shrank, read all)."""
    path = Path(auth_path)
    if not path.exists():
        return ""
    size = path.stat().st_size
    start = 0 if size < offset else offset   # rotated/truncated → read from the beginning
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        handle.seek(start)
        return handle.read()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_entry(session):
    """A campaign entry consumable by prepare_dataset.build_rows (extra keys are ignored there)."""
    return {
        "session_id": session["session_id"],
        "scenario": session["scenario"],
        "campaign_label": session["campaign_label"],
        "split": session["split"],
        "pcaps": [session["pcap"]],
        "auth_log": session["auth_log"],
        # extra provenance (ignored by prepare_dataset, used here for dedup / audit):
        "pcap_sha256": session.get("sha256"),
        "started": session.get("started"),
        "ended": session.get("ended"),
        "attacker_ip": session.get("attacker_ip"),
        "target_ip": session.get("target_ip"),
    }


def load_manifest(path):
    p = Path(path)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"guess_threshold": 3, "campaigns": []}


def duplicate_reason(manifest, session):
    """Why this session must NOT be added as an independent sample, or None if it's new."""
    for c in manifest.get("campaigns", []):
        if c.get("session_id") == session["session_id"]:
            return f"session id '{session['session_id']}' is already in the manifest"
        if session.get("sha256") and c.get("pcap_sha256") == session.get("sha256"):
            return f"identical capture (sha256) already recorded as session '{c.get('session_id')}'"
        if session["pcap"] in (c.get("pcaps") or []):
            return f"pcap '{session['pcap']}' already recorded under session '{c.get('session_id')}'"
    return None


def split_conflict(manifest, session):
    """Keep a whole session/campaign in one split: flag a scenario+hosts already split elsewhere."""
    for c in manifest.get("campaigns", []):
        same_campaign = (c.get("scenario") == session["scenario"]
                         and c.get("attacker_ip") == session.get("attacker_ip")
                         and c.get("target_ip") == session.get("target_ip"))
        if same_campaign and c.get("split") != session["split"]:
            return f"scenario '{session['scenario']}' from this host pair is already in split '{c.get('split')}'"
    return None


def add_to_manifest(manifest, session):
    """Append the session unless it duplicates an existing one. Returns (added, message)."""
    dup = duplicate_reason(manifest, session)
    if dup:
        return False, dup
    warn = split_conflict(manifest, session)
    manifest["campaigns"].append(manifest_entry(session))
    return True, warn


def save_manifest(path, manifest):
    Path(path).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


# ── CLI (subprocess side — not exercised by unit tests) ─────────────────────────────
def _pending_path(out_dir, sid):
    return Path(out_dir) / ".pending" / f"{sid}.json"


def cmd_start(args):
    if args.scenario not in SCENARIOS:
        sys.exit(f"unknown scenario {args.scenario!r}; choose from {list(SCENARIOS)}")
    if args.split not in SPLITS:
        sys.exit(f"unknown split {args.split!r}; choose from {list(SPLITS)}")
    sid = make_session_id(args.scenario)
    split_dir = Path(args.out) / args.split
    split_dir.mkdir(parents=True, exist_ok=True)
    pcap = split_dir / f"{sid}.pcap"
    session = {
        "session_id": sid, "scenario": args.scenario,
        "campaign_label": args.label or SCENARIOS[args.scenario], "split": args.split,
        "attacker_ip": args.attacker, "target_ip": args.target, "iface": args.iface,
        "pcap": str(pcap), "auth_log": str(split_dir / f"{sid}_auth.log"),
        "auth_src": args.auth_log, "auth_offset": (os.path.getsize(args.auth_log)
                                                   if os.path.exists(args.auth_log) else 0),
        "started": datetime.now(timezone.utc).isoformat(),
    }
    proc = subprocess.Popen(build_tcpdump_cmd(args.iface, args.attacker, args.target, pcap))
    session["tcpdump_pid"] = proc.pid
    _pending_path(args.out, sid).parent.mkdir(parents=True, exist_ok=True)
    _pending_path(args.out, sid).write_text(json.dumps(session, indent=2), encoding="utf-8")
    print(f"session   : {sid}")
    print(f"capturing : {args.attacker} ↔ {args.target} tcp/22 on {args.iface} → {pcap}")
    print("Now run your SSH / failed-login / guessing attempts from Kali BY HAND, then:")
    print(f"  sudo ... capture_session.py stop {sid} --out {args.out}")


def cmd_stop(args):
    pend = _pending_path(args.out, args.session_id)
    if not pend.exists():
        sys.exit(f"no pending session {args.session_id} under {args.out}/.pending")
    session = json.loads(pend.read_text(encoding="utf-8"))
    pid = session.get("tcpdump_pid")
    if pid:
        try:
            os.kill(pid, 2)
        except ProcessLookupError:
            print(f"tcpdump pid {pid} already exited")
        except PermissionError as error:
            sys.exit(f"cannot stop tcpdump pid {pid}: {error}")

        # Wait until tcpdump finishes writing the PCAP.
        import time
        deadline = time.monotonic() + 10

        while time.monotonic() < deadline:
            stat_path = Path(f"/proc/{pid}/stat")
            try:
                stat = stat_path.read_text()
                state = stat.rsplit(")", 1)[1].split()[0]
                if state in ("Z", "X"):
                    break
            except FileNotFoundError:
                break

            time.sleep(0.1)
        else:
            sys.exit(f"tcpdump pid {pid} did not exit within 10 seconds")

        print(f"tcpdump pid {pid} stopped; PCAP ready for hashing")
    session["ended"] = datetime.now(timezone.utc).isoformat()
    # auth-log window for this session, keyed to the attacker IP (keeps source ports)
    slice_text = read_auth_slice(session["auth_src"], session.get("auth_offset", 0))
    Path(session["auth_log"]).write_text(filter_auth_window(slice_text, session["attacker_ip"]),
                                         encoding="utf-8")
    if not os.path.exists(session["pcap"]):
        sys.exit(f"pcap not found at {session['pcap']} (did tcpdump have permission?)")
    session["sha256"] = sha256_file(session["pcap"])
    manifest = load_manifest(args.manifest)
    added, message = add_to_manifest(manifest, session)
    if added:
        save_manifest(args.manifest, manifest)
        print(f"recorded  : {session['session_id']} → {args.manifest}")
        if message:
            print(f"WARNING   : {message}")
    else:
        print(f"NOT added : {message}")
        print("  (overlapping/duplicate capture — not counted as an independent sample)")
    pend.unlink(missing_ok=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Isolated-VMware SSH capture session helper (operator-driven)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start", help="start a capture session")
    s.add_argument("--scenario", required=True, choices=list(SCENARIOS))
    s.add_argument("--split", required=True, choices=list(SPLITS))
    s.add_argument("--attacker", required=True, help="Kali IP")
    s.add_argument("--target", required=True, help="Ubuntu IP")
    s.add_argument("--iface", default=DEFAULT_IFACE)
    s.add_argument("--out", default=DEFAULT_OUT)
    s.add_argument("--label", default=None, help="override campaign label (benign/attack)")
    s.add_argument("--auth-log", default=DEFAULT_AUTH_LOG, dest="auth_log")
    s.set_defaults(func=cmd_start)
    t = sub.add_parser("stop", help="stop a capture session and append its manifest entry")
    t.add_argument("session_id")
    t.add_argument("--out", default=DEFAULT_OUT)
    t.add_argument("--manifest", default=str(Path(DEFAULT_OUT) / "manifest.json"))
    t.set_defaults(func=cmd_stop)
    args = ap.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
