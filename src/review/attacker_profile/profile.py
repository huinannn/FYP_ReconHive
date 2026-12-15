# ============================================================
# profile.py — Everything ReconHive knows about one source IP, as a timeline
# ============================================================
# Puts together, in time order, what is otherwise spread over several pages:
#   flows      (ML risk level + attack type)  → grouped into bursts, e.g. "Port scan · 26 flows"
#   redirects  (sent to / released from the Cowrie honeypot)
#   honeypot   (connect, logins, every command, close) from Cowrie
# and tags each step with its MITRE ATT&CK technique (review/mitre_attack/mitre_map.py).
# ============================================================
from collections import Counter
from database import db
from review.mitre_attack import mitre_map
from review.attack_map import geo_lookup as geo
from respond.ip_manager import ip_lists

BURST_GAP = 300          # flows more than 5 minutes apart start a new burst
RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def attackers():
    """Every source IP seen, worst first: the list on the left of the page."""
    rows = db.query("""SELECT src_ip, COUNT(*) AS flows, MIN(ts) AS first_seen, MAX(ts) AS last_seen,
                              MAX(CASE risk_level WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) AS worst
                       FROM flows GROUP BY src_ip""")
    types = {}
    for r in db.query("""SELECT src_ip, attack_type, COUNT(*) AS n FROM flows WHERE attack_type IS NOT NULL
                         GROUP BY src_ip, attack_type ORDER BY n DESC"""):
        types.setdefault(r["src_ip"], r["attack_type"])          # most common attack type per IP
    honeypot = {r["src_ip"]: r for r in db.query(
        """SELECT src_ip, COUNT(DISTINCT session) AS n, MIN(timestamp) AS first, MAX(timestamp) AS last
           FROM honeypot_events GROUP BY src_ip""")}
    redirects = {r["ip"]: r for r in db.query("SELECT ip, since, released FROM redirects")}
    out = []
    for r in rows:
        hp, redirect = honeypot.get(r["src_ip"], {}), redirects.get(r["src_ip"], {})
        times = [r["first_seen"], r["last_seen"]]
        times.extend(t for t in (redirect.get("since"), redirect.get("released")) if t is not None)
        times.extend(t for t in (mitre_map._iso_to_unix(hp.get("first")), mitre_map._iso_to_unix(hp.get("last"))) if t)
        out.append({"ip": r["src_ip"], "risk_level": ["low", "medium", "high"][r["worst"]], "flows": r["flows"],
                    "first_seen": min(times), "last_seen": max(times), "attack_type": types.get(r["src_ip"]),
                    "sessions": hp.get("n", 0)})
    return sorted(out, key=lambda a: (-RISK_ORDER[a["risk_level"]], -a["last_seen"]))


def profile(ip):
    """Summary + timeline of one IP."""
    events = []
    def ev(ts, kind, title, detail="", risk=None, techniques=(), session_id=None, ports=()):
        events.append({"ts": ts, "kind": kind, "title": title, "detail": detail, "risk": risk,
                       "session_id": session_id, "ports": list(ports),
                       "techniques": [mitre_map.info(t) for t in dict.fromkeys(techniques)]})

    # 1. Flows → activity bursts. A burst ends after BURST_GAP without flows or when the attack
    #    type changes (e.g. port scan → brute force); LOW-rated flows inside an attack stay in it.
    flows = db.query("SELECT ts, dst_port, risk_level, attack_type, attack_confidence FROM flows WHERE src_ip = ? ORDER BY ts", (ip,))
    activity_times = [f["ts"] for f in flows]
    burst = None
    def close(b):
        if not b: return
        ports = sorted(b["ports"])
        port_txt = (f"port {ports[0]}" if len(ports) == 1 else
                    f"{len(ports)} ports ({', '.join(map(str, ports[:6]))}{'…' if len(ports) > 6 else ''})")
        worst = max(b["risks"], key=RISK_ORDER.get)
        hit = mitre_map.for_flow(worst, ports[0] if len(ports) == 1 else None, b["type"])
        label = {"low": "Normal traffic", "medium": "Reconnaissance detected", "high": "Attack detected"}[worst]
        n = sum(b["risks"].values())
        span = round(b["last"] - b["start"])
        mix = " · ".join(f"{b['risks'][r]} {r.upper()}" for r in ("high", "medium", "low") if b["risks"][r])
        ev(b["start"], "flows", f"{label}{': ' + b['type'] if b['type'] else ''} · {n} flow{'s' if n != 1 else ''}"
                                f"{f' over {span} s' if span else ''}",
           f"{port_txt} · {mix}", worst, [hit[0]] if hit else [], ports=ports)
    for f in flows:
        t = f["attack_type"] if f["risk_level"] != "low" else None
        if burst and (f["ts"] - burst["last"] > BURST_GAP or (t and burst["type"] and t != burst["type"])):
            close(burst); burst = None
        if not burst:
            burst = {"type": None, "start": f["ts"], "last": f["ts"], "ports": set(), "risks": Counter()}
        burst["type"] = burst["type"] or t
        burst["last"] = f["ts"]; burst["ports"].add(f["dst_port"]); burst["risks"][f["risk_level"]] += 1
    close(burst)

    # 2. Honeypot redirects
    for r in db.query("SELECT since, released FROM redirects WHERE ip = ?", (ip,)):
        activity_times.extend(t for t in (r["since"], r["released"]) if t is not None)
        ev(r["since"], "redirect", "Redirected to the Cowrie honeypot", "SSH (port 22) → Cowrie (port 2222)", "high")
        if r["released"]:
            ev(r["released"], "release", "Released from the honeypot", "redirect rule removed")

    # 3. Honeypot sessions (failed logins in a row are grouped)
    fails = None
    def flush():
        nonlocal fails
        if fails:
            creds = ", ".join(fails["creds"])
            ev(fails["ts"], "login-fail", f"{len(fails['creds'])} failed login{'s' if len(fails['creds']) != 1 else ''}",
               creds, None, ["T1110.001"], session_id=fails["session_id"])
            fails = None
    for e in db.query("""SELECT session, eventid, timestamp, username, password, input, duration FROM honeypot_events
                         WHERE src_ip = ? ORDER BY timestamp, id""", (ip,)):
        ts = mitre_map._iso_to_unix(e["timestamp"])
        if ts: activity_times.append(ts)
        kind = e["eventid"]
        if kind != "cowrie.login.failed" or (fails and fails["session_id"] != e["session"]): flush()
        if kind == "cowrie.session.connect":
            ev(ts, "session", "Connected to the honeypot", f"session {e['session']}", session_id=e["session"])
        elif kind == "cowrie.login.failed":
            if not fails: fails = {"ts": ts, "creds": [], "session_id": e["session"]}
            fails["creds"].append(f"{e['username']}/{e['password']}")
        elif kind == "cowrie.login.success":
            ev(ts, "login-ok", "Logged in to the honeypot", f"{e['username']}/{e['password']}", "high", ["T1078"], session_id=e["session"])
        elif kind == "cowrie.command.input":
            ev(ts, "command", f"$ {e['input']}", "", None, mitre_map.for_command(e["input"]), session_id=e["session"])
        elif kind == "cowrie.session.closed":
            ev(ts, "session", "Session closed", f"after {round(e['duration'] or 0)} s", session_id=e["session"])
    flush()

    events.sort(key=lambda x: x["ts"])
    if not events:
        return None

    # Summary
    techniques = {}
    for e in events:
        for t in e["techniques"]: techniques[t["id"]] = t
    types = Counter(f["attack_type"] for f in flows if f["attack_type"])
    confs = [f["attack_confidence"] for f in flows if f["attack_type"] == (types.most_common(1)[0][0] if types else None)
             and f["attack_confidence"] is not None]
    worst = max((RISK_ORDER[f["risk_level"]] for f in flows), default=0)
    return {
        "ip": ip, "geo": geo.lookup(ip),
        "risk_level": ["low", "medium", "high"][worst],
        "attack_type": types.most_common(1)[0][0] if types else None,
        "attack_confidence": round(sum(confs) / len(confs), 3) if confs else None,
        "first_seen": min(activity_times or [events[0]["ts"]]), "last_seen": max(activity_times or [events[-1]["ts"]]),
        "flows": len(flows), "ports": len({f["dst_port"] for f in flows}),
        "sessions": len({e["session"] for e in db.query("SELECT session FROM honeypot_events WHERE src_ip = ?", (ip,))}),
        "commands": sum(1 for e in events if e["kind"] == "command"),
        "redirected": any(e["kind"] == "redirect" for e in events),   # ever redirected (history)
        "in_honeypot": db.query_one("SELECT 1 AS x FROM redirects WHERE ip = ? AND released IS NULL", (ip,)) is not None,   # currently redirected (matches IP Manager's live status)
        "whitelisted": ip_lists.is_whitelisted(ip), "blocked": ip_lists.is_blocked(ip),
        "techniques": sorted(techniques.values(), key=lambda t: mitre_map.TACTICS.index(t["tactic"])),
        "timeline": events,
    }
