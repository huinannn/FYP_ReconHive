# log_handler.py — Saves and reads traffic, alerts and honeypot events (SQLite: database/reconhive.db)
import json, os, time, threading
import math
from datetime import datetime, timedelta, timezone
from config import HONEYPOT_LOG, KEEP_FLOWS_DAYS
from database import db

WINDOW = 500   # the dashboard's "recent" views use the latest 500 flows

_PORT_NAMES = {
    "22":"SSH","80":"HTTP","443":"HTTPS","21":"FTP","23":"Telnet",
    "3389":"RDP","3306":"MySQL","5432":"PostgreSQL","8080":"HTTP-Alt",
    "25":"SMTP","53":"DNS","110":"POP3","445":"SMB","27017":"MongoDB",
    "6379":"Redis","1433":"MSSQL","5900":"VNC","8443":"HTTPS-Alt"
}
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def _hms(ts): return time.strftime("%H:%M:%S", time.localtime(ts))


def _flow_row(r) -> dict:
    """Database row → the dict shape the dashboard expects."""
    return {
        "id": r["id"], "ts": r["ts"], "ts_human": _hms(r["ts"]),
        "src_ip": r["src_ip"], "dst_port": r["dst_port"],
        "port_name": _PORT_NAMES.get(str(r["dst_port"]), "Unknown"),
        "protocol": r["protocol"], "pkts": r["pkts"], "bytes": r["bytes"],
        "risk_level": r["risk_level"], "risk_score": r["risk_score"], "confidence": r["confidence"],
        "probabilities": {"low": r["prob_low"], "medium": r["prob_medium"], "high": r["prob_high"]},
        "explanation": json.loads(r["explanation"] or "[]"), "method": "ml",
        "redirected": bool(r["redirected"]),
        "attack_type": r["attack_type"], "attack_confidence": r["attack_confidence"],
    }


def attack_type_at(ip, ts):
    """The attack type the model gave this IP's latest flow up to `ts` (the flow behind an alert), or None."""
    r = db.query_one("SELECT attack_type FROM flows WHERE src_ip = ? AND ts <= ? AND attack_type IS NOT NULL "
                     "ORDER BY ts DESC LIMIT 1", (ip, ts + 1))
    return r["attack_type"] if r else None

def _alert_row(r) -> dict:
    return {"id": r["id"], "ts": r["ts"], "ts_human": _hms(r["ts"]), "src_ip": r["src_ip"],
            "risk_level": r["risk_level"], "message": r["message"],
            "explanation": json.loads(r["explanation"] or "[]"), "flow_id": r["flow_id"]}

# ── Write ──────────────────────────────────────────────────────
def log_traffic(src_ip, dst_port, protocol, risk_result, features=None, pkts=0, nbytes=0):
    p = risk_result["probabilities"]
    cur = db.execute("""INSERT INTO flows(ts, src_ip, dst_port, protocol, pkts, bytes, risk_level, risk_score,
                  confidence, prob_low, prob_medium, prob_high, explanation, features, attack_type, attack_confidence)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
               (time.time(), src_ip, dst_port, protocol, pkts, nbytes, risk_result["risk_level"],
                risk_result["risk_score"], risk_result["confidence"], p["low"], p["medium"], p["high"],
                json.dumps(risk_result["explanation"]), json.dumps(features or {}),
                risk_result.get("attack_type"), risk_result.get("attack_confidence")))
    return cur.lastrowid

def mark_redirected(src_ip):
    db.execute("UPDATE flows SET redirected = 1 WHERE id = (SELECT MAX(id) FROM flows WHERE src_ip = ?)", (src_ip,))

def log_alert(src_ip, risk_level, message, explanation=None, flow_id=None):
    db.execute("INSERT INTO alerts(ts, src_ip, risk_level, message, explanation, flow_id) VALUES(?,?,?,?,?,?)",
               (time.time(), src_ip, risk_level, message, json.dumps(explanation or []), flow_id))

def get_flow(flow_id, ip):
    r = db.query_one('SELECT * FROM flows WHERE id = ? AND src_ip = ?', (flow_id, ip))
    return {**_flow_row(r), 'features': json.loads(r['features'] or '{}')} if r else None

def alert_flow(alert):
    """Use a saved ID; legacy alerts require an unambiguous timestamp and prediction match."""
    if alert.get('flow_id'):
        return get_flow(alert['flow_id'], alert['src_ip'])
    rows = db.query('SELECT * FROM flows WHERE src_ip = ? AND risk_level = ? AND ABS(ts - ?) < 0.001',
                    (alert['src_ip'], alert['risk_level'], alert['ts']))
    matches = [r for r in rows if json.loads(r['explanation'] or '[]') == alert['explanation']]
    return get_flow(matches[0]['id'], alert['src_ip']) if len(matches) == 1 else None

# ── Read: flows and alerts ─────────────────────────────────────
def get_recent_traffic(limit=100):
    return [_flow_row(r) for r in db.query("SELECT * FROM flows ORDER BY id DESC LIMIT ?", (limit,))]


def get_flow_history_options():
    # worst risk level each IP ever reached (all-time), so every IP shows its highest level — not just
    # the ones inside the recent ip-table window.
    worst = {r["src_ip"]: r["worst"] for r in db.query("""SELECT src_ip,
        CASE WHEN SUM(risk_level='high') > 0 THEN 'high'
             WHEN SUM(risk_level='medium') > 0 THEN 'medium' ELSE 'low' END AS worst
        FROM flows GROUP BY src_ip""")}
    return {
        "attack_types": [r["attack_type"] for r in db.query("""SELECT DISTINCT attack_type FROM flows
            WHERE attack_type IS NOT NULL AND TRIM(attack_type) != '' ORDER BY attack_type""")],
        "source_ips": [r["src_ip"] for r in db.query("SELECT DISTINCT src_ip FROM flows ORDER BY src_ip")],
        "source_ip_risk": worst,
    }


def get_flow_history(page=1, risk="", attack_type="", source_ip="", day="", start=None, end=None, source_exact=False):
    """Read-only, server-paginated access to every retained flow, independent of the live-log window."""
    if risk and risk not in _RISK_ORDER:
        raise ValueError("Invalid risk level")
    source_ip = source_ip.strip()
    if len(source_ip) > 64 or len(attack_type) > 80:
        raise ValueError("Filter is too long")
    where, args = [], []
    if risk:
        where.append("risk_level = ?"); args.append(risk)
    if attack_type == "__unclassified__":
        where.append("(attack_type IS NULL OR TRIM(attack_type) = '')")
    elif attack_type:
        where.append("attack_type = ?"); args.append(attack_type)
    if source_ip:
        where.append("src_ip = ?" if source_exact else "instr(src_ip, ?) > 0"); args.append(source_ip)
    if start is not None or end is not None:
        if start is None or end is None or not math.isfinite(start) or not math.isfinite(end) or start < 0 or end <= start:
            raise ValueError("Choose a valid date range")
        where.append("ts >= ? AND ts < ?"); args.extend((start, end))
    if day:
        try:
            start = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone(timedelta(hours=8)))
        except ValueError:
            raise ValueError("Choose a valid date (YYYY-MM-DD)") from None
        where.append("ts >= ? AND ts < ?")
        args.extend((start.timestamp(), (start + timedelta(days=1)).timestamp()))
    clause = " WHERE " + " AND ".join(where) if where else ""
    total = db.query_one("SELECT COUNT(*) AS n FROM flows" + clause, args)["n"]
    page_size = 10
    pages = max(1, math.ceil(total / page_size))
    page = min(max(1, int(page)), pages)
    rows = db.query("SELECT * FROM flows" + clause + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                    args + [page_size, (page - 1) * page_size])
    return {"rows": [_flow_row(r) for r in rows], "total": total, "page": page,
            "pages": pages, "page_size": page_size}

SCAN_GAP = 120   # seconds; PortScan probes from one IP closer than this belong to the same scan session

def get_scan_sessions(span=None, min_probes=3):
    """Group PortScan (Medium) probe flows per source IP into scan sessions — PRESENTATION ONLY;
    every individual flow stays in `flows` (get_recent_traffic / get_ip_flows / Reports are unchanged).
    A session = consecutive PortScan flows from one IP with gaps < SCAN_GAP; a scan that resumes after
    a longer gap is a SEPARATE session (never merged). Only sessions with >= min_probes are returned."""
    where, args = "attack_type = 'PortScan' AND risk_level = 'medium'", []
    if span:
        where += " AND ts >= ? AND ts < ?"; args += [span[0], span[1]]
    rows = db.query(f"SELECT src_ip, dst_port, ts FROM flows WHERE {where} ORDER BY src_ip, ts", args)
    groups, cur = [], None
    for r in rows:
        if cur and r["src_ip"] == cur["_ip"] and r["ts"] - cur["last_ts"] <= SCAN_GAP:
            cur["probes"] += 1; cur["_ports"].add(r["dst_port"]); cur["last_ts"] = r["ts"]
        else:
            cur = {"_ip": r["src_ip"], "_ports": {r["dst_port"]}, "src_ip": r["src_ip"],
                   "probes": 1, "first_ts": r["ts"], "last_ts": r["ts"]}
            groups.append(cur)
    sessions = [{"src_ip": g["src_ip"], "probes": g["probes"], "ports": len(g["_ports"]),
                 "first_ts": g["first_ts"], "last_ts": g["last_ts"],
                 "seconds": round(g["last_ts"] - g["first_ts"], 1)}
                for g in groups if g["probes"] >= min_probes]
    sessions.sort(key=lambda s: -s["last_ts"])
    return sessions

def get_ip_flows(ip, limit=50):
    """Newest flows from one source IP (with their saved features, for the Explainable AI page)."""
    return [{**_flow_row(r), "features": json.loads(r["features"] or "{}")}
            for r in db.query("SELECT * FROM flows WHERE src_ip = ? ORDER BY id DESC LIMIT ?", (ip, limit))]


def get_ip_flow_summaries(ip):
    """All retained predictions for an IP; load feature vectors only for the selected flow."""
    return [_flow_row(r) for r in db.query("""SELECT id,ts,src_ip,dst_port,protocol,pkts,bytes,
        risk_level,risk_score,confidence,prob_low,prob_medium,prob_high,explanation,redirected,
        attack_type,attack_confidence FROM flows WHERE src_ip = ? ORDER BY ts DESC,id DESC""", (ip,))]

def get_recent_alerts(limit=50):
    return [_alert_row(r) for r in db.query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))]

def _window():
    return db.query("SELECT * FROM flows ORDER BY id DESC LIMIT ?", (WINDOW,))

def get_risk_summary():
    """Number of unique source IPs per risk level (latest prediction per IP, recent window)."""
    counts, seen = {"low": 0, "medium": 0, "high": 0}, set()
    for r in _window():
        if r["src_ip"] not in seen:
            seen.add(r["src_ip"]); counts[r["risk_level"]] += 1
    return counts

STATUS_WINDOW = 15 * 60   # "right now" = the last 15 minutes

def get_threat_status(attack_after):
    """Threat status right now (last 15 min), not of the chosen period: attack = one IP sent at least
    attack_after High flows (the honeypot-redirect threshold), elevated = any High/Medium, else normal."""
    since = time.time() - STATUS_WINDOW
    r = db.query_one("""SELECT COALESCE(SUM(risk_level = 'high'), 0) AS high, COALESCE(SUM(risk_level = 'medium'), 0) AS medium,
                               COUNT(*) AS flows FROM flows WHERE ts >= ?""", (since,))
    worst_ip = db.query_one("""SELECT COUNT(*) AS n FROM flows WHERE ts >= ? AND risk_level = 'high'
                               GROUP BY src_ip ORDER BY n DESC LIMIT 1""", (since,))
    level = ("attack" if worst_ip and worst_ip["n"] >= attack_after else
             "elevated" if r["high"] or r["medium"] else "normal")
    return {"level": level, "minutes": STATUS_WINDOW // 60, **r}


# range key → (bucket length in seconds, number of buckets, label format)
_RANGES = {"1h": (60, 60, "%H:%M"), "24h": (3600, 24, "%H:%M"),
           "7d": (6 * 3600, 28, "%d %b %H:%M"), "30d": (86400, 30, "%d %b")}

def _bucket_tops(start, bucket, n, end):
    """Per chart bar: the worst source IP in it (most High, then Medium, then flows) - shown in the bar's tooltip."""
    tops = [None] * n
    rank = lambda r: (r["high"], r["medium"], r["flows"])
    for r in db.query("""SELECT CAST((ts - ?) / ? AS INTEGER) AS b, src_ip, COUNT(*) AS flows,
                                SUM(risk_level = 'high') AS high, SUM(risk_level = 'medium') AS medium
                         FROM flows WHERE ts >= ? AND ts < ? GROUP BY b, src_ip""", (start, bucket, start, end)):
        if 0 <= r["b"] < n and (tops[r["b"]] is None or rank(r) > rank(tops[r["b"]])):
            tops[r["b"]] = {k: r[k] for k in ("src_ip", "flows", "high", "medium")}
    return tops

_ZOOM_BUCKETS = (86400, 21600, 3600, 900, 300, 60, 10, 1)   # bar sizes for a zoomed chart (largest first)

def get_flow_buckets(start, end):
    """Live Monitor drill-down: flows per bar for any window [start, end), with the finest bar size that
    keeps <= 60 bars, plus the top source IPs inside the window (who caused the spike)."""
    if not (end > start): raise ValueError("end must be after start")
    end = min(end, start + 366 * 86400)
    bucket = next((b for b in reversed(_ZOOM_BUCKETS) if math.ceil((end - start) / b) <= 60), _ZOOM_BUCKETS[0])
    n = max(1, math.ceil((end - start) / bucket))
    multi_day = time.strftime("%d", time.localtime(start)) != time.strftime("%d", time.localtime(end - 1))
    fmt = ("%d %b" if bucket >= 86400 else "%H:%M:%S" if bucket < 60 else "%d %b %H:%M" if multi_day else "%H:%M")
    series = {k: [0] * n for k in ("low", "medium", "high")}
    for r in db.query("""SELECT CAST((ts - ?) / ? AS INTEGER) AS b, risk_level, COUNT(*) AS n
                         FROM flows WHERE ts >= ? AND ts < ? GROUP BY b, risk_level""", (start, bucket, start, end)):
        if 0 <= r["b"] < n and r["risk_level"] in series: series[r["risk_level"]][r["b"]] = r["n"]
    top = db.query("""SELECT src_ip, COUNT(*) AS flows, SUM(risk_level = 'high') AS high, SUM(risk_level = 'medium') AS medium
                      FROM flows WHERE ts >= ? AND ts < ? GROUP BY src_ip
                      ORDER BY high DESC, medium DESC, flows DESC LIMIT 5""", (start, end))
    return {"range": "zoom", "start": start, "end": end, "bucket": bucket,
            "labels": [time.strftime(fmt, time.localtime(start + i * bucket)) for i in range(n)],
            "series": series, "top_ips": top, "tops": _bucket_tops(start, bucket, n, end)}

def get_monitor_summary(range_key="24h"):
    """Everything the Live Monitor summary shows, including archived history."""
    range_key = range_key if range_key in _RANGES or range_key in ("today", "all") else "24h"
    now, off = time.time(), time.localtime().tm_gmtoff
    end = math.floor(now) + 1
    if range_key == "all":
        first = db.query_one("""SELECT MIN(ts) AS ts FROM (
            SELECT MIN(ts) AS ts FROM flows UNION ALL SELECT MIN(ts) FROM alerts
            UNION ALL SELECT MIN(since) FROM redirects
            UNION ALL SELECT MIN(CAST(strftime('%s', timestamp) AS REAL)) FROM honeypot_events
        )""")["ts"]
        first = min(now, first) if first is not None else now
        bucket = 86400 * max(1, math.ceil((now - first + 86400) / (60 * 86400)))
        start = ((first + off) // bucket) * bucket - off
        n, fmt = max(1, math.ceil((end - start) / bucket)), "%d %b"
    elif range_key == "today":
        bucket, fmt = 3600, "%H:00"
        start = ((now + off) // 86400) * 86400 - off
        n = max(1, math.ceil((end - start) / bucket))
    else:
        bucket, n, fmt = _RANGES[range_key]
        start = end - n * bucket
    span = (start, end)

    series = {k: [0] * n for k in ("low", "medium", "high")}
    for r in db.query("""SELECT CAST((ts - ?) / ? AS INTEGER) AS b, risk_level, COUNT(*) AS n
                         FROM flows WHERE ts >= ? AND ts < ? GROUP BY b, risk_level""", (start, bucket) + span):
        if 0 <= r["b"] < n: series[r["risk_level"]][r["b"]] = r["n"]

    ips = db.query("""SELECT src_ip, COUNT(*) AS flows, SUM(risk_level = 'high') AS high, MAX(ts) AS last, MAX(redirected) AS redirected,
                             MAX(CASE risk_level WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) AS worst
                      FROM flows WHERE ts >= ? AND ts < ? GROUP BY src_ip""", span)
    level = ("low", "medium", "high")
    ip_counts = {l: sum(1 for r in ips if r["worst"] == i) for i, l in enumerate(level)}
    top_ips = sorted((r for r in ips if r["worst"] > 0), key=lambda r: (-r["worst"], -r["flows"]))[:5]
    for r in top_ips:
        t = db.query_one("""SELECT attack_type FROM flows WHERE src_ip = ? AND ts >= ? AND ts < ? AND attack_type IS NOT NULL
                            GROUP BY attack_type ORDER BY COUNT(*) DESC LIMIT 1""", (r["src_ip"],) + span)
        r.update(risk_level=level[r["worst"]], redirected=bool(r["redirected"]),
                 attack_type=t["attack_type"] if t else None)

    prev = db.query_one("""SELECT COUNT(*) AS flows, COALESCE(SUM(risk_level != 'low'), 0) AS risky,
                                  COUNT(DISTINCT src_ip) AS ips, AVG(confidence) AS confidence,
                                  COUNT(DISTINCT CASE WHEN risk_level != 'low' THEN src_ip END) AS risky_ips,
                                  COUNT(DISTINCT CASE WHEN risk_level = 'high' THEN src_ip END) AS high_ips
                           FROM flows WHERE ts >= ? AND ts < ?""", (start - n * bucket, start))
    risky = [r["src_ip"] for r in ips if r["worst"] > 0]
    marks = ",".join("?" * len(risky)) or "NULL"
    blocked = db.query_one(f"""SELECT COUNT(*) AS n FROM ip_lists WHERE list = 'block' AND ip IN ({marks})
                               AND (expires IS NULL OR expires > ?)""", (*risky, now))["n"]
    ports = db.query("""SELECT dst_port, COUNT(*) AS n, SUM(risk_level = 'high') AS high, SUM(risk_level = 'medium') AS medium FROM flows
                        WHERE ts >= ? AND ts < ? GROUP BY dst_port ORDER BY n DESC LIMIT 5""", span)
    def response_counts(t0, t1):
        redirected = db.query_one("""SELECT COUNT(DISTINCT ip) AS n FROM (
            SELECT src_ip AS ip FROM flows WHERE redirected = 1 AND ts >= ? AND ts < ?
            UNION SELECT ip FROM redirects WHERE since >= ? AND since < ?
        )""", (t0, t1, t0, t1))["n"]
        sessions = db.query_one("""SELECT COUNT(*) AS n FROM (
            SELECT session FROM honeypot_events WHERE session != ''
            GROUP BY session HAVING MIN(timestamp) >= ? AND MIN(timestamp) < ?
        )""", (_iso(t0), _iso(t1)))["n"]
        return redirected, sessions
    redirected, sessions = response_counts(*span)
    prev["redirected_ips"], prev["sessions"] = response_counts(start - n * bucket, start)
    scan_sessions = get_scan_sessions(span)   # PortScan probes grouped into sessions (computed once)
    return {
        "range": range_key, "start": start, "end": end, "bucket": bucket,
        "data_span": db.query_one("SELECT MIN(ts) AS first, MAX(ts) AS last FROM flows"),   # for "no data here" hints
        "labels": [time.strftime(fmt, time.localtime(start + i * bucket)) for i in range(n)],
        "series": series,
        "tops": _bucket_tops(start, bucket, n, end),
        "flows_by_risk": {l: sum(series[l]) for l in level},
        "ips_by_risk": ip_counts,
        "redirected_ips": redirected,
        "response": {   # separate actions the system took (Medium → alert, High → honeypot, block = by hand)
            "alerts": db.query_one("SELECT COUNT(*) AS n FROM alerts WHERE ts >= ? AND ts < ?", span)["n"],
            "honeypot": redirected,
            "sessions": sessions,
            "blocked": blocked},
        "alerts": db.query_one("SELECT COUNT(*) AS n FROM alerts WHERE ts >= ? AND ts < ?", span)["n"],
        "scans": scan_sessions,          # scan-session summaries (flow records stay individually accessible)
        "scan_count": len(scan_sessions),  # number of scan SESSIONS (not distinct IPs)
        "attack_types": db.query("""SELECT attack_type AS type, COUNT(*) AS n FROM flows
                                    WHERE ts >= ? AND ts < ? AND attack_type IS NOT NULL
                                    GROUP BY attack_type ORDER BY n DESC""", span),   # all types: the donut folds the rest into "Other"
        "top_ports": [{"port": r["dst_port"], "port_name": _PORT_NAMES.get(str(r["dst_port"]), "Unknown"),
                       "count": r["n"], "high": r["high"], "medium": r["medium"]} for r in ports],
        "top_ips": [{k: r[k] for k in ("src_ip", "risk_level", "flows", "high", "last", "redirected", "attack_type")} for r in top_ips],
        "confidence": db.query_one("SELECT AVG(confidence) AS c FROM flows WHERE ts >= ? AND ts < ?", span)["c"],   # model's average certainty
        "previous": prev,   # the period before, for ↑/↓
    }

def get_ip_table():
    ip_map = {}
    for r in _window():   # newest first → first row per IP is its latest prediction
        ip = r["src_ip"]
        if ip not in ip_map:
            e = _flow_row(r)
            ip_map[ip] = {"src_ip": ip, "risk_level": e["risk_level"], "risk_score": e["risk_score"],
                          "ports": set(), "redirected": e["redirected"], "last_seen": e["ts_human"], "last_ts": r["ts"],
                          "flow_count": 0, "explanation": e["explanation"],
                          "probabilities": e["probabilities"], "confidence": e["confidence"], "method": "ml"}
        d = ip_map[ip]
        d["ports"].add(str(r["dst_port"]))
        d["flow_count"] += 1
        if _RISK_ORDER[r["risk_level"]] > _RISK_ORDER[d["risk_level"]]:   # worst level seen (within the window; overridden below with full history)
            d["risk_level"] = r["risk_level"]
        if r["redirected"]: d["redirected"] = True
    if ip_map:   # the row's own prediction stays, but the IP's risk_level reflects its WORST flow across ALL history
        marks = ",".join("?" * len(ip_map))   # (matches the Attacker Profile list and the detail badge; the recent-500 window alone can miss an older High)
        worst = {r["src_ip"]: r["worst"] for r in db.query(
            "SELECT src_ip, MAX(CASE risk_level WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) AS worst "
            f"FROM flows WHERE src_ip IN ({marks}) GROUP BY src_ip", list(ip_map))}
        for ip, d in ip_map.items():
            d["risk_level"] = ["low", "medium", "high"][worst.get(ip, _RISK_ORDER[d["risk_level"]])]
    result = []
    for d in ip_map.values():
        d["ports"] = sorted(d["ports"])[:8]
        result.append(d)
    return sorted(result, key=lambda x: -_RISK_ORDER[x["risk_level"]])

def _range_span(range_key):
    """(start, end) epoch window for a range key, or None for 'all' (no time filter). Mirrors get_monitor_summary."""
    now = math.floor(time.time()) + 1
    if range_key == "today":
        off = time.localtime().tm_gmtoff
        return (((time.time() + off) // 86400) * 86400 - off, now)
    if range_key in _RANGES:
        bucket, n, _ = _RANGES[range_key]
        return (now - n * bucket, now)
    return None   # 'all' or unknown → everything retained

def get_geo_ips(range_key="all"):
    """Source IPs with their WORST risk within the selected range (follows the Live Monitor today/24h/7d/30d/all
    filter). 'all' = every retained IP (not just the recent-500 window) so an IP that ever reached High still shows."""
    span = _range_span(range_key)
    sql = "SELECT * FROM flows WHERE ts >= ? AND ts < ? ORDER BY id DESC" if span else "SELECT * FROM flows ORDER BY id DESC"
    ip_map = {}
    for r in (db.query(sql, span) if span else db.query(sql)):   # newest first → first row per IP = its latest prediction
        ip = r["src_ip"]
        if ip not in ip_map:
            e = _flow_row(r)
            ip_map[ip] = {"src_ip": ip, "risk_level": e["risk_level"], "last_ts": r["ts"],
                          "flow_count": 0, "confidence": e["confidence"], "redirected": e["redirected"]}
        d = ip_map[ip]
        d["flow_count"] += 1
        if _RISK_ORDER[r["risk_level"]] > _RISK_ORDER[d["risk_level"]]:   # worst level ever reached
            d["risk_level"] = r["risk_level"]
        if r["redirected"]: d["redirected"] = True
    return sorted(ip_map.values(), key=lambda x: -_RISK_ORDER[x["risk_level"]])

def get_stats_summary():
    window = _window()
    by_risk = {"low": 0, "medium": 0, "high": 0}
    for r in window: by_risk[r["risk_level"]] += 1
    sessions = get_honeypot_sessions()
    return {
        "total_flows":   db.query_one("SELECT COUNT(*) AS n FROM flows")["n"],
        "total_packets": sum(r["pkts"] or 0 for r in window),
        "redirected":    sum(1 for r in window if r["redirected"]),
        "high_count":    by_risk["high"],
        "flows_by_risk": by_risk,
        "session_count": len(sessions),
        "commands_captured": sum(len(s["commands"]) for s in sessions),
    }

def get_missed_attacker_flows(limit, ports=(22, 2222), window_s=3600, exclude_ips=()):
    """Flows rated LOW that were most likely part of an attack the honeypot confirmed (used by retraining):
    from an IP seen in Cowrie, to an SSH port, and within window_s of that IP's honeypot activity.
    Other LOW flows from the same IP (e.g. normal traffic before the attack) are not relabelled.
    exclude_ips: source IPs never used (the demo IPs: only real attackers retrain the model)."""
    marks = ",".join("?" * len(ports))
    skip = ",".join("?" * len(exclude_ips))
    skip_sql = f"AND f.src_ip NOT IN ({skip})" if exclude_ips else ""
    rows = db.query(f"""SELECT f.id, f.features FROM flows f
                        JOIN (SELECT src_ip,
                                     MIN(CAST(strftime('%s', substr(timestamp, 1, 19)) AS REAL)) AS first,
                                     MAX(CAST(strftime('%s', substr(timestamp, 1, 19)) AS REAL)) AS last
                              FROM honeypot_events GROUP BY src_ip) h ON h.src_ip = f.src_ip
                        WHERE f.risk_level = 'low' AND f.dst_port IN ({marks})
                          AND f.ts BETWEEN h.first - ? AND h.last + ? {skip_sql}
                        ORDER BY f.id DESC LIMIT ?""", (*ports, window_s, window_s, *exclude_ips, limit))
    return [(r["id"], json.loads(r["features"])) for r in rows if r["features"]]


# ── Honeypot: copy Cowrie's JSON log into the database ─────────
_hp_lock, _hp_offset = threading.Lock(), {"path": None, "pos": 0}

def sync_honeypot():
    """Read new lines from Cowrie's log and store them. Cowrie rotates its log daily,
    so storing the events keeps older sessions available."""
    if not os.path.exists(HONEYPOT_LOG): return
    with _hp_lock:
        size = os.path.getsize(HONEYPOT_LOG)
        if _hp_offset["path"] != HONEYPOT_LOG or size < _hp_offset["pos"]:   # first run or rotated
            _hp_offset.update(path=HONEYPOT_LOG, pos=0)
        rows = []
        recordings = []
        # Explicit, audited corrections for verified source timestamp errors only.
        # Keep the raw Cowrie log unchanged and apply the same correction on re-import.
        corrections = db.get_setting("cowrie_timestamp_corrections", {})
        with open(HONEYPOT_LOG, encoding="utf-8", errors="replace") as f:
            f.seek(_hp_offset["pos"])
            for line in f:
                try: e = json.loads(line)
                except Exception: continue
                if e.get("eventid") == "cowrie.log.closed" and e.get("session"):
                    # Prefer the authentic per-session TTY preserved by the Cowrie hook; fall back to the
                    # legacy hash file (older recordings, and sessions before the hook was installed).
                    tty_file = e.get("reconhive_ttylog") or e.get("ttylog")
                    if tty_file:
                        filename = str(tty_file).replace("\\", "/").rsplit("/", 1)[-1]
                        recordings.append((e["session"], filename))
                original_time = e.get("timestamp", "")
                correction = corrections.get(str(e.get("session", "")) + "|" + str(original_time), {})
                event_time = correction.get("corrected_timestamp", original_time)
                rows.append((e.get("session", ""), e.get("src_ip", ""), e.get("eventid", ""),
                             event_time, e.get("username", ""), e.get("password", ""),
                             e.get("input", ""), e.get("duration")))
            _hp_offset["pos"] = f.tell()
        if rows:
            db.executemany("""INSERT OR IGNORE INTO honeypot_events
                              (session, src_ip, eventid, timestamp, username, password, input, duration)
                              VALUES(?,?,?,?,?,?,?,?)""", rows)
        if recordings:
            db.executemany("INSERT OR IGNORE INTO honeypot_recordings(session,filename) VALUES(?,?)", recordings)

def _short_time(ts):   # Cowrie writes ISO timestamps: 2026-10-01T10:00:00.123456Z → 10:00:00
    return ts[11:19] if len(ts) >= 19 and ts[10] == "T" else ts

def _parse_iso(ts):
    """Cowrie ISO timestamp → timezone-aware datetime, or None if unparseable.
    The timezone is preserved (Z is normalised to +00:00 so fromisoformat accepts it), never stripped."""
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None

def _session_duration(started, ended, cowrie_dur):
    """Seconds a CLOSED session lasted: from the recorded start/end timestamps when both are valid,
    else Cowrie's reported duration, else None (closed but duration unknown). Never negative."""
    start, end = _parse_iso(started), _parse_iso(ended)
    if start and end:
        try:
            secs = (end - start).total_seconds()
        except TypeError:   # one aware, one naive — fall through to the Cowrie value
            secs = None
        if secs is not None and secs >= 0:
            return secs
    if isinstance(cowrie_dur, (int, float)) and not isinstance(cowrie_dur, bool):
        return max(0.0, float(cowrie_dur))
    return None

def get_honeypot_sessions(limit=50):
    sync_honeypot()
    q = "SELECT session FROM honeypot_events GROUP BY session ORDER BY MIN(id) DESC"   # limit=None → every session
    rows = db.query(q) if limit is None else db.query(q + " LIMIT ?", (limit,))
    ids = [r["session"] for r in rows]
    return _build_sessions(ids)

def _build_sessions(ids):
    if not ids: return []
    marks = ",".join("?" * len(ids))
    sessions = {}
    for e in db.query(f"SELECT * FROM honeypot_events WHERE session IN ({marks}) ORDER BY id", ids):
        s = sessions.setdefault(e["session"], {"session_id": e["session"], "src_ip": e["src_ip"],
                                               "start_time": _short_time(e["timestamp"]),
                                               "started": e["timestamp"],
                                               "commands": [], "credentials_tried": []})
        if e["eventid"] == "cowrie.command.input":
            s["commands"].append({"time": _short_time(e["timestamp"]), "timestamp": e["timestamp"], "cmd": e["input"]})
        elif e["eventid"] in ("cowrie.login.failed", "cowrie.login.success"):
            s["credentials_tried"].append({"username": e["username"], "password": e["password"],
                                           "success": e["eventid"] == "cowrie.login.success", "timestamp": e["timestamp"]})
        elif e["eventid"] == "cowrie.session.closed":
            s["ended"] = e["timestamp"]
            s["_cowrie_dur"] = e["duration"]
    for s in sessions.values():
        # One source of truth: a session is closed iff a cowrie.session.closed event was seen.
        # Duration is measured from the real timestamps, with Cowrie's field only as a fallback.
        s["closed"] = "ended" in s
        s["duration"] = _session_duration(s.get("started"), s.get("ended"), s.pop("_cowrie_dur", None)) if s["closed"] else None
    return [sessions[i] for i in reversed(ids) if i in sessions]   # oldest → newest


# ── Honeypot dashboard pop-ups (separate from ML risk alerts; read-only, no schema change) ──
_HP_NOTIFY_KINDS = {"cowrie.session.connect": "connect",
                    "cowrie.login.failed":    "login_failed",
                    "cowrie.login.success":   "login_success"}

def get_http_notifications(limit=50):
    """Recent HTTP Web Attack findings (SQLi / XSS / path traversal / command injection) for dashboard
    pop-ups, keyed by the monotonic row id so each pops exactly once. Application-layer findings from the
    HTTP inspector — separate from ML risk alerts; they never touch the RF, risk levels or the alerts table."""
    rows = db.query("""SELECT id, src_ip, subtype, ts, endpoint, method FROM http_findings
                       ORDER BY id DESC LIMIT ?""", (limit,))
    return [{"id": r["id"], "src_ip": r["src_ip"], "subtype": r["subtype"], "ts": r["ts"],
             "endpoint": r["endpoint"], "method": r["method"]} for r in rows]


def get_honeypot_notifications(limit=50):
    """Recent honeypot events worth a dashboard pop-up: a new connection and each login attempt
    (failed / accepted). Keyed by the monotonic row id so the frontend shows each one exactly once
    (no repeats on re-poll). Commands and session-close events are intentionally excluded. These are
    honeypot events, NOT ML risk alerts — they never touch the RF, risk levels or the alerts table.
    The attempted PASSWORD is deliberately NOT returned (never shown in pop-ups); only the username is."""
    marks = ",".join("?" * len(_HP_NOTIFY_KINDS))
    rows = db.query(f"""SELECT id, src_ip, eventid, timestamp, username FROM honeypot_events
                        WHERE eventid IN ({marks}) ORDER BY id DESC LIMIT ?""",
                    (*_HP_NOTIFY_KINDS.keys(), limit))
    return [{"id": r["id"], "src_ip": r["src_ip"], "kind": _HP_NOTIFY_KINDS[r["eventid"]],
             "ts": r["timestamp"], "user": r["username"]} for r in rows]


# ── Reports: everything between two times (unix seconds) ──────
def _iso(ts):   # unix time → Cowrie's timestamp format (UTC), so the text compares correctly
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts))

def _between(t0, t1, q="", risk="", text_cols=("src_ip",)):
    """WHERE clause for a period + optional search text + optional risk level."""
    where, args = ["ts >= ?", "ts < ?"], [t0, t1]
    if risk in _RISK_ORDER:
        where.append("risk_level = ?"); args.append(risk)
    if q.lower().startswith("port:") and q[5:].strip().isdigit() and "dst_port" in text_cols:   # exact port, e.g. "port:22"
        where.append("dst_port = ?"); args.append(int(q[5:]))
    elif q:
        like = [f"{c} LIKE ?" for c in text_cols]; args += [f"%{q}%"] * len(text_cols)
        if "dst_port" in text_cols:       # "ssh" also finds port 22
            ports = [int(p) for p, n in _PORT_NAMES.items() if q.lower() in n.lower()]
            if ports: like.append(f"dst_port IN ({','.join('?' * len(ports))})"); args += ports
        where.append("(" + " OR ".join(like) + ")")
    return " AND ".join(where), args

_FLOW_SEARCH  = ("src_ip", "dst_port", "protocol")
_ALERT_SEARCH = ("src_ip", "message")

def get_flows_between(t0, t1, limit=None, offset=0, q="", risk=""):
    w, a = _between(t0, t1, q, risk, _FLOW_SEARCH)
    sql = f"SELECT * FROM flows WHERE {w} ORDER BY ts DESC" + (" LIMIT ? OFFSET ?" if limit else "")
    return [_flow_row(r) for r in db.query(sql, a + ([limit, offset] if limit else []))]

def count_flows_between(t0, t1, q="", risk=""):
    w, a = _between(t0, t1, q, risk, _FLOW_SEARCH)
    return db.query_one(f"SELECT COUNT(*) AS n FROM flows WHERE {w}", a)["n"]

def get_alerts_between(t0, t1, limit=None, offset=0, q="", risk=""):
    w, a = _between(t0, t1, q, risk, _ALERT_SEARCH)
    sql = f"SELECT * FROM alerts WHERE {w} ORDER BY ts DESC" + (" LIMIT ? OFFSET ?" if limit else "")
    return [_alert_row(r) for r in db.query(sql, a + ([limit, offset] if limit else []))]

def count_alerts_between(t0, t1, q="", risk=""):
    w, a = _between(t0, t1, q, risk, _ALERT_SEARCH)
    return db.query_one(f"SELECT COUNT(*) AS n FROM alerts WHERE {w}", a)["n"]

def get_sessions_between(t0, t1, limit=None, offset=0, q=""):
    """Honeypot sessions that started in the period (newest first); q searches IP, logins and commands."""
    sync_honeypot()
    ids = [r["session"] for r in db.query(
        "SELECT session FROM honeypot_events GROUP BY session HAVING MIN(timestamp) >= ? AND MIN(timestamp) < ? "
        "ORDER BY MIN(timestamp) DESC", (_iso(t0), _iso(t1)))]
    sessions = _build_sessions(ids[::-1])              # _build_sessions reverses again → newest first
    if q:
        q = q.lower()
        sessions = [s for s in sessions if q in s["src_ip"] or
                    any(q in c["cmd"].lower() for c in s["commands"]) or
                    any(q in c["username"].lower() for c in s["credentials_tried"])]   # not by password: it is never shown
    return sessions[offset:offset + limit] if limit else sessions

def get_summary_between(t0, t1):
    """Totals for the Reports page, worked out in SQL so long periods stay fast."""
    q1 = lambda sql, *a: db.query_one(sql, (t0, t1) + a)
    tot = q1("SELECT COUNT(*) AS n, COALESCE(SUM(pkts), 0) AS pkts FROM flows WHERE ts >= ? AND ts < ?")
    flows_by_risk = {"low": 0, "medium": 0, "high": 0}
    for r in db.query("SELECT risk_level, COUNT(*) AS n FROM flows WHERE ts >= ? AND ts < ? GROUP BY risk_level", (t0, t1)):
        flows_by_risk[r["risk_level"]] = r["n"]
    ips = db.query("""SELECT src_ip, COUNT(*) AS flows, MAX(confidence) AS confidence, MAX(redirected) AS redirected,
                             MAX(CASE risk_level WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) AS worst,
                             GROUP_CONCAT(DISTINCT dst_port) AS ports
                      FROM flows WHERE ts >= ? AND ts < ? GROUP BY src_ip ORDER BY worst DESC, flows DESC""", (t0, t1))
    levels = ["low", "medium", "high"]
    ip_rows = [{"src_ip": r["src_ip"], "flows": r["flows"], "risk_level": levels[r["worst"]],
                "confidence": r["confidence"], "redirected": bool(r["redirected"]),
                "ports": sorted((r["ports"] or "").split(","), key=lambda p: int(p) if p.isdigit() else 0)}
               for r in ips]
    ips_by_risk = {l: sum(1 for r in ip_rows if r["risk_level"] == l) for l in levels}
    ports = [{"port": r["dst_port"], "service": _PORT_NAMES.get(str(r["dst_port"]), "Unknown"), "flows": r["n"]}
             for r in db.query("""SELECT dst_port, COUNT(*) AS n FROM flows WHERE ts >= ? AND ts < ?
                                  GROUP BY dst_port ORDER BY n DESC""", (t0, t1))]
    daily = {}
    for r in db.query("""SELECT date(ts, 'unixepoch', 'localtime') AS day, risk_level, COUNT(*) AS n
                         FROM flows WHERE ts >= ? AND ts < ? GROUP BY day, risk_level ORDER BY day""", (t0, t1)):
        daily.setdefault(r["day"], {"day": r["day"], "low": 0, "medium": 0, "high": 0})[r["risk_level"]] = r["n"]
    alerts_by_risk = {"medium": 0, "high": 0}
    for r in db.query("SELECT risk_level, COUNT(*) AS n FROM alerts WHERE ts >= ? AND ts < ? GROUP BY risk_level", (t0, t1)):
        alerts_by_risk[r["risk_level"]] = r["n"]
    sessions = get_sessions_between(t0, t1)
    creds, cmds = {}, {}
    for s in sessions:
        for c in s["credentials_tried"]:
            k = c["username"] or "(empty)"; creds[k] = creds.get(k, 0) + 1   # by username: attempted passwords are never reported
        for c in s["commands"]:
            cmds[c["cmd"]] = cmds.get(c["cmd"], 0) + 1
    ranked = lambda d: [{"value": k, "count": n} for k, n in sorted(d.items(), key=lambda x: -x[1])]
    return {
        "total_flows": tot["n"], "total_packets": tot["pkts"], "flows_by_risk": flows_by_risk,
        "source_ips": len(ip_rows), "ips_by_risk": ips_by_risk, "ips": ip_rows,
        "top_ports": ports, "daily": list(daily.values()),
        "alerts_by_risk": alerts_by_risk,
        "redirects": q1("SELECT COUNT(*) AS n FROM redirects WHERE since >= ? AND since < ?")["n"],
        "sessions": len(sessions), "commands": sum(len(s["commands"]) for s in sessions),
        "login_attempts": sum(len(s["credentials_tried"]) for s in sessions),
        "top_credentials": ranked(creds), "top_commands": ranked(cmds),
    }


# ── Maintenance ────────────────────────────────────────────────
def delete_old_flows():
    """Flows older than KEEP_FLOWS_DAYS are deleted (alerts, redirects and honeypot events are kept)."""
    if KEEP_FLOWS_DAYS:
        db.execute("DELETE FROM flows WHERE ts < ?", (time.time() - KEEP_FLOWS_DAYS * 86400,))

def start_maintenance():
    def loop():
        while True:
            try:
                delete_old_flows()
                sync_honeypot()
                from respond.ip_manager.ip_lists import expire_blocks
                expire_blocks()   # lift blocks whose time is up (removes the firewall rule too)
            except Exception as e:
                print(f"[DB] maintenance error: {e}")
            time.sleep(60)
    threading.Thread(target=loop, daemon=True).start()
