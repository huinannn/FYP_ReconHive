# ============================================================
# abuseipdb.py — Second opinion from AbuseIPDB (abuseipdb.com)
# ============================================================
# AbuseIPDB is a community blacklist: server owners worldwide report IPs that attacked them.
# For an IP we get an Abuse Confidence Score (0–100 %) and how often it was reported.
# ReconHive shows this next to its own ML verdict, and counts how often the two agree.
# The API key is set on the server only (ABUSEIPDB_API_KEY in FYP/.env); it is never stored in the
# database or sent to the browser.
# Settings → IP reputation turns new lookups on/off; when off, saved results are still shown (marked cached).
# Auto reuses results for 24 h; Manual only queries on an explicit Refresh/check-all.
# Report windows are configured independently (30/60/90 days).
# ============================================================
import json, time, ipaddress, requests
from database import db
from config import ABUSEIPDB_API_KEY

API_URL      = "https://api.abuseipdb.com/api/v2/check"
CACHE_MINUTES = 24 * 60
MAX_AGE_DAYS = 60       # default report window; configurable in Settings
REPORTED_MIN = 25       # default reputation flag threshold, not an ML or blocking rule
# Results are stored in the abuseipdb_cache table (database/db.py).

def load_settings() -> dict:
    return {"enabled": True, "refresh_mode": "auto", "report_days": MAX_AGE_DAYS, "threshold": REPORTED_MIN,
            **db.get_setting("abuseipdb", {}), "api_key": ABUSEIPDB_API_KEY}   # key: .env only

def save_settings(data: dict):
    clean = {k: v for k, v in data.items() if k in ("enabled", "refresh_mode", "report_days", "threshold")}
    if "enabled" in clean and not isinstance(clean["enabled"], bool):
        raise ValueError("Integration enabled must be true or false")
    if clean.get("refresh_mode", "auto") not in ("auto", "manual"):
        raise ValueError("Refresh mode must be auto or manual")
    if type(clean.get("report_days", MAX_AGE_DAYS)) is not int or clean.get("report_days", MAX_AGE_DAYS) not in (30, 60, 90):
        raise ValueError("Report period must be 30, 60 or 90 days")
    threshold = clean.get("threshold", REPORTED_MIN)
    if type(threshold) is not int or not 0 <= threshold <= 100:
        raise ValueError("Reputation threshold must be a whole number from 0 to 100")
    db.set_setting("abuseipdb", clean)   # never the key


def _public(ip) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global
    except ValueError:
        return False


def cached(ip):
    row = db.query_one("SELECT checked, data FROM abuseipdb_cache WHERE ip = ?", (ip,))
    return {**json.loads(row["data"]), "checked": row["checked"],
            "threshold": load_settings()["threshold"]} if row else None


def check(ip, force=False) -> dict:
    """AbuseIPDB result for ip: {score, reports, users, last_reported, isp, usage, country, …}
    or {error: …}. Private IPs are never sent."""
    if not _public(ip):
        return {"error": "Private or local IP — not checked"}
    c = cached(ip)
    cfg = load_settings()
    days = cfg["report_days"]
    if c:
        c = {**c, "manual": cfg["refresh_mode"] == "manual", "requested_days": days}
    if not cfg["enabled"]:   # turned off: no new lookups, but a saved result is still shown
        return {**c, "disabled": True} if c else {"error": "AbuseIPDB is turned off (Settings → IP reputation)"}
    if cfg["refresh_mode"] == "manual" and not force:
        return {**c, "manual": True, "requested_days": days} if c else {
            "error": "No saved reputation result. Click Refresh to check this IP.", "needs_refresh": True}
    if c and not force and time.time() - c["checked"] < CACHE_MINUTES * 60 and c.get("days") == days:
        return c
    if not cfg["api_key"]:
        return c or {"error": "AbuseIPDB is not configured on the server (ABUSEIPDB_API_KEY)"}
    try:
        r = requests.get(API_URL, params={"ipAddress": ip, "maxAgeInDays": days},
                         headers={"Key": cfg["api_key"], "Accept": "application/json"}, timeout=8)
        if r.status_code == 429:
            return c or {"error": "AbuseIPDB daily limit reached — try again tomorrow"}
        if r.status_code in (401, 403):
            return {"error": "AbuseIPDB rejected the API key"}
        r.raise_for_status()
        d = r.json()["data"]
    except Exception as e:
        return c or {"error": f"AbuseIPDB not reachable ({type(e).__name__})"}
    result = {"score": d.get("abuseConfidenceScore", 0), "reports": d.get("totalReports", 0),
              "users": d.get("numDistinctUsers", 0), "last_reported": d.get("lastReportedAt"),
              "isp": d.get("isp"), "usage": d.get("usageType"), "country": d.get("countryCode"),
              "domain": d.get("domain"), "tor": d.get("isTor", False),
              "trusted": d.get("isWhitelisted") or False,   # AbuseIPDB's own allow-list (e.g. Google DNS)
              "days": days}
    db.execute("INSERT INTO abuseipdb_cache(ip, checked, data) VALUES(?, ?, ?) "
               "ON CONFLICT(ip) DO UPDATE SET checked = excluded.checked, data = excluded.data",
               (ip, time.time(), json.dumps(result)))
    return {**result, "checked": time.time(), "manual": cfg["refresh_mode"] == "manual", "threshold": cfg["threshold"]}


def agreement(attackers: list) -> dict:
    """How often AbuseIPDB agrees with the ML verdict, using cached checks only (no API calls).
    attackers = profile.attackers() rows. "Reported" = score >= the saved reputation threshold."""
    out = {}
    threshold = load_settings()["threshold"]
    for level in ("high", "medium", "low"):
        ips = [a["ip"] for a in attackers if a["risk_level"] == level and _public(a["ip"])]
        res = [c for c in (cached(ip) for ip in ips) if c]
        out[level] = {"ips": len(ips), "checked": len(res),
                      "reported": sum(1 for c in res if c["score"] >= threshold)}
    out["threshold"] = threshold
    return out
