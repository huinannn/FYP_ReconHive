# ============================================================
# geo_lookup.py — IP geolocation (free, no API key needed)
# Uses ip-api.com free tier (45 req/min, no key required)
# ============================================================
import json, time, threading, requests
from collections import OrderedDict
from database import db

_cache = OrderedDict()   # ip → geo dict
_lock  = threading.Lock()
_CACHE_MAX = 500
_LAST_REQ  = 0
_MIN_INTERVAL = 1.4      # respect 45 req/min limit
_loaded = False          # saved locations (geo_cache table) read into memory once


def _load_saved():
    """Read the saved locations once, so the map shows every dot right after a restart."""
    global _loaded
    if _loaded: return
    with _lock:
        if _loaded: return
        for r in db.query("SELECT ip, data FROM geo_cache ORDER BY checked"):
            _cache[r["ip"]] = json.loads(r["data"])
        _loaded = True

def lookup(ip: str) -> dict:
    """Return geo dict for ip. Always returns something (never raises)."""
    # Private / local IPs
    if _is_private(ip):
        return {"country":"Local Network","country_code":"LO","city":"–","lat":0,"lon":0,"isp":"Private","flag":"🏠"}

    _load_saved()
    with _lock:
        if ip in _cache:
            return _cache[ip]

    # Live lookup
    result = _fetch_live(ip)
    _store(ip, result)
    return result


_fill_busy = threading.Lock()

def fill_background(ips):
    """Look up missing IPs in a background thread (ip-api.com allows ~1 lookup per 1.4 s),
    so pages load at once and the new results appear on their next refresh."""
    if not ips or not _fill_busy.acquire(blocking=False):
        return                                    # nothing to do, or a fill is already running
    def run():
        try:
            for ip in ips: lookup(ip)
        finally:
            _fill_busy.release()
    threading.Thread(target=run, daemon=True).start()


def lookup_batch(ips: list) -> dict:
    """Lookup multiple IPs, return {ip: geo_dict}."""
    return {ip: lookup(ip) for ip in ips}


# ── Internals ─────────────────────────────────────────────────
def _fetch_live(ip: str) -> dict:
    global _LAST_REQ
    try:
        # Rate limit
        wait = _MIN_INTERVAL - (time.time() - _LAST_REQ)
        if wait > 0:
            time.sleep(wait)
        _LAST_REQ = time.time()

        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=country,countryCode,city,lat,lon,isp,status",
            timeout=3
        )
        d = r.json()
        if d.get("status") == "success":
            return {
                "country":      d.get("country","Unknown"),
                "country_code": d.get("countryCode","??"),
                "city":         d.get("city","Unknown"),
                "lat":          d.get("lat", 0),
                "lon":          d.get("lon", 0),
                "isp":          d.get("isp","Unknown"),
                "flag":         _flag(d.get("countryCode","")),
            }
    except Exception:
        pass
    return {"country":"Unknown","country_code":"??","city":"–","lat":0,"lon":0,"isp":"Unknown","flag":"🌐"}


def _store(ip, result):
    with _lock:
        if len(_cache) >= _CACHE_MAX:
            _cache.popitem(last=False)
        _cache[ip] = result
    if result.get("country_code") != "??":   # failed lookups are not saved, so they are tried again later
        db.execute("INSERT INTO geo_cache(ip, checked, data) VALUES(?, ?, ?) "
                   "ON CONFLICT(ip) DO UPDATE SET checked = excluded.checked, data = excluded.data",
                   (ip, time.time(), json.dumps(result)))


def _is_private(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
        return (a == 10 or a == 127 or
                (a == 172 and 16 <= b <= 31) or
                (a == 192 and b == 168))
    except Exception:
        return False


def _flag(code: str) -> str:
    if len(code) != 2:
        return "🌐"
    return chr(0x1F1E6 + ord(code[0]) - 65) + chr(0x1F1E6 + ord(code[1]) - 65)


def get_all_cached() -> dict:
    _load_saved()
    with _lock:
        return dict(_cache)
