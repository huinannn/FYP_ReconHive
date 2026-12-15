# ============================================================
# ip_lists.py — Blocklist and whitelist (database table: ip_lists)
# ============================================================
import time
from database import db
from respond.ip_manager import firewall


# ── Blocklist ─────────────────────────────────────────────────
# A block is recorded ONLY when its iptables DROP rule is really in place (firewall.py), and the
# record is removed only when the rule is gone, so the IP Manager never shows a block that isn't enforced.
def block_ip(ip: str, reason: str = "Manual block", duration_hours: int = 24) -> bool:
    """duration_hours = 0 blocks for good (no expiry). False if the firewall rule could not be added."""
    if not firewall.drop(ip):
        return False
    try:
        db.execute("INSERT INTO ip_lists(ip, list, reason, added, expires) VALUES(?, 'block', ?, ?, ?) "
                   "ON CONFLICT(ip, list) DO UPDATE SET reason = excluded.reason, added = excluded.added, "
                   "expires = excluded.expires",
                   (ip, reason, time.time(), time.time() + duration_hours * 3600 if duration_hours > 0 else None))
    except Exception:
        firewall.allow(ip)   # firewall and DB must agree: undo the rule we just added
        raise
    return True

def unblock_ip(ip: str) -> bool:
    """False (block kept) if the firewall rule could not be removed."""
    if not firewall.allow(ip):
        return False
    db.execute("DELETE FROM ip_lists WHERE ip = ? AND list = 'block'", (ip,))
    return True

def _drop_expired():
    """Lift blocks whose time is up (rule first, then the record)."""
    for r in db.query("SELECT ip FROM ip_lists WHERE list = 'block' AND expires IS NOT NULL AND expires < ?", (time.time(),)):
        unblock_ip(r["ip"])

expire_blocks = _drop_expired   # called every minute by the maintenance loop, so expiry doesn't wait for a page view

def restore_blocks():
    """Re-apply the DROP rules of all active blocks (called at startup: iptables rules are lost on reboot)."""
    _drop_expired()
    for r in db.query("SELECT ip FROM ip_lists WHERE list = 'block'"):
        if not firewall.drop(r["ip"]):
            print(f"[BLOCK] {r['ip']}: firewall rule could not be restored (run with sudo)")

def is_blocked(ip: str) -> bool:
    _drop_expired()
    return db.query_one("SELECT 1 AS x FROM ip_lists WHERE ip = ? AND list = 'block'", (ip,)) is not None

def get_blocklist() -> list:
    _drop_expired()
    now = time.time()
    return [{"ip": r["ip"], "reason": r["reason"],
             "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["added"])),
             "expires_in": f"{max(0, int(r['expires'] - now)) // 3600}h" if r["expires"] else "never",
             "added_ts": r["added"], "expires_ts": r["expires"]}
            for r in db.query("SELECT * FROM ip_lists WHERE list = 'block' ORDER BY added DESC")]


# ── Whitelist ─────────────────────────────────────────────────
def whitelist_ip(ip: str, reason: str = "Whitelisted"):
    db.execute("INSERT OR IGNORE INTO ip_lists(ip, list, reason, added) VALUES(?, 'white', ?, ?)",
               (ip, reason, time.time()))

def remove_whitelist(ip: str):
    db.execute("DELETE FROM ip_lists WHERE ip = ? AND list = 'white'", (ip,))

def is_whitelisted(ip: str) -> bool:
    return db.query_one("SELECT 1 AS x FROM ip_lists WHERE ip = ? AND list = 'white'", (ip,)) is not None

def get_whitelist() -> list:
    return [r["ip"] for r in db.query("SELECT ip FROM ip_lists WHERE list = 'white' ORDER BY added")]


# ── IPs added by hand ─────────────────────────────────────────
# An IP the analyst blocked or whitelisted stays on the IP Manager after it is unblocked / removed from
# the whitelist (shown as Normal), even if it never sent traffic. Kept as list = 'tracked'.
def track_ip(ip: str):
    db.execute("INSERT OR IGNORE INTO ip_lists(ip, list, reason, added) VALUES(?, 'tracked', '', ?)", (ip, time.time()))

def tracked_ips() -> list:
    return [r["ip"] for r in db.query("SELECT ip FROM ip_lists WHERE list = 'tracked'")]


# ── Status of observed IPs ─────────────────────────────────────
def get_ip_status(ips: list) -> list:
    return [{"ip": ip, "blocked": is_blocked(ip), "whitelisted": is_whitelisted(ip)} for ip in ips]
