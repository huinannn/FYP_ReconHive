# ============================================================
# honeypot_redirect.py — iptables redirect to the Cowrie honeypot
# ============================================================
# A redirected attacker's SSH connections (port 22) are sent to Cowrie (port 2222)
# with a NAT rule, so they land in the fake system instead of the real one.
# Redirects are saved in the database (table: redirects) and re-applied when
# the app starts, because iptables rules are lost when the server reboots.
# Needs root on Linux (run.sh runs as sudo).
# ============================================================
import ipaddress, subprocess, sys, time
from config import HONEYPOT_PORT, REAL_SSH_PORT
from database import db


def valid_ip(ip) -> bool:
    try: ipaddress.ip_address(ip); return True
    except (ValueError, TypeError): return False


def _iptables(action: str, src_ip: str) -> bool:
    """Run one iptables command. The IP is checked first and passed as a separate
    argument (no shell), so it can never be turned into an extra command."""
    if not sys.platform.startswith("linux") or not valid_ip(src_ip):   # iptables exists only on Linux
        return False
    cmd = ["iptables", "-t", "nat", action, "PREROUTING", "-s", str(ipaddress.ip_address(src_ip)),
           "-p", "tcp", "--dport", str(REAL_SSH_PORT), "-j", "REDIRECT", "--to-port", str(HONEYPOT_PORT)]
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def _apply(src_ip: str) -> bool:
    return _iptables("-C", src_ip) or _iptables("-A", src_ip)   # -C: rule already there


def redirect_ip(src_ip: str) -> bool:
    """Install the NAT rule for src_ip and record it in the DB ONLY when the rule is actually in place.
    Firewall and DB are kept consistent: if the rule installs but the DB write fails, the rule is rolled
    back so neither side claims a redirect. Returns True on success; False if already redirected, the
    iptables rule could not be installed, or the DB write failed."""
    if not valid_ip(src_ip) or is_redirected(src_ip):
        return False
    if not _apply(src_ip):
        print(f"[REDIRECT] {src_ip} -> {HONEYPOT_PORT}  (iptables failed — not recorded)")
        return False
    try:   # record the redirect only when the rule really exists, so is_redirected() can never report a false success
        db.execute("INSERT INTO redirects(ip, since, released) VALUES(?, ?, NULL) "
                   "ON CONFLICT(ip) DO UPDATE SET since = excluded.since, released = NULL",
                   (src_ip, time.time()))
    except Exception as error:   # firewall and DB must not disagree → undo the rule we just installed
        _iptables("-D", src_ip)
        print(f"[REDIRECT] {src_ip} rolled back — DB write failed ({type(error).__name__}: {error})")
        return False
    print(f"[REDIRECT] {src_ip} -> {HONEYPOT_PORT}  (ok)")
    return True


def _rule_present(src_ip: str):
    """True / False whether the NAT rule exists; None if iptables could not be asked (error, no rights).
    Off Linux there is no iptables, so there is never a rule."""
    if not sys.platform.startswith("linux"):
        return False
    cmd = ["iptables", "-t", "nat", "-C", "PREROUTING", "-s", str(ipaddress.ip_address(src_ip)),
           "-p", "tcp", "--dport", str(REAL_SSH_PORT), "-j", "REDIRECT", "--to-port", str(HONEYPOT_PORT)]
    try:
        rc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    except OSError:
        return None
    return True if rc == 0 else False if rc == 1 else None   # iptables -C: 0 = exists, 1 = not found


def remove_redirect(src_ip: str) -> bool:
    """Remove the NAT rule for src_ip (every copy) and mark it released.
    Returns False — and keeps the redirect recorded — if the rule could not be removed,
    so a release is never reported while the attacker (or admin) is still sent to Cowrie."""
    if not valid_ip(src_ip): return False
    for _ in range(5):                      # duplicates: delete until none is left
        if _rule_present(src_ip) is not True: break
        _iptables("-D", src_ip)
    if _rule_present(src_ip) is not False:  # still there, or iptables unusable
        return False
    db.execute("UPDATE redirects SET released = ? WHERE ip = ? AND released IS NULL", (time.time(), src_ip))
    return True


def is_redirected(src_ip: str) -> bool:
    return db.query_one("SELECT 1 AS x FROM redirects WHERE ip = ? AND released IS NULL", (src_ip,)) is not None


def get_redirected_ips() -> list:
    return [{"ip": r["ip"], "since": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["since"]))}
            for r in db.query("SELECT ip, since FROM redirects WHERE released IS NULL ORDER BY since DESC")]


def restore_rules():
    """Re-apply the rules of all active redirects (called at startup). A whitelisted (trusted) IP is
    released instead, so a management IP is never sent back to Cowrie after a restart."""
    from respond.ip_manager.ip_lists import is_whitelisted
    for r in db.query("SELECT ip FROM redirects WHERE released IS NULL"):
        if is_whitelisted(r["ip"]): remove_redirect(r["ip"])
        else: _apply(r["ip"])
