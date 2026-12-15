# respond/ip_manager/routes.py — API for the IP Manager page
import ipaddress, re, time
from flask import Blueprint, jsonify, request
from database import db
from respond.ip_manager import ip_lists
from review.attacker_profile import profile as pf

bp = Blueprint("ip_manager", __name__)

def _valid_ip(ip):
    try: ipaddress.ip_address(ip); return True
    except ValueError: return False

def _block_refused(ip):
    """Why this IP must not get a DROP rule, or None. Blocking your own address would cut off this dashboard
    and SSH (only the AWS console could undo it); loopback / link-local would break the server itself
    (169.254.169.254 is the EC2 metadata service)."""
    address = ipaddress.ip_address(ip)
    if ip == request.remote_addr:
        return "This is your own IP address. Blocking it would lock you out of the dashboard and SSH."
    if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
        return "This address belongs to the server or the network itself and cannot be blocked."
    if ip_lists.is_whitelisted(ip):
        return "This IP is whitelisted (trusted). Remove it from the whitelist first."
    return None

def _redirect_reason(ip):
    """Which redirect rule sent this IP to the honeypot: the "(…)" part of its High alert, e.g. "3 High flows within 60 s"."""
    r = db.query_one("SELECT message FROM alerts WHERE src_ip = ? AND message LIKE '%redirected to honeypot%' "
                     "ORDER BY ts DESC LIMIT 1", (ip,))
    m = re.search(r"\(([^)]*)\)\s*$", r["message"]) if r else None
    return f"Auto-redirect: {m.group(1)}" if m else "Auto-redirect rule"   # older alerts did not record which rule

@bp.route("/api/ip-manager")
def api_ip_manager():
    """One list for the whole page: every IP seen in traffic, blocked or whitelisted, with its status
    (blocked / whitelisted / honeypot / watching / normal), so the table can be filtered and searched.
    watching = Medium/High risk with no action yet; normal = Low risk (nothing to watch)."""
    seen = {a["ip"]: a for a in pf.attackers()}
    blocked = {b["ip"]: b for b in ip_lists.get_blocklist()}
    white = {r["ip"]: r for r in db.query("SELECT ip, reason, added FROM ip_lists WHERE list = 'white'")}
    in_honeypot = {r["ip"]: r["since"] for r in db.query("SELECT ip, since FROM redirects WHERE released IS NULL")}
    rows = []
    for ip in set(seen) | set(blocked) | set(white) | set(ip_lists.tracked_ips()):   # tracked: added by hand, stays after unblock / unwhitelist
        a, b, w = seen.get(ip, {}), blocked.get(ip), white.get(ip)
        status = ("blocked" if b else "whitelisted" if w else "honeypot" if ip in in_honeypot
                  else "watching" if a.get("risk_level") in ("high", "medium") else "normal")
        hp_since = in_honeypot.get(ip) if status == "honeypot" else None
        rows.append({
            "ip": ip, "risk_level": a.get("risk_level"), "attack_type": a.get("attack_type"),
            "last_seen": a.get("last_seen"), "status": status,
            "reason": (b or {}).get("reason") or (w or {}).get("reason") or (_redirect_reason(ip) if hp_since else ""),
            "added": (b or {}).get("ts") or (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(w["added"])) if w else ""),
            "expires_in": (b or {}).get("expires_in", ""),
            "added_ts": (b or {}).get("added_ts") or (w or {}).get("added") or hp_since,   # epoch seconds, for the table
            "expires_ts": (b or {}).get("expires_ts"),   # None = never ends (or not blocked)
        })
    order = {"blocked": 0, "whitelisted": 1, "honeypot": 2, "watching": 3, "normal": 4}
    risk = {"high": 0, "medium": 1, "low": 2, None: 3}
    rows.sort(key=lambda r: (order[r["status"]], risk[r["risk_level"]], r["ip"]))
    return jsonify({"ips": rows})

@bp.route("/api/ip-manager/<action>", methods=["POST"])
def api_ip_manager_action(action):
    data = request.json or {}
    ip = (data.get("ip") or "").strip()
    if not _valid_ip(ip): return jsonify({"error": "Invalid IP address"}), 400
    if action == "block":
        error = _block_refused(ip)
        if error: return jsonify({"error": error}), 400
        try: hours = int(data.get("hours", 24))
        except (TypeError, ValueError): return jsonify({"error": "Block duration must be a whole number of hours"}), 400
        if hours < 0: return jsonify({"error": "Block duration must be a whole number of hours"}), 400
        if not ip_lists.block_ip(ip, data.get("reason") or "Manual block", hours):
            return jsonify({"error": "The firewall rule could not be added, so the IP was not blocked (run ReconHive with sudo on Linux)"}), 500
    elif action == "unblock":
        if not ip_lists.unblock_ip(ip):
            return jsonify({"error": "The firewall rule could not be removed, so the IP is still blocked (run ReconHive with sudo)"}), 500
    elif action == "whitelist":
        if ip_lists.is_blocked(ip) and not ip_lists.unblock_ip(ip):   # trusted IP: its traffic must not be dropped
            return jsonify({"error": "The firewall block could not be removed (run ReconHive with sudo)"}), 500
        ip_lists.whitelist_ip(ip, data.get("reason") or "Whitelisted")
        from respond.honeypot.honeypot_redirect import is_redirected, remove_redirect
        if is_redirected(ip) and not remove_redirect(ip):   # trusted IP: free it from the honeypot now
            return jsonify({"error": "Whitelisted, but the honeypot redirect could not be removed (run ReconHive with sudo)",
                            "ip": ip, "action": action}), 500
    elif action == "unwhitelist": ip_lists.remove_whitelist(ip)
    else: return jsonify({"error": "Unknown action"}), 404
    ip_lists.track_ip(ip)   # keep it on the list (as Normal) after it is unblocked / removed from the whitelist
    return jsonify({"status": "ok", "ip": ip, "action": action})
