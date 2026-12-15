# respond/honeypot/routes.py — API for the Honeypot page
from flask import Blueprint, jsonify
from database import log_handler as lh
from review.mitre_attack import mitre_map
from respond.honeypot.honeypot_redirect import get_redirected_ips, remove_redirect, valid_ip

bp = Blueprint("honeypot", __name__)

@bp.route("/api/honeypot/<session>/recording")
def api_honeypot_recording(session):
    from respond.honeypot.tty_recording import session_recording
    lh.sync_honeypot()
    if not lh.db.query_one("SELECT 1 FROM honeypot_events WHERE session=? LIMIT 1", (session,)):
        return jsonify({"error": "Session not found"}), 404
    try:
        response = jsonify(session_recording(session))
        response.headers["Cache-Control"] = "no-store"
        return response
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422

@bp.route("/api/honeypot")
def api_honeypot():
    sessions = lh.get_honeypot_sessions(limit=None)   # show every honeypot session (the page's pager handles paging); session volume is low
    for s in sessions:   # MITRE ATT&CK techniques seen in each session
        for c in s["commands"]:
            c["mitre"] = mitre_map.for_command(c["cmd"])
        ids = (["T1110.001"] if any(not c["success"] for c in s["credentials_tried"]) else []) +               (["T1078"] if any(c["success"] for c in s["credentials_tried"]) else []) +               [t for c in s["commands"] for t in c["mitre"]]
        s["mitre"] = [mitre_map.info(t) for t in dict.fromkeys(ids)]
    return jsonify(sessions)

@bp.route("/api/honeypot-notifications")
def api_honeypot_notifications():
    """Recent honeypot connects/logins for dashboard pop-ups. Syncs first (incremental, lock-protected)
    so toasts are near-real-time; read-only, separate from the ML alerts table."""
    lh.sync_honeypot()
    return jsonify(lh.get_honeypot_notifications())

@bp.route("/api/redirected")
def api_redirected():
    return jsonify(get_redirected_ips())

@bp.route("/api/unblock/<ip>", methods=["POST"])
def api_unblock(ip):
    if not valid_ip(ip): return jsonify({"error": "Invalid IP address"}), 400
    if not remove_redirect(ip):
        return jsonify({"error": "Could not remove the iptables redirect (run ReconHive with sudo); the IP is still redirected"}), 500
    return jsonify({"status": "ok", "ip": ip})
