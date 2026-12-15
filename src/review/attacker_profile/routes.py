# review/attacker_profile/routes.py — API for the Attacker Profile page (+ AbuseIPDB second opinion)
import ipaddress
from flask import Blueprint, jsonify, request
from review.attacker_profile import profile as pf
from review.attacker_profile import abuseipdb as aip
from review.attack_map import geo_lookup as geo

bp = Blueprint("attacker_profile", __name__)
CHECK_ALL_MAX = 50     # IPs checked per "Check all" click (the free plan allows ~1,000 checks a day)

def _valid(ip):
    try: ipaddress.ip_address(ip); return True
    except ValueError: return False

_fill_geo = geo.fill_background   # missing countries appear on the next refresh

@bp.route("/api/attackers")
def api_attackers():
    """The table: every source IP + its country (geo cache) and AbuseIPDB score (saved results only,
    so loading the table never uses up AbuseIPDB checks)."""
    geo_cache = geo.get_all_cached()
    rows = pf.attackers()
    for a in rows:
        g, c = geo_cache.get(a["ip"]) or {}, aip.cached(a["ip"])
        a["country"], a["flag"] = g.get("country"), g.get("flag")
        a["abuse"] = {"score": c["score"], "trusted": c.get("trusted", False)} if c else None
    _fill_geo([a["ip"] for a in rows if a["ip"] not in geo_cache])
    return jsonify(rows)

@bp.route("/api/attacker/<ip>")
def api_attacker(ip):
    if not _valid(ip): return jsonify({"error": "Invalid IP address"}), 400
    p = pf.profile(ip)
    return jsonify(p) if p else (jsonify({"error": "Nothing recorded for this IP"}), 404)

@bp.route("/api/abuseipdb/<ip>")
def api_abuseipdb(ip):
    if not _valid(ip): return jsonify({"error": "Invalid IP address"}), 400
    return jsonify(aip.check(ip, force=request.args.get("force") == "1"))


@bp.get('/api/attacker/<ip>/evidence')
def api_attacker_evidence(ip):
    if not _valid(ip): return jsonify({'error':'Invalid IP address'}),400
    try:
        page = max(1, min(1000000, int(request.args.get('page', 1))))
    except (TypeError, ValueError):
        return jsonify({'error':'Page must be an integer'}),400
    kind = request.args.get('kind', 'network')
    size = 10
    if kind == 'http':
        from detect.http_inspection.store import list_findings
        result = list_findings(size, (page-1)*size, ip)
    elif kind == 'network':
        import json
        from database import db
        rows = db.query('SELECT f.*,p.flow_id AS pcap_flow_id FROM flows f '
                        'LEFT JOIN flow_pcaps p ON p.flow_id=f.id WHERE f.src_ip=? '
                        'ORDER BY f.ts DESC,f.id DESC LIMIT ? OFFSET ?', (ip,size,(page-1)*size))
        for row in rows:
            row['features'] = json.loads(row['features'] or '{}')
            row['has_pcap'] = row.pop('pcap_flow_id') is not None
            row.pop('explanation', None)
        result = {'rows':rows,'total':db.query_one('SELECT COUNT(*) n FROM flows WHERE src_ip=?',(ip,))['n']}
    else:
        return jsonify({'error':'Unknown evidence type'}),400
    return jsonify({**result,'page':page,'page_size':size,'source_ip':ip,'kind':kind})

@bp.route("/api/abuseipdb-agreement")
def api_abuseipdb_agreement():
    return jsonify(aip.agreement(pf.attackers()))

@bp.route("/api/abuseipdb-check-all", methods=["POST"])
def api_abuseipdb_check_all():
    """Check the attacker IPs that have no cached result yet (worst risk first)."""
    todo = [a["ip"] for a in pf.attackers() if aip._public(a["ip"]) and not aip.cached(a["ip"])][:CHECK_ALL_MAX]
    errors = [r["error"] for r in (aip.check(ip, force=True) for ip in todo) if "error" in r]
    return jsonify({"checked": len(todo) - len(errors), "error": errors[0] if errors else None,
                    "agreement": aip.agreement(pf.attackers())})

@bp.route("/api/abuseipdb-settings")
def api_abuseipdb_settings():
    cfg = aip.load_settings()
    return jsonify({"enabled": cfg["enabled"], "configured": bool(cfg["api_key"]),
                    "refresh_mode": cfg["refresh_mode"], "report_days": cfg["report_days"], "threshold": cfg["threshold"]})

@bp.route("/api/abuseipdb-settings", methods=["POST"])
def api_abuseipdb_settings_save():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Settings must be a JSON object"}), 400
    cfg = aip.db.get_setting("abuseipdb", {})   # stored settings only, so the server key is never written to the database
    cfg.update({k: v for k, v in data.items() if k in ("enabled", "refresh_mode", "report_days", "threshold")})
    try:
        aip.save_settings(cfg)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "saved"})
