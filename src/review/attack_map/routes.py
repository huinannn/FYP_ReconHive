# review/attack_map/routes.py — API for the Attack Map page
from flask import Blueprint, jsonify, request
from database import log_handler as lh
from review.attack_map import geo_lookup as geo
from respond.ip_manager import ip_lists

bp = Blueprint("attack_map", __name__)

@bp.route("/api/geo")
def api_geo():
    cached = geo.get_all_cached()
    live_budget = 3   # ip-api.com is rate limited; resolve a few new IPs per call
    result = []
    for row in lh.get_geo_ips(request.args.get("range", "all")):   # worst risk per IP within the selected time range
        ip = row["src_ip"]
        if ip not in cached and not geo._is_private(ip):
            if live_budget == 0: continue
            live_budget -= 1
        result.append({"ip": ip, "risk_level": row["risk_level"], "flow_count": row["flow_count"], "last_ts": row.get("last_ts"),
                       "confidence": row["confidence"], "redirected": bool(row["redirected"]),
                       "blocked": ip_lists.is_blocked(ip), "whitelisted": ip_lists.is_whitelisted(ip),
                       **geo.lookup(ip)})
    return jsonify(result)
