# review/mitre_attack/routes.py — API for the MITRE ATT&CK page
from flask import Blueprint, jsonify
from review.mitre_attack import mitre_map

bp = Blueprint("mitre_attack", __name__)

@bp.route("/api/mitre")
def api_mitre():
    return jsonify(mitre_map.matrix())
