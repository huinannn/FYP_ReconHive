# detect/explainable_ai/routes.py — API for the Explainable AI page
from flask import Blueprint, jsonify, request
from database import log_handler as lh
from detect.ml_classifier import predictor

bp = Blueprint("explainable_ai", __name__)
_RANK = {"low": 0, "medium": 1, "high": 2}

@bp.route("/api/analysis/<ip>")
def api_analysis(ip):
    """One IP's retained flows + a per-flow explanation of one of them
    (?flow=<id>, default: its worst-rated flow, newest first).
    With ?explain=1 returns ONLY that flow's explanation: the flow list does not change
    between clicks on the same IP, so a click needn't resend thousands of rows."""
    keep = ("id", "ts", "ts_human", "dst_port", "port_name", "risk_level", "confidence", "attack_type", "attack_confidence")
    want = request.args.get("flow", type=int)
    def _flow(pick):
        why = predictor.explain_flow(pick["features"]) if pick["features"] else None
        return {**{k: pick[k] for k in keep}, "probabilities": pick["probabilities"]}, why
    if request.args.get("explain") == "1":   # light response: explanation (+ IP summary) without the full flow list → fast first paint
        if want is not None:                 # a specific flow clicked: only its explanation changed
            pick = lh.get_flow(want, ip)
            if not pick: return jsonify({'error': 'Flow not found for this IP'}), 404
            flow, why = _flow(pick)
            return jsonify({"flow": flow, "why": why})
        flows = lh.get_ip_flow_summaries(ip)   # no flow given: pick the worst + the IP summary for the chips (cheap; the rows are not serialised)
        if not flows: return jsonify({"error": "IP not found"}), 404
        selected = max(flows, key=lambda f: (_RANK[f["risk_level"]], f["id"]))
        flow, why = _flow(lh.get_flow(selected["id"], ip))
        types = [f["attack_type"] for f in flows if f["attack_type"]]
        return jsonify({"flow": flow, "why": why,
            "worst": max(flows, key=lambda f: _RANK[f["risk_level"]])["risk_level"],
            "flow_count": len(flows), "redirected": any(f["redirected"] for f in flows),
            "ports": sorted({f["dst_port"] for f in flows}),
            "attack_type": max(set(types), key=types.count) if types else None})
    flows = lh.get_ip_flow_summaries(ip)
    if want is not None:
        pick = lh.get_flow(want, ip)
        if not pick: return jsonify({'error': 'Flow not found for this IP'}), 404
        if not any(f['id'] == want for f in flows): flows.append(pick)
    else:
        if not flows: return jsonify({"error": "IP not found"}), 404
        selected = max(flows, key=lambda f: (_RANK[f["risk_level"]], f["id"]))
        pick = lh.get_flow(selected['id'], ip)
    flow, why = _flow(pick)
    worst = max(flows, key=lambda f: _RANK[f["risk_level"]])["risk_level"]
    types = [f["attack_type"] for f in flows if f["attack_type"]]
    return jsonify({
        "ip": ip, "worst": worst, "flow_count": len(flows), "redirected": any(f["redirected"] for f in flows),
        "ports": sorted({f["dst_port"] for f in flows}), "attack_type": max(set(types), key=types.count) if types else None,
        "flows": [{k: f[k] for k in keep} for f in flows],
        "flow": flow,
        "why": why,
    })
