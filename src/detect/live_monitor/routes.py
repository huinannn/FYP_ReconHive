# detect/live_monitor/routes.py — API for the Live Monitor page
import io
from flask import Blueprint, jsonify, request, send_file
from database import log_handler as lh

bp = Blueprint("live_monitor", __name__)

@bp.get('/api/flows/<int:flow_id>/pcap')
def flow_pcap(flow_id):
    from detect.live_monitor import packet_store
    flow = lh.db.query_one('SELECT id FROM flows WHERE id = ?', (flow_id,))
    if not flow:
        return jsonify(error='Flow not found'), 404
    if request.args.get('info') == '1':
        return jsonify(packet_store.info(flow_id))
    data = packet_store.download(flow_id)
    if data is None:
        return jsonify(error='No retained PCAP for this flow'), 404
    response = send_file(io.BytesIO(data), mimetype='application/vnd.tcpdump.pcap', as_attachment=True,
                         download_name=f'reconhive-flow-{flow_id}.pcap', max_age=0)
    response.headers['Cache-Control'] = 'no-store'
    return response

@bp.route("/api/traffic")
def api_traffic():
    return jsonify(lh.get_recent_traffic(int(request.args.get("limit", 100))))


@bp.get('/api/flow-history')
def api_flow_history():
    try:
        return jsonify(lh.get_flow_history(page=int(request.args.get('page', 1)),
                       risk=request.args.get('risk', ''), attack_type=request.args.get('attack_type', ''),
                       source_ip=request.args.get('source_ip', ''), day=request.args.get('day', ''),
                       start=float(request.args['start']) if 'start' in request.args else None,
                       end=float(request.args['end']) if 'end' in request.args else None,
                       source_exact=request.args.get('source_exact') == '1'))
    except ValueError as error:
        return jsonify(error=str(error)), 400


@bp.get('/api/flow-history/options')
def api_flow_history_options():
    return jsonify(lh.get_flow_history_options())

@bp.route("/api/stats")
def api_stats():
    return jsonify(lh.get_stats_summary())

@bp.route("/api/risk-summary")
def api_risk_summary():
    return jsonify(lh.get_risk_summary())

@bp.route("/api/monitor-summary")
def api_monitor_summary():
    from detect.live_monitor.monitor import REDIRECT_AFTER_HIGH   # imported here like settings/routes.py: monitor loads after the app
    from detect.ml_classifier import predictor
    s = lh.get_monitor_summary(request.args.get("range", "24h"))
    s["now"] = lh.get_threat_status(REDIRECT_AFTER_HIGH)   # status of the last 15 min, whatever the period
    predictor._load()
    s["known_types"] = [str(c) for c in predictor._attack.classes_] if predictor._attack is not None else []   # what the attack-type model can name
    return jsonify(s)

@bp.route("/api/ip-table")
def api_ip_table():
    return jsonify(lh.get_ip_table())

@bp.get("/api/ip-orgs")
def api_ip_orgs():
    """Organisation (ISP) per IP for the Live Monitor, e.g. 'Google LLC', from the saved ip-api.com results.
    Unknown IPs are looked up in the background and appear on the next poll."""
    from review.attack_map import geo_lookup as geo
    ips = [ip for ip in request.args.get("ips", "").split(",") if ip][:200]
    cache, out, missing = geo.get_all_cached(), {}, []
    for ip in ips:
        if geo._is_private(ip):
            out[ip] = "Private network"
        elif ip in cache and cache[ip].get("isp") not in (None, "", "Unknown"):
            out[ip] = cache[ip]["isp"]
        else:
            missing.append(ip)
    geo.fill_background(missing)
    return jsonify(out)

@bp.get("/api/flow-buckets")
def api_flow_buckets():
    """Chart drill-down: flows per bar inside [start, end) (unix seconds)."""
    try:
        return jsonify(lh.get_flow_buckets(float(request.args["start"]), float(request.args["end"])))
    except (KeyError, ValueError) as error:
        return jsonify(error=str(error)), 400
