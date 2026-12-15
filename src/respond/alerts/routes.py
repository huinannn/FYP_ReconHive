# respond/alerts/routes.py — API for the Alerts page (alert list + email settings)
import re
from flask import Blueprint, jsonify, request
from database import log_handler as lh
from review.mitre_attack import mitre_map
from detect.ml_classifier import predictor
from respond.alerts.email_sender import send_test_email, load_settings, save_settings, get_email_log, _mail_configured
from config import MAIL_MODE

bp = Blueprint("alerts", __name__)

@bp.route('/api/http-notifications')
def api_http_notifications():
    return jsonify(lh.get_http_notifications(50))

@bp.route('/api/http-findings')
def api_http_findings():
    from detect.http_inspection import store
    try:
        result=store.list_findings(request.args.get('limit',100),request.args.get('offset',0),request.args.get('src_ip') or None)
    except (ValueError,TypeError):
        return jsonify({'error':'Limit and offset must be integers'}),400
    return jsonify(result)


@bp.route('/api/http-inspection/status')
def api_http_inspection_status():
    from detect.http_inspection.runtime import status
    return jsonify(status())

@bp.route("/api/alerts")
def api_alerts():
    alerts = lh.get_recent_alerts(int(request.args.get("limit", 50)))
    for a in alerts:   # MITRE ATT&CK technique + attack type behind each alert
        a["mitre"] = mitre_map.for_ip(a["src_ip"], a["risk_level"])
        a["attack_type"] = lh.attack_type_at(a["src_ip"], a["ts"])
    return jsonify(alerts)

@bp.route('/api/alerts/<int:alert_id>/explanation')
def api_alert_explanation(alert_id):
    row = lh.db.query_one('SELECT * FROM alerts WHERE id = ?', (alert_id,))
    if not row:
        return jsonify({'error': 'Alert not found'}), 404
    alert = lh._alert_row(row)
    flow = lh.alert_flow(alert)
    if not flow:
        return jsonify({'flow_id': None, 'features': [], 'available': False})
    try:
        top = predictor.top_contributions(flow['features'], alert['risk_level'])
    except Exception:
        top = []
    return jsonify({'flow_id': flow['id'], 'features': top, 'available': bool(top),
                    'risk_level': alert['risk_level'], 'flow_ts': flow['ts']})

@bp.route("/api/email/settings")
def api_email_settings():
    cfg = load_settings()
    cfg.pop("resend_api_key", None)        # never expose the key
    cfg["mail_mode"]  = MAIL_MODE          # "smtp" or "resend" — lets the UI name the active service correctly
    cfg["configured"] = _mail_configured() # whether the ACTIVE mode has credentials (SMTP user+pass, or a Resend key)
    return jsonify(cfg)

@bp.route("/api/email/settings", methods=["POST"])
def api_email_settings_save():
    data = request.json or {}
    cfg  = load_settings()
    mail = str(data.get("recipient_email", cfg["recipient_email"]) or "").strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", mail):
        return jsonify({"error": "Enter a valid email address, e.g. name@example.com"}), 400
    threshold = data.get("threshold", cfg["threshold"])
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or threshold != int(threshold) or not 0 <= threshold <= 100:
        return jsonify({"error": "Minimum risk score must be a whole number from 0 to 100"}), 400
    cfg["recipient_email"] = mail
    cfg["enabled"]         = bool(data.get("enabled", cfg["enabled"]))
    cfg["threshold"]       = int(threshold)
    save_settings(cfg)
    return jsonify({"status": "saved"})

@bp.route("/api/email/test", methods=["POST"])
def api_email_test():
    return jsonify(send_test_email())

@bp.route("/api/email/log")
def api_email_log():
    return jsonify(get_email_log())
