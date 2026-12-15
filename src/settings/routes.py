# settings/routes.py — API for the Settings page (system health + info, also used by the sidebar)
import os, time, shutil, platform
from flask import Blueprint, jsonify
from config import AWS_REGION, MONITOR_INTERFACE, FLASK_PORT, HONEYPOT_PORT, HONEYPOT_LOG, DB_PATH, KEEP_FLOWS_DAYS
from detect.ml_classifier import predictor

bp = Blueprint("settings", __name__)
_STARTED = time.time()

@bp.route("/api/system")
def api_system():
    from detect.live_monitor import monitor
    try:
        predictor._load()
    except Exception:
        pass  # Status must remain available when a model cannot be loaded.
    m = predictor._model
    up = time.time() - _STARTED
    return jsonify({
        "capture":      monitor.capture_status,
        "aws_region":   AWS_REGION,
        "interface":    MONITOR_INTERFACE,
        "model":        type(m).__name__ if m is not None else None,
        "model_loaded": m is not None,
        "attack_model_loaded": predictor._attack is not None,
        "platform": platform.system(),
        "firewall_available": platform.system() == "Linux" and shutil.which("iptables") is not None,
        "honeypot_port": HONEYPOT_PORT,
        "redirect_rule": {"burst_count": monitor.REDIRECT_AFTER_HIGH, "burst_seconds": monitor.HIGH_WINDOW,
                          "slow_count": monitor.SLOW_MIN_HIGH, "slow_seconds": monitor.SLOW_WINDOW,
                          "slow_share": monitor.SLOW_MIN_SHARE,
                          "recon_count": monitor.RECON_MIN_MEDIUM, "recon_seconds": monitor.RECON_WINDOW},
        "n_estimators": getattr(m, "n_estimators", None),
        "max_depth":    getattr(m, "max_depth", None),
        "uptime":       f"{int(up // 3600)}h {int(up % 3600 // 60)}m {int(up % 60)}s",
    })

@bp.route("/api/health")
def api_health():
    try:
        disk = shutil.disk_usage(os.path.abspath(os.sep))
        disk_percent = round(disk.used / disk.total * 100, 1)
    except OSError:
        disk_percent = None
    try:
        import psutil
        cpu = psutil.cpu_percent(interval=0.3)
        mem = psutil.virtual_memory().percent
    except Exception:
        cpu = mem = None
    listening = _port_listening(HONEYPOT_PORT)
    db_bytes = sum(os.path.getsize(p) for p in (DB_PATH, DB_PATH + "-wal") if os.path.exists(p))   # ReconHive's own data
    return jsonify({
        "db_bytes": db_bytes, "keep_days": KEEP_FLOWS_DAYS,
        "cpu": round(cpu, 1) if cpu is not None else None,
        "memory": round(mem, 1) if mem is not None else None,
        "disk": disk_percent,
        "flask": f"Running :{FLASK_PORT}",
        "cowrie": "Listening" if listening is True else "Not listening" if listening is False else "Unable to check",
        "cowrie_listening": listening,
        "cowrie_log_available": os.path.isfile(HONEYPOT_LOG) and os.access(HONEYPOT_LOG, os.R_OK),
        "checked_at": time.time(),
        "cowrie_log": HONEYPOT_LOG if os.path.exists(HONEYPOT_LOG) else "not found",
    })

def _port_listening(port):
    try:
        import psutil
        return any(c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port
                   for c in psutil.net_connections("tcp"))
    except Exception:
        return None
