# detect/ml_classifier/routes.py — API for the ML Classifier page
import os, json
from flask import Blueprint, jsonify, request
from config import EVAL_PATH
from detect.ml_classifier import retrain as rt

bp = Blueprint("ml_classifier", __name__)

def _eval_path():
    """The evaluation of the model that is LIVE: eval_results.json beside the active classifier
    (e.g. models/pcap_candidate/), falling back to the original model's report."""
    try:
        from detect.ml_classifier.predictor import active_model
        p = os.path.join(os.path.dirname(active_model()["model_path"]), "eval_results.json")
        if os.path.exists(p):
            return p
    except Exception:
        pass
    return EVAL_PATH

@bp.route("/api/eval")
def api_eval():
    path = _eval_path()
    if not os.path.exists(path):
        return jsonify({"error": "Run train_model.py first"}), 404
    with open(path) as f:
        return jsonify(json.load(f))

@bp.route("/api/retrain", methods=["POST"])
def api_retrain():
    return jsonify(rt.retrain_now())

@bp.route("/api/retrain/status")
def api_retrain_status():
    return jsonify(rt.get_status())

@bp.route("/api/retrain/history")
def api_retrain_history():
    return jsonify(rt.get_history())

@bp.route("/api/retrain/auto", methods=["POST"])
def api_retrain_auto():
    data = request.json or {}
    rt.toggle_auto(data.get("enabled", False), data.get("interval_h", 24))
    return jsonify({"status": "ok"})
