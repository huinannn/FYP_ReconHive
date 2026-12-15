# ============================================================
# predictor.py — Load the trained model and predict the risk level
# ============================================================
# Risk labels:  0 = Low   1 = Medium   2 = High
#
# The model is trained by detect/ml_classifier/train_model.py and saved as
# detect/ml_classifier/models/classifier.pkl  +  detect/ml_classifier/models/scaler.pkl
# Every decision comes from the ML model — there is no rule-based fallback.
# ============================================================
import os
import pickle
import threading
import numpy as np

import config
from detect.live_monitor.feature_extractor import FEATURES

RISK_LABELS = {0: "low", 1: "medium", 2: "high"}
RISK_COLORS = {"low": "#22c55e", "medium": "#f59e0b", "high": "#ef4444"}

_model  = None
_scaler = None
_attack = None   # attack-type model (optional: only used for the MITRE ATT&CK mapping)
_state_lock = threading.RLock()
# Which (classifier, scaler) pair is live. Starts empty; filled by _load() / select_model().
_active = {"name": None, "model_path": None, "scaler_path": None}


class ModelValidationError(Exception):
    """A classifier/scaler pair is missing, mismatched, or incompatible with the 21 features."""


def _validate(model, scaler):
    """Reject a pair that could not possibly be the 21-feature risk model, BEFORE it goes live:
    both must be fitted, agree on 21 input features, and the classifier's classes must be a subset
    of the risk mapping {0,1,2}. (The feature ORDER itself is the extractor's FEATURES contract and
    is shared by every model here — see the limitation note in the deployment plan.)"""
    n = len(FEATURES)
    if not (hasattr(model, "predict_proba") and hasattr(model, "classes_")):
        raise ModelValidationError("classifier has no predict_proba/classes_ — not a fitted classifier")
    if not hasattr(scaler, "transform"):
        raise ModelValidationError("scaler has no transform() — not a fitted scaler")
    m_nf = getattr(model, "n_features_in_", None)
    s_nf = getattr(scaler, "n_features_in_", None)
    if m_nf is not None and m_nf != n:
        raise ModelValidationError(f"classifier expects {m_nf} features, extractor produces {n}")
    if s_nf is not None and s_nf != n:
        raise ModelValidationError(f"scaler expects {s_nf} features, extractor produces {n}")
    if m_nf is not None and s_nf is not None and m_nf != s_nf:
        raise ModelValidationError(f"classifier/scaler feature-count mismatch ({m_nf} vs {s_nf})")
    classes = {int(c) for c in getattr(model, "classes_", [])}
    if not classes or not classes.issubset({0, 1, 2}):
        raise ModelValidationError(f"classifier classes {sorted(classes)} outside risk mapping {{0,1,2}}")


def _read_pair(model_path, scaler_path, name):
    if not (os.path.exists(model_path) and os.path.exists(scaler_path)):
        raise FileNotFoundError(f"model '{name}' not found at {model_path} / {scaler_path}")
    with open(model_path, "rb") as f:  model  = pickle.load(f)
    with open(scaler_path, "rb") as f: scaler = pickle.load(f)
    _validate(model, scaler)       # validate BEFORE anything goes live (fail-safe)
    return model, scaler


def _read_attack(model_path):
    """Read only the selected bundle's attack classifier, trained with its scaler."""
    path = os.path.join(os.path.dirname(model_path), "attack_classifier.pkl")
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        attack = pickle.load(f)
    if (not hasattr(attack, "predict_proba") or not hasattr(attack, "classes_")
            or getattr(attack, "n_features_in_", None) != len(FEATURES)):
        raise ModelValidationError("attack classifier incompatible with selected 21-feature bundle")
    return attack


def _load():
    with _state_lock:
        _load_unlocked()


def _load_unlocked():
    global _model, _scaler, _attack
    if _model is None:
        if _active["model_path"]:                      # a runtime selection is pinned
            mp, sp, name = _active["model_path"], _active["scaler_path"], _active["name"]
        else:                                          # startup default from config (original unless overridden)
            mp, sp = config.active_model_paths()
            name = config.ACTIVE_MODEL if (mp, sp) == config.MODEL_CHOICES.get(config.ACTIVE_MODEL) else "original"
        model, scaler = _read_pair(mp, sp, name)
        attack = _read_attack(mp)
        _model, _scaler, _attack = model, scaler, attack
        _active.update(name=name, model_path=mp, scaler_path=sp)
        print(f"[PREDICTOR] active model: {name}  ({mp})"
              f"{'  [DETECTION-ONLY]' if config.DETECTION_ONLY else ''}")


def select_model(name=None, model_path=None, scaler_path=None):
    """Switch the LIVE model, reversibly. Explicit paths override the named choice. The pair is
    validated BEFORE the swap, so a bad/missing Model A leaves the current model untouched. predict()
    snapshots the globals, so a swap never corrupts an in-flight prediction. Returns the active name.
    The original classifier.pkl / scaler.pkl are only ever READ — never written."""
    global _model, _scaler, _attack
    if model_path or scaler_path:
        if not (model_path and scaler_path):
            raise ModelValidationError("both model_path and scaler_path are required")
        mp, sp, nm = model_path, scaler_path, (name or "custom")
    else:
        nm = (name or config.ACTIVE_MODEL)
        if nm not in config.MODEL_CHOICES:
            raise ModelValidationError(f"unknown model '{nm}'; choices: {sorted(config.MODEL_CHOICES)}")
        mp, sp = config.MODEL_CHOICES[nm]
    model, scaler = _read_pair(mp, sp, nm)             # raises before swapping on any problem
    attack = _read_attack(mp)
    with _state_lock:
        _model, _scaler, _attack = model, scaler, attack
        _active.update(name=nm, model_path=mp, scaler_path=sp)
    print(f"[PREDICTOR] switched to model: {nm}  ({mp})")
    return nm


def use_original():
    """Immediate rollback to the original production model."""
    return select_model("original")


def active_model():
    """The live model's name and artifact paths (for the dashboard / startup banner / tests)."""
    _load()
    return dict(_active)


def predict(feature_vector: list, raw_features: dict) -> dict:
    """
    Returns full analysis dict:
    {
      risk_level:    "low" | "medium" | "high",
      risk_score:    0–100,
      confidence:    0.0–1.0,
      probabilities: {"low": p, "medium": p, "high": p},
      explanation:   [human-readable reasons from the model],
      attack_type:   "Brute Force", "PortScan", … (attack-type model; None for LOW or without that model),
      method:        "ml",
    }
    """
    _load()
    with _state_lock:
        model, scaler, attack = _model, _scaler, _attack

    X = scaler.transform(np.array(feature_vector, dtype=float).reshape(1, -1))
    pred_class = int(model.predict(X)[0])
    raw_proba = model.predict_proba(X)[0]
    proba = np.zeros(3)
    for cls, probability in zip(model.classes_, raw_proba):
        proba[int(cls)] = probability
    level      = RISK_LABELS[pred_class]
    confidence = float(proba[pred_class])

    # Zero-payload control flows (bare SYN/ACK/FIN/RST with no data either way — e.g. the host's own
    # NTP / apt / snap keep-alives, or a half-open handshake) cannot be a content or volumetric attack:
    # a Web Attack / DoS needs payload. Report Low so the server's own maintenance traffic is not a false
    # High. Scans (≥6 bytes) and brute force (hundreds of bytes) are unaffected. The raw model is NOT
    # changed — offline evaluation calls the model directly — this guard applies only to live scoring.
    if level != "low" and (raw_features.get("Total Length of Fwd Packets", 0)
                           + raw_features.get("Total Length of Bwd Packets", 0)) == 0:
        return {
            "risk_level": "low", "risk_score": 0, "confidence": round(float(proba[0]), 3),
            "probabilities": {k: round(float(proba[i]), 3) for i, k in RISK_LABELS.items()},
            "explanation": [f"Control-packet flow with no payload in either direction — reported Low "
                            f"(no attack content; raw model predicted {level.upper()} {proba[pred_class]:.0%})"],
            "attack_type": None, "attack_confidence": None, "method": "ml", "color": RISK_COLORS["low"],
        }

    attack_type, attack_conf = None, None
    if attack is not None and level != "low":   # what kind of attack (for MITRE ATT&CK)
        ap = attack.predict_proba(X)[0]
        k = int(np.argmax(ap))
        attack_type, attack_conf = str(attack.classes_[k]), round(float(ap[k]), 3)

    return {
        "risk_level":    level,
        "risk_score":    _score_from_proba(proba),
        "confidence":    round(confidence, 3),
        "probabilities": {k: round(float(proba[i]), 3) for i, k in RISK_LABELS.items()},
        "explanation":   _explain(model, raw_features, level, confidence),
        "attack_type":   attack_type,
        "attack_confidence": attack_conf,
        "method":        "ml",
        "color":         RISK_COLORS[level],
    }


def _explain(model, f: dict, level: str, confidence: float) -> list:
    """The model's decision plus the values of the features it relies on most."""
    reasons = [f"Model predicts {level.upper()} risk ({confidence:.0%} confidence)"]
    imp = getattr(model, "feature_importances_", None)
    if imp is not None:
        for i in np.argsort(imp)[::-1][:4]:
            name = FEATURES[i]
            v = f.get(name)
            reasons.append(f"{name} = {round(v, 2) if isinstance(v, float) else v}  (model weight {imp[i]:.0%})")
    return reasons


def explain_flow(features: dict):
    """Why the forest rated ONE flow the way it did (tree path contributions, Saabas method):
    every tree starts at its training average and each split on the flow's path moves the vote;
    summed over all trees, start + contributions = the model's final probabilities exactly.
    Returns None if the deployed model is not a tree ensemble."""
    _load()
    with _state_lock:
        model, scaler = _model, _scaler
    if not hasattr(model, "estimators_"): return None
    X = scaler.transform(np.array([features[n] for n in FEATURES], dtype=float).reshape(1, -1))[0]
    labels = [RISK_LABELS[int(c)] for c in model.classes_]
    start, contrib = np.zeros(len(labels)), np.zeros((len(FEATURES), len(labels)))
    for est in model.estimators_:
        t = est.tree_
        val = t.value[:, 0, :] / t.value[:, 0, :].sum(axis=1, keepdims=True)   # class shares at every node
        node = 0; start += val[0]
        while t.children_left[node] != -1:                                     # walk this flow's path to a leaf
            f = t.feature[node]
            nxt = t.children_left[node] if X[f] <= t.threshold[node] else t.children_right[node]
            contrib[f] += val[nxt] - val[node]
            node = nxt
    start /= len(model.estimators_); contrib /= len(model.estimators_)
    proba = model.predict_proba(X.reshape(1, -1))[0]
    return {"start": {l: round(float(start[k]), 4) for k, l in enumerate(labels)},
            "probabilities": {l: round(float(proba[k]), 4) for k, l in enumerate(labels)},
            "features": [{"name": n, "value": features[n], **{l: round(float(contrib[i, k]), 4) for k, l in enumerate(labels)}}
                         for i, n in enumerate(FEATURES)]}


def top_contributions(features, level, limit=4):
    """Positive per-flow contributions, shared by alert details and alert emails."""
    why = explain_flow(features) if features else None
    if not why:
        return []
    return sorted((f for f in why['features'] if f.get(level, 0) > 0),
                  key=lambda f: -f[level])[:limit]


def _score_from_proba(proba) -> int:
    # weighted: low→0, medium→50, high→100
    return int(round(proba[1] * 50 + proba[2] * 100))
