# retrain.py — Retrain the ML model with real flows from honeypot attackers
#
# Every classified flow is saved with its features (database table: flows).
# Any source IP that shows up in the Cowrie honeypot is a confirmed attacker.
# Its SSH flows close in time to its honeypot activity that the model rated LOW were missed attacks:
# they are added to the CIC-IDS2017 training data as HIGH (other flows from that IP are left alone). (Flows already rated MEDIUM/HIGH were caught,
# so their labels stay — e.g. an attacker's port-scan flows remain MEDIUM.)
# A candidate model is trained on the CIC-IDS2017 training flows plus these flows. It replaces the
# current model only if it is not worse on a validation set (10% of the training flows, never the
# test set): macro F1 and Medium F1 (reconnaissance) must not drop, false alarms must not rise by more
# than 0.2 points, and Medium / High recall must not drop by more than 0.5 points.
# The previous model is kept as classifier_prev.pkl.
# Accuracy before/after is then reported on the same 75,000 test flows as train_model.py.
# Demo rows (database/demo_profiles.py) are never used: only real attackers retrain the model (e.g. Kali → EC2).
# The test set is never used to decide: it only reports the result afterwards (no test-set overfitting).
# History statuses: done = updated, idle = no new data, rejected = not deployed, error = failed.
import os, json, pickle, shutil, time, threading
import numpy as np

from config import MODELS_DIR as ML_DIR
from detect.live_monitor.feature_extractor import FEATURES
from database import db
from database import log_handler as lh
from database.demo_profiles import DEMO_IPS

MAX_NEW_FLOWS    = 5000    # newest attacker flows to add per retrain
VAL_SIZE         = 0.10    # share of the training flows kept aside to decide deployment
RECALL_TOLERANCE = 0.005   # Medium / High recall may drop at most this much (0.5 points)
FPR_TOLERANCE    = 0.002   # false alarms (real Low rated Medium/High) may rise at most this much (0.2 points)

_retrain_lock   = threading.Lock()
_retrain_status = {
    "last_retrained":   None,
    "new_samples":      0,
    "acc_before":       None,
    "acc_after":        None,
    "status":           "idle",
    "message":          "No retraining done yet",
    **db.get_setting("auto_retrain", {"auto_enabled": False, "auto_interval_h": 24}),
}
_last = db.query_one("SELECT * FROM retrain_history ORDER BY id DESC LIMIT 1")
if _last:   # show the last run after a restart
    _retrain_status.update(message=_last["message"], new_samples=_last["new_samples"],
                           acc_before=_last["acc_before"], acc_after=_last["acc_after"],
                           last_retrained=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(_last["ts"])))

def get_status() -> dict:
    with _retrain_lock: return dict(_retrain_status)

def toggle_auto(enabled: bool, interval_h: int = 24):
    with _retrain_lock:
        _retrain_status["auto_enabled"] = enabled
        _retrain_status["auto_interval_h"] = interval_h
    cfg = {**db.get_setting("auto_retrain", {}), "auto_enabled": enabled, "auto_interval_h": interval_h}
    if not enabled: cfg.pop("last_check", None)   # switched on again later: the 24 h start from then
    db.set_setting("auto_retrain", cfg)

def get_history(limit=20) -> list:
    return db.query("SELECT * FROM retrain_history ORDER BY id DESC LIMIT ?", (limit,))

def retrain_now() -> dict:
    """Retrain model with honeypot data + original dataset. Returns status dict."""
    with _retrain_lock:
        if _retrain_status["status"] == "running":
            return {"status":"running","message":"Retraining already in progress"}
        _retrain_status["status"] = "running"
        _retrain_status["message"] = "Retraining started..."

    t = threading.Thread(target=_do_retrain, daemon=True)
    t.start()
    return {"status":"started","message":"Retraining started in background"}

def _do_retrain():
    from sklearn.ensemble        import RandomForestClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics         import accuracy_score, f1_score, confusion_matrix, classification_report

    try:
        # 1. Load existing model accuracy
        eval_path = os.path.join(ML_DIR, "eval_results.json")
        acc_before = f1_before = fpr_before = None
        old = {}
        if os.path.exists(eval_path):
            with open(eval_path) as f: old = json.load(f)
            acc_before, f1_before, fpr_before = old.get("accuracy"), old.get("f1_macro"), _fpr(old.get("confusion_matrix"))
        before = dict(f1_before=f1_before, fpr_before=fpr_before, rec_before=_high_recall(old.get("confusion_matrix")),
                      med_before=((old.get("class_report") or {}).get("Medium") or {}).get("f1-score"))

        # 2. Real flows recorded from IPs that reached the honeypot; skip if none arrived since the last update
        ids, new_X, new_y = _honeypot_attacker_flows()
        n_new = len(new_X)
        used_cfg = db.get_setting("retrain_used", {})   # flows already learned, for this full training only:
        used = used_cfg.get("max_flow_id", 0) if used_cfg.get("trained_at") == old.get("trained_at") else 0   # train_model.py starts over
        if n_new == 0 or max(ids) <= used:
            _update_status("idle", "No new data: no missed attacker flows since the last update", acc_before, acc_before, 0,
                           **before, f1_after=f1_before, fpr_after=fpr_before, rec_after=before["rec_before"],
                           med_after=before["med_before"])
            return

        # 3. The full CIC-IDS2017 sample, split exactly like train_model.py (same 75,000 test flows),
        #    so accuracy before and after is measured on the same test set
        X, y = _load_original_data()
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

        # 4. Validation set: 10% of the training flows (the test set is never used to decide)
        X_train, X_val, y_train, y_val = train_test_split(X_train, y_train, test_size=VAL_SIZE, random_state=42, stratify=y_train)
        base_X, base_y = X_train, y_train
        # Honeypot flows are added to the training part only
        X_train = np.vstack([X_train, new_X])
        y_train = np.concatenate([y_train, new_y])

        # 5. Train with the tuned settings from train_model.py. The saved scaler is reused, so
        #    the attack-type model (trained with it) still gets the same inputs.
        scaler_path = os.path.join(ML_DIR, "scaler.pkl")
        if not os.path.exists(scaler_path):   # a new scaler would not match the attack-type model: stop
            _update_status("error", "Failed: scaler.pkl is missing. Run train_model.py first.", acc_before, None, 0, **before)
            return
        with open(scaler_path, "rb") as f: scaler = pickle.load(f)
        X_tr_s = scaler.transform(X_train)
        X_te_s = scaler.transform(X_test)
        X_va_s = scaler.transform(X_val)
        params = {"n_estimators": 100, "max_depth": 15}
        if os.path.exists(eval_path):
            with open(eval_path) as f:
                params = json.load(f).get("tuning", {}).get("best_params", params)
        make = lambda: RandomForestClassifier(**params, random_state=42, n_jobs=-1, class_weight="balanced")
        model = make().fit(X_tr_s, y_train)                       # candidate: with the honeypot flows
        baseline = make().fit(scaler.transform(base_X), base_y)   # the same data without them
        preds = model.predict(X_te_s)
        acc_after = accuracy_score(y_test, preds)
        f1 = f1_score(y_test, preds, average="macro")
        cm_after = confusion_matrix(y_test, preds, labels=[0, 1, 2]).tolist()
        after = dict(**before, f1_after=f1, fpr_after=_fpr(cm_after), rec_after=_high_recall(cm_after),
                     med_after=f1_score(y_test, preds, labels=[1], average="macro"))

        # 6. Deploy only if the candidate is not worse on the validation set
        ok, why = _not_worse(baseline.predict(X_va_s), model.predict(X_va_s), y_val)
        if not ok:
            _update_status("rejected", f"Not deployed: {why}. The current model was kept.", acc_before, acc_after, n_new, **after)
            return

        # 7. Save (the previous model and its results are kept as *_prev for rollback)
        for name in ("classifier.pkl", "eval_results.json"):
            src = os.path.join(ML_DIR, name)
            if os.path.exists(src): shutil.copy2(src, os.path.join(ML_DIR, name.replace(".", "_prev.", 1)))
        with open(os.path.join(ML_DIR, "classifier.pkl"), "wb") as f: pickle.dump(model, f)
        with open(os.path.join(ML_DIR, "scaler.pkl"),     "wb") as f: pickle.dump(scaler, f)
        from detect.ml_classifier import predictor as ml_model
        ml_model._model, ml_model._scaler = model, scaler   # running app uses the new model immediately

        # 8. Update eval results
        if os.path.exists(eval_path):
            with open(eval_path) as f: eval_data = json.load(f)
        else:
            eval_data = {}
        if "full_training" not in eval_data:   # first retrain since train_model.py: keep its numbers for the comparison
            eval_data["full_training"] = {k: eval_data.get(k) for k in ("accuracy", "f1_macro", "class_report", "trained_at")}
        eval_data["accuracy"]     = round(acc_after, 4)
        eval_data["f1_macro"]     = round(f1, 4)
        eval_data["confusion_matrix"] = confusion_matrix(y_test, preds, labels=[0, 1, 2]).tolist()
        eval_data["class_report"] = classification_report(y_test, preds, labels=[0, 1, 2],
                                                          target_names=["Low", "Medium", "High"],
                                                          output_dict=True, zero_division=0)
        eval_data["dataset_size"] = len(X) + n_new
        eval_data["train_size"]   = len(y_train)
        eval_data["honeypot_flows"] = n_new
        eval_data["last_retrained"] = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(eval_path, "w") as f: json.dump(eval_data, f, indent=2)

        db.set_setting("retrain_used", {"max_flow_id": max(ids), "trained_at": eval_data.get("trained_at")})
        msg = f"Updated: added {n_new} missed attacker flows ({why}). Accuracy: {acc_before*100:.2f}% → {acc_after*100:.2f}%"
        _update_status("done", msg, acc_before, acc_after, n_new, **after)

    except Exception as e:
        _update_status("error", f"Error: {str(e)}", None, None, 0)

def _honeypot_attacker_flows():
    """Flows from honeypot-confirmed attackers that the model rated LOW → relabelled HIGH.
    Returns (flow ids, feature rows, labels)."""
    rows = [(i, f) for i, f in lh.get_missed_attacker_flows(MAX_NEW_FLOWS, exclude_ips=tuple(DEMO_IPS)) if all(k in f for k in FEATURES)]
    return [i for i, _ in rows], [[f[k] for k in FEATURES] for _, f in rows], [2] * len(rows)

def _not_worse(base_pred, cand_pred, y):
    """Deployment check on the validation set: macro F1 and Medium F1 (reconnaissance) may not drop, the
    false-alarm rate (real Low rated Medium/High) may not rise by more than FPR_TOLERANCE, and Medium (1) /
    High (2) recall may not drop by more than RECALL_TOLERANCE. Returns (ok, reason in plain words)."""
    from sklearn.metrics import f1_score, recall_score
    f_b, f_c = f1_score(y, base_pred, average="macro"), f1_score(y, cand_pred, average="macro")
    r_b = recall_score(y, base_pred, labels=[1, 2], average=None)
    r_c = recall_score(y, cand_pred, labels=[1, 2], average=None)
    if f_c < f_b:
        return False, f"validation macro F1 would drop ({f_b*100:.2f}% → {f_c*100:.2f}%)"
    m_b, m_c = f1_score(y, base_pred, labels=[1], average="macro"), f1_score(y, cand_pred, labels=[1], average="macro")
    if m_c < m_b:
        return False, f"validation Medium F1 would drop ({m_b*100:.2f}% → {m_c*100:.2f}%)"
    low = y == 0   # false alarm = a real Low flow rated Medium or High
    fp_b, fp_c = (base_pred[low] != 0).mean(), (cand_pred[low] != 0).mean()
    if fp_c > fp_b + FPR_TOLERANCE:
        return False, f"validation false-alarm rate would rise ({fp_b*100:.2f}% → {fp_c*100:.2f}%)"
    for name, b, c in zip(("Medium", "High"), r_b, r_c):
        if c < b - RECALL_TOLERANCE:
            return False, f"validation {name} recall would drop ({b*100:.2f}% → {c*100:.2f}%)"
    return True, f"validation macro F1 {f_b*100:.2f}% → {f_c*100:.2f}%"

def _load_original_data():
    """The same CIC-IDS2017 sample as detect/ml_classifier/train_model.py (300,000 flows, same seed)."""
    from detect.ml_classifier.train_model import load_dataset, FEATURE_COLS as COLS, LABEL_COL
    df, _, _ = load_dataset()
    X = np.nan_to_num(df[COLS].values.astype(float))
    return X, df[LABEL_COL].values.astype(int)

def _fpr(cm):
    """False-alarm rate from a 3×3 confusion matrix: real Low flows rated Medium or High."""
    if not cm or not sum(cm[0]): return None
    return (cm[0][1] + cm[0][2]) / sum(cm[0])

def _high_recall(cm):
    """Share of real High flows (attacks) rated High, from a 3×3 confusion matrix."""
    if not cm or not sum(cm[2]): return None
    return cm[2][2] / sum(cm[2])

def _update_status(status, message, acc_before, acc_after, n_new, f1_before=None, f1_after=None,
                   fpr_before=None, fpr_after=None, rec_before=None, rec_after=None, med_before=None, med_after=None):
    pc = lambda v: round(v * 100, 2) if v is not None else None
    db.execute("INSERT INTO retrain_history(ts, status, new_samples, acc_before, acc_after, f1_before, f1_after, "
               "med_before, med_after, fpr_before, fpr_after, rec_before, rec_after, message) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (time.time(), status, n_new, pc(acc_before), pc(acc_after), pc(f1_before), pc(f1_after),
                pc(med_before), pc(med_after), pc(fpr_before), pc(fpr_after), pc(rec_before), pc(rec_after), message))
    with _retrain_lock:
        _retrain_status.update({
            "status":        status,
            "message":       message,
            "last_retrained":time.strftime("%Y-%m-%d %H:%M:%S"),
            "new_samples":   n_new,
            "acc_before":    round(acc_before*100,2) if acc_before else None,
            "acc_after":     round(acc_after*100,2)  if acc_after  else None,
        })

def _auto_retrain_loop():
    """Every 5 minutes: if auto-retrain is on and the interval has passed since the last automatic
    check, run one. The check time is saved, so an app restart does not reset the 24 hours, and
    switching auto-retrain off means no run happens."""
    while True:
        time.sleep(300)
        s = get_status()
        if not s["auto_enabled"]: continue
        cfg = db.get_setting("auto_retrain", {})
        if "last_check" not in cfg:   # just switched on: start counting from now
            db.set_setting("auto_retrain", {**cfg, "last_check": time.time()}); continue
        if time.time() - cfg["last_check"] >= s["auto_interval_h"] * 3600:
            db.set_setting("auto_retrain", {**cfg, "last_check": time.time()})
            retrain_now()

threading.Thread(target=_auto_retrain_loop, daemon=True).start()
