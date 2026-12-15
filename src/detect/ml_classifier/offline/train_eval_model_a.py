"""Model A — Modern SSH domain adaptation (SEPARATE, EXPLORATORY).

Retrains a Random Forest on the ORIGINAL CIC-IDS2017 training rows PLUS the modern-SSH
*training* flows, using the SAME 21 features and the SAME class mapping (LOW=0, MEDIUM=1,
HIGH=2), then evaluates BOTH the unchanged original model and Model A on the held-out
modern-SSH *test* rows.

Isolation / safety (constraints):
- Reuses `train_model`'s deterministic split to recover the original TRAINING rows only
  (CIC test rows are never touched) — no leakage, reproducible.
- Fits a NEW scaler + RF (same hyper-parameters as the deployed model) into a SEPARATE
  experiment directory. The production classifier.pkl / scaler.pkl are only READ.
- Only `split=="train"` rows are used for scaling / fitting; `val` / `test` never are.
- Only the 21 features feed the model; metadata and auth counts stay out of X.
- Modern flows are added with weight 1 by default (no unjustified influence); a weighting
  experiment is opt-in via --modern-weight and clearly flagged.
- Does not change live prediction, mitigation, AWS, DB, the Flask app, or deploy anything.

This is EXPLORATORY: the modern test set is tiny and uses the same VMware host pair /
similar Hydra settings as training — results are indicative, not generalisation evidence.
"""
import argparse
import json
import os
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

_SRC = Path(__file__).resolve().parents[3]
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
from config import MODEL_PATH, SCALER_PATH
from detect.live_monitor.feature_extractor import FEATURES
from detect.ml_classifier import train_model as tm

LOW, MEDIUM, HIGH = 0, 1, 2
CLASS_NAMES = ["LOW", "MEDIUM", "HIGH"]
# Modern per-flow ground truth → risk class. 'unlabelled' / 'no_auth_record' are excluded.
MODERN_LABEL = {"password_guessing": HIGH, "benign_login": LOW, "failed_login": LOW, "benign": LOW}


def map_modern_label(flow_label):
    """Map a prepare_dataset flow_label to a risk class, or None to EXCLUDE from supervised use."""
    return MODERN_LABEL.get(flow_label)


def load_modern(csv_path):
    """Read the modern-SSH dataset → {split: (X[21 feats], y, metadata_df)}. Excludes unlabelled.
    Only the 21 FEATURES (in order) go into X; auth counts / metadata are kept separate."""
    df = pd.read_csv(csv_path)
    df["_y"] = df["flow_label"].map(map_modern_label)
    df = df[df["_y"].notna()].copy()
    df["_y"] = df["_y"].astype(int)
    out = {}
    for split in ("train", "val", "test"):
        sub = df[df["split"] == split]
        X = np.nan_to_num(sub[list(FEATURES)].to_numpy(dtype=float))
        y = sub["_y"].to_numpy(dtype=int)
        meta = sub[[c for c in sub.columns if c not in FEATURES and c != "_y"]].reset_index(drop=True)
        out[split] = (X, y, meta)
    return out


def cic_training_rows(sample):
    """Recover the ORIGINAL CIC-IDS2017 *training* rows (never the test rows) via the same
    deterministic dedup → sample → split that train_model.train() uses."""
    full = tm.load_unique()
    natural = tm.natural_sample(full, sample)
    idx_tr, _ = train_test_split(natural.index.values, test_size=0.25, random_state=42,
                                 stratify=natural[tm.LABEL_COL].values)
    train_nat = natural.loc[idx_tr]
    X = np.nan_to_num(train_nat[list(FEATURES)].to_numpy(dtype=float))
    y = train_nat[tm.LABEL_COL].to_numpy(dtype=int)
    return X, y


def original_rf_params():
    """Hyper-parameters of the deployed RF, so Model A isolates the DATA effect, not tuning."""
    with open(MODEL_PATH, "rb") as handle:
        rf = pickle.load(handle)
    params = rf.get_params()
    keys = ("n_estimators", "max_depth", "min_samples_split", "min_samples_leaf", "max_features")
    return {k: params[k] for k in keys if k in params}


def fit_model_a(X_cic, y_cic, X_mod, y_mod, params, modern_weight=1.0):
    """Fit a NEW scaler + RF on CIC-train + modern-train ONLY. modern_weight>1 is a documented
    weighting experiment (default 1 = no extra influence from the few modern flows)."""
    X = np.vstack([X_cic, X_mod]) if len(X_mod) else X_cic
    y = np.concatenate([y_cic, y_mod]) if len(y_mod) else y_cic
    weight = np.concatenate([np.ones(len(y_cic)), np.full(len(y_mod), float(modern_weight))])
    scaler = StandardScaler().fit(X)                    # fitted on TRAIN only
    rf = RandomForestClassifier(**params, random_state=42, n_jobs=-1, class_weight="balanced")
    rf.fit(scaler.transform(X), y, sample_weight=weight)
    return scaler, rf


def evaluate(name, rf, scaler, X_test, y_test, meta):
    """Confusion matrix, per-class P/R/F1, HIGH recall, benign FPR, and per-flow predictions."""
    if len(y_test) == 0:
        return {"model": name, "note": "no labelled test rows", "per_flow": []}
    Xs = scaler.transform(np.nan_to_num(X_test))
    pred = rf.predict(Xs)
    proba = rf.predict_proba(Xs)
    classes = list(rf.classes_)
    report = classification_report(y_test, pred, labels=[0, 1, 2], target_names=CLASS_NAMES,
                                   output_dict=True, zero_division=0)
    low_mask = y_test == LOW
    benign_fpr = float(np.mean(pred[low_mask] != LOW)) if low_mask.any() else 0.0
    per_flow = []
    for i in range(len(y_test)):
        conf = float(proba[i][classes.index(pred[i])]) if pred[i] in classes else 0.0
        row = meta.iloc[i] if i < len(meta) else {}
        per_flow.append({
            "true": CLASS_NAMES[int(y_test[i])], "pred": CLASS_NAMES[int(pred[i])],
            "confidence": round(conf, 3),
            "src_port": int(row["src_port"]) if "src_port" in meta.columns else None,
            "flow_label": row["flow_label"] if "flow_label" in meta.columns else None,
            "auth_failures": row["auth_failures"] if "auth_failures" in meta.columns else None,
        })
    return {"model": name, "n_test": int(len(y_test)),
            "confusion_matrix": confusion_matrix(y_test, pred, labels=[0, 1, 2]).tolist(),
            "per_class": {c: {k: round(report[c][k], 3) for k in ("precision", "recall", "f1-score")}
                          for c in CLASS_NAMES},
            "high_recall": round(report["HIGH"]["recall"], 3),
            "benign_fpr": round(benign_fpr, 3), "per_flow": per_flow}


def _json_default(obj):
    """Make numpy / pandas scalars JSON-serialisable."""
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    try:
        if pd.isna(obj):
            return None
    except (TypeError, ValueError):
        pass
    return str(obj)


def save_artifacts(out_dir, rf, scaler, results):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    with open(out / "classifier_model_a.pkl", "wb") as handle:
        pickle.dump(rf, handle)
    with open(out / "scaler_model_a.pkl", "wb") as handle:
        pickle.dump(scaler, handle)
    (out / "eval_model_a.json").write_text(json.dumps(results, indent=2, default=_json_default),
                                           encoding="utf-8")
    return out


def _print_eval(res):
    if res.get("note"):
        print(f"  {res['model']}: {res['note']}"); return
    print(f"  model={res['model']}  n_test={res['n_test']}  HIGH recall={res['high_recall']}  benign FPR={res['benign_fpr']}")
    print(f"  confusion (rows=true LOW/MED/HIGH, cols=pred): {res['confusion_matrix']}")
    for c in CLASS_NAMES:
        p = res["per_class"][c]
        print(f"    {c:<6} P={p['precision']:.3f} R={p['recall']:.3f} F1={p['f1-score']:.3f}")
    for f in res["per_flow"]:
        print(f"    flow port={f['src_port']} label={f['flow_label']} fails={f['auth_failures']} "
              f"→ true={f['true']} pred={f['pred']} ({f['confidence']:.3f})")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Model A: modern-SSH domain adaptation (exploratory)")
    ap.add_argument("--modern", required=True, help="modern_ssh_dataset.csv from prepare_dataset")
    ap.add_argument("--out-dir", default=os.getenv("RECONHIVE_MODEL_A_DIR", "src/detect/ml_classifier/offline/model_a"),
                    help="where to WRITE the reproduced Model A artifacts "
                         "(default: $RECONHIVE_MODEL_A_DIR, else offline/model_a; never evaluation/ or models/)")
    ap.add_argument("--cic-sample", type=int, default=tm.DEFAULT_ROWS,
                    help="rows sampled from CIC (default = the original 300k; smaller = NOT the original set)")
    ap.add_argument("--modern-weight", type=float, default=1.0,
                    help=">1 upweights the few modern flows (documented weighting EXPERIMENT)")
    args = ap.parse_args(argv)

    modern = load_modern(args.modern)
    Xtr_m, ytr_m, _ = modern["train"]
    Xte, yte, meta_te = modern["test"]
    print(f"modern train flows: {len(ytr_m)} (HIGH={int((ytr_m == HIGH).sum())}, LOW={int((ytr_m == LOW).sum())})")
    print(f"modern test  flows: {len(yte)} (labelled; unlabelled excluded)")
    if args.modern_weight != 1.0:
        print(f"*** WEIGHTING EXPERIMENT: modern flows ×{args.modern_weight} (documented, not default) ***")

    print("reconstructing CIC-IDS2017 training rows (deterministic, test rows untouched)…")
    Xtr_c, ytr_c = cic_training_rows(args.cic_sample)
    params = original_rf_params()
    print(f"CIC train rows: {len(ytr_c)} · RF params (from deployed model): {params}")

    scaler_a, rf_a = fit_model_a(Xtr_c, ytr_c, Xtr_m, ytr_m, params, args.modern_weight)

    with open(MODEL_PATH, "rb") as f: orig_rf = pickle.load(f)
    with open(SCALER_PATH, "rb") as f: orig_scaler = pickle.load(f)

    results = {
        "exploratory": True,
        "limitation": "Test set is tiny and uses the SAME VMware host pair / similar Hydra settings "
                      "as training — indicative only, NOT statistical generalisation evidence.",
        "modern_weight": args.modern_weight,
        "cic_sample": args.cic_sample,
        "original": evaluate("original", orig_rf, orig_scaler, Xte, yte, meta_te),
        "model_a": evaluate("model_a", rf_a, scaler_a, Xte, yte, meta_te),
    }
    out = save_artifacts(args.out_dir, rf_a, scaler_a, results)

    print("\n=== ORIGINAL model on modern TEST ===");  _print_eval(results["original"])
    print("\n=== MODEL A on modern TEST ===");          _print_eval(results["model_a"])
    print(f"\nartifacts: {out}/classifier_model_a.pkl, scaler_model_a.pkl, eval_model_a.json")
    print(f"LIMITATION: {results['limitation']}")
    print("Exploratory result — not deployed. Original classifier.pkl / scaler.pkl untouched.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
