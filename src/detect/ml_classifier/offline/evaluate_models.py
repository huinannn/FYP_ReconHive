"""Read-only comparative evaluation: Original RF vs Model A (for the FYP final report).

Compares the two models on exactly the same 21 features and class mapping (LOW=0, MEDIUM=1,
HIGH=2), each with ITS OWN scaler, on:
  (a) all labelled modern-SSH split=test rows (unlabelled excluded), reported per class, per
      session/campaign and per source port with prediction confidence; and
  (b) the CIC-IDS2017 test split, reported per class AND per original attack type.

CIC provenance: the CURRENTLY deployed model's exact training split cannot be cryptographically
verified (it may have been retrained), so the CIC evaluation is marked POTENTIALLY CONTAMINATED
for the Original model and must NOT be called an independent held-out test. For Model A the same
CIC test rows ARE genuinely held out (Model A was trained on CIC idx_tr + modern-train only).

Read-only: never retrains, never writes any model/scaler, never writes SQLite, never touches
predictor / train_model / feature_extractor / mitigation / dashboard / AWS. Results go to a
separate report directory as JSON + CSV.
"""
import argparse
import csv
import json
import os
import pickle
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

_SRC = Path(__file__).resolve().parents[3]
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
from config import MODEL_PATH, SCALER_PATH
from detect.live_monitor.feature_extractor import FEATURES
from detect.ml_classifier import train_model as tm
from detect.ml_classifier.offline.train_eval_model_a import load_modern, map_modern_label, _json_default

CLASS_NAMES = ["LOW", "MEDIUM", "HIGH"]


def load_pair(model_path, scaler_path):
    with open(model_path, "rb") as f:
        model = pickle.load(f)
    with open(scaler_path, "rb") as f:
        scaler = pickle.load(f)
    return model, scaler


def predict_batch(model, scaler, X):
    if len(X) == 0:
        return np.array([], dtype=int), np.empty((0, 3))
    Xs = scaler.transform(np.nan_to_num(np.asarray(X, dtype=float)))
    proba = model.predict_proba(Xs)
    preds = model.predict(Xs).astype(int)
    return preds, proba


def confidence_of(model, proba_row, pred):
    classes = list(model.classes_)
    return float(proba_row[classes.index(pred)]) if pred in classes else float(np.max(proba_row))


def metrics(y, preds):
    if len(y) == 0:
        return {"n": 0, "note": "no labelled rows"}
    rep = classification_report(y, preds, labels=[0, 1, 2], target_names=CLASS_NAMES,
                                output_dict=True, zero_division=0)
    low = np.asarray(y) == 0
    benign_fpr = float(np.mean(np.asarray(preds)[low] != 0)) if low.any() else 0.0
    return {
        "n": int(len(y)),
        "per_class": {c: {k: round(rep[c][k], 4) for k in ("precision", "recall", "f1-score", "support")}
                      for c in CLASS_NAMES},
        "confusion_matrix": confusion_matrix(y, preds, labels=[0, 1, 2]).tolist(),
        "high_recall": round(rep["HIGH"]["recall"], 4),
        "benign_fpr": round(benign_fpr, 4),
    }


def by_attack_type(y, preds, atk):
    """Per original CIC attack type: support + recall (fraction of that type predicted as its own
    mapped risk class) + the predicted-class distribution."""
    out = {}
    y, preds, atk = np.asarray(y), np.asarray(preds), np.asarray(atk)
    for t in sorted({str(x) for x in atk}):
        mask = atk == t
        yt, pt = y[mask], preds[mask]
        out[t] = {"support": int(mask.sum()),
                  "true_class": CLASS_NAMES[int(yt[0])] if mask.any() else None,
                  "recall": round(float(np.mean(pt == yt)), 4) if mask.any() else None,
                  "pred_distribution": {CLASS_NAMES[c]: int((pt == c).sum()) for c in (0, 1, 2)}}
    return out


def reconstruct_split(natural):
    """The default train/test split train_model.train() uses (deterministic)."""
    return train_test_split(natural.index.values, test_size=0.25, random_state=42,
                            stratify=natural[tm.LABEL_COL].values)


def cic_test_rows(sample):
    full = tm.load_unique()
    natural = tm.natural_sample(full, sample)
    _, idx_te = reconstruct_split(natural)
    test = natural.loc[idx_te]
    X = np.nan_to_num(test[list(FEATURES)].to_numpy(dtype=float))
    return X, test[tm.LABEL_COL].to_numpy(dtype=int), test[tm.ATTACK_COL].to_numpy()


def importance_table(orig_model, a_model):
    oi = getattr(orig_model, "feature_importances_", None)
    ai = getattr(a_model, "feature_importances_", None)
    rows = []
    for i, name in enumerate(FEATURES):
        o = round(float(oi[i]), 4) if oi is not None else None
        a = round(float(ai[i]), 4) if ai is not None else None
        rows.append({"feature": name, "original": o, "model_a": a,
                     "diff": round(a - o, 4) if (o is not None and a is not None) else None})
    return sorted(rows, key=lambda r: abs(r["diff"] or 0), reverse=True)


def evaluate_modern(models, modern_csv):
    modern = load_modern(modern_csv)
    X, y, meta = modern["test"]
    block = {"n_labelled": int(len(y)),
             "note": "Excludes 'unlabelled'/'no_auth_record'. SMALL set + same VMware host pair / "
                     "similar Hydra settings as Model A training — indicative, NOT statistical "
                     "generalisation evidence."}
    per_flow = []
    preds_cache = {}
    for name, (model, scaler) in models.items():
        preds, proba = predict_batch(model, scaler, X)
        preds_cache[name] = (preds, proba)
        block[name] = metrics(y, preds)
    for i in range(len(y)):
        row = {"session_id": meta.iloc[i]["session_id"] if "session_id" in meta.columns else None,
               "src_port": int(meta.iloc[i]["src_port"]) if "src_port" in meta.columns else None,
               "flow_label": meta.iloc[i]["flow_label"] if "flow_label" in meta.columns else None,
               "auth_failures": meta.iloc[i]["auth_failures"] if "auth_failures" in meta.columns else None,
               "true": CLASS_NAMES[int(y[i])]}
        for name, (model, _) in models.items():
            preds, proba = preds_cache[name]
            row[f"{name}_pred"] = CLASS_NAMES[int(preds[i])]
            row[f"{name}_conf"] = round(confidence_of(model, proba[i], int(preds[i])), 4)
        per_flow.append(row)
    block["per_flow"] = per_flow
    return block


def evaluate_cic(models, sample):
    X, y, atk = cic_test_rows(sample)
    block = {
        "n": int(len(y)),
        "sample": sample,
        "provenance": "POTENTIALLY_CONTAMINATED_FOR_ORIGINAL",
        "provenance_note": ("Reconstructs the DEFAULT train_model split (random_state=42). The "
                            "deployed model's exact training rows cannot be verified, so for the "
                            "ORIGINAL model these numbers are NOT an independent held-out test. For "
                            "MODEL A these rows ARE held out (Model A trained on idx_tr + modern)."),
    }
    for name, (model, scaler) in models.items():
        preds, _ = predict_batch(model, scaler, X)
        block[name] = metrics(y, preds)
        block[name]["by_attack_type"] = by_attack_type(y, preds, atk)
    return block


def export(out_dir, results):
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps(results, indent=2, default=_json_default), encoding="utf-8")
    # modern per-flow CSV
    modern = results.get("modern_ssh_test", {})
    if modern.get("per_flow"):
        cols = list(modern["per_flow"][0].keys())
        with open(out / "modern_per_flow.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(modern["per_flow"])
    # CIC per-attack-type CSV
    cic = results.get("cic_test", {})
    rows = []
    for name in ("original", "model_a"):
        for t, d in (cic.get(name, {}).get("by_attack_type") or {}).items():
            rows.append({"model": name, "attack_type": t, "support": d["support"],
                         "true_class": d["true_class"], "recall": d["recall"],
                         **{f"pred_{k}": v for k, v in d["pred_distribution"].items()}})
    if rows:
        with open(out / "cic_by_attack_type.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    # feature importance CSV
    if results.get("feature_importance"):
        with open(out / "feature_importance.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["feature", "original", "model_a", "diff"])
            w.writeheader(); w.writerows(results["feature_importance"])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only Original RF vs Model A evaluation")
    ap.add_argument("--modern", required=True)
    _ma_dir = os.getenv("RECONHIVE_MODEL_A_DIR", "src/detect/ml_classifier/offline/model_a")
    ap.add_argument("--model-a", default=os.path.join(_ma_dir, "classifier_model_a.pkl"),
                    help="Model A classifier (default: $RECONHIVE_MODEL_A_DIR/…, else offline/model_a/…)")
    ap.add_argument("--scaler-a", default=os.path.join(_ma_dir, "scaler_model_a.pkl"),
                    help="Model A scaler (default: $RECONHIVE_MODEL_A_DIR/…, else offline/model_a/…)")
    ap.add_argument("--out-dir", default="src/detect/ml_classifier/backup/eval_report",
                    help="where to WRITE the comparison report (overridable)")
    ap.add_argument("--cic-sample", type=int, default=tm.DEFAULT_ROWS)
    ap.add_argument("--skip-cic", action="store_true", help="skip the slow CIC evaluation")
    args = ap.parse_args(argv)

    orig = load_pair(MODEL_PATH, SCALER_PATH)
    model_a = load_pair(args.model_a, args.scaler_a)
    models = {"original": orig, "model_a": model_a}

    results = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "models": {"original": {"model": str(MODEL_PATH), "scaler": str(SCALER_PATH)},
                   "model_a": {"model": args.model_a, "scaler": args.scaler_a}},
        "feature_count": len(FEATURES),
        "limitations": [
            "Modern SSH test set is very small and shares the VMware host pair / Hydra settings "
            "with Model A's training → indicative, NOT statistical generalisation proof.",
            "CIC original-model numbers are provenance-unverified (potentially contaminated).",
            "Feature importance shows association, NOT causality.",
        ],
        "modern_ssh_test": evaluate_modern(models, args.modern),
        "feature_importance": importance_table(orig[0], model_a[0]),
    }
    if not args.skip_cic:
        print("evaluating CIC-IDS2017 test split (slow)…")
        results["cic_test"] = evaluate_cic(models, args.cic_sample)

    out = export(args.out_dir, results)
    m = results["modern_ssh_test"]
    print(f"\nmodern test (n={m['n_labelled']}):")
    for name in ("original", "model_a"):
        if m.get(name, {}).get("n"):
            print(f"  {name:<9} HIGH recall={m[name]['high_recall']}  benign FPR={m[name]['benign_fpr']}")
    print(f"artifacts: {out}/evaluation.json, modern_per_flow.csv, cic_by_attack_type.csv, feature_importance.csv")
    print("Read-only. Exploratory — not statistical generalisation evidence. Models untouched.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
