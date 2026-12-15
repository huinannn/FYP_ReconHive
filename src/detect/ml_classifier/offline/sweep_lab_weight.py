"""Lab sample-weight sweep — justify LAB_WEIGHT (currently 50.0) with an experiment.

Why this exists
---------------
The deployed pipeline upweights the few lab flows (adaptation_lab + shortssh_lab) with
build_extra_dataset.LAB_WEIGHT = 50.0, while ssh_lab stays at 1.0. The model choice, the
hyperparameters and the class balancing each have their own comparison, but the lab weight
did not — so "why 50?" had no experimental answer. This script fills that gap.

What it does
------------
Holding EVERYTHING else identical to train_model.py (same CIC natural sample, same
train/test split, same enrichment, same per-fold scaler, same Random Forest with
class_weight="balanced"), it sweeps the lab weight over several values and reports, for each:

  CV Macro F1   — stratified 3-fold CV on the CIC training rows (model selection metric; test untouched)
  Lab Val Acc   — risk accuracy on the lab VALIDATION split  (NOT the test split → no test-set selection)
  High Recall   — recall of the High class on lab validation
  FPR           — benign (Low) lab-val flows wrongly flagged Medium/High

Pick / justify the weight from this table using the VALIDATION column, then keep the final
test set for the one untouched final report. This does not train or save any model and does
not touch deployed artifacts.

Run from the project root:
    python src/detect/ml_classifier/offline/sweep_lab_weight.py
    python src/detect/ml_classifier/offline/sweep_lab_weight.py 1 10 20 50 100 200
"""
import os
import sys

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.metrics import f1_score, accuracy_score, recall_score

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))   # offline -> ml_classifier -> detect -> src
sys.path.insert(0, SRC)
from detect.ml_classifier import train_model as tm   # noqa: E402  (reuse the real loaders / constants)
import rich.console   # noqa: E402

# train_model's rich progress output prints unicode (e.g. "→"); on a redirected/piped Windows
# stdout (cp1252) that raises UnicodeEncodeError. Silence it and force this script's own stdout
# to UTF-8 so the table prints cleanly whether run interactively or piped to a file.
tm.console = rich.console.Console(quiet=True)
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

DEFAULT_WEIGHTS = [1.0, 10.0, 20.0, 50.0, 100.0]


def build_matrices():
    """Reproduce train_model's training matrices EXACTLY (lines 360-392), returning the pieces
    the sweep needs. w_extra carries the per-row lab weights straight from extra_dataset.csv."""
    full = tm.load_unique()
    natural = tm.natural_sample(full)
    extra = tm.load_extra(tm.EXTRA_CSV_DEFAULT)
    if extra is None:
        sys.exit(f"[SWEEP] no extra lab dataset at {tm.EXTRA_CSV_DEFAULT} — nothing to weight.")

    idx_tr, idx_te = train_test_split(natural.index.values, test_size=0.25, random_state=42,
                                      stratify=natural[tm.LABEL_COL].values)
    train_nat = natural.loc[idx_tr]
    extra_med = full[(full[tm.LABEL_COL] == 1) & ~full.index.isin(natural.index)]
    if not tm.ENRICH_MEDIUM:
        extra_med = extra_med.iloc[:0]
    rare = full[full[tm.ATTACK_COL].isin(tm.RARE_TYPES) & ~full.index.isin(natural.index)]
    X = lambda d: np.nan_to_num(d[tm.FEATURE_COLS].values.astype(float))

    Xn = X(train_nat)
    yn = train_nat[tm.LABEL_COL].values.astype(int)
    Xe, ye = X(extra_med), extra_med[tm.LABEL_COL].values.astype(int)
    rare_risk = rare if tm.RARE_IN_RISK else rare.iloc[:0]
    Xr, yr = X(rare_risk), rare_risk[tm.LABEL_COL].values.astype(int)
    Xm, ym, _am, wm, _c = tm.extra_split(extra, "train")   # lab TRAIN rows + their per-row weights

    empty = np.empty((0, Xn.shape[1]))
    parts = [(Xe, ye, np.ones(len(ye))), (Xr, yr, np.ones(len(yr))), (Xm, ym, wm)]
    X_extra = np.vstack([p[0] for p in parts if len(p[1])]) if any(len(p[1]) for p in parts) else empty
    y_extra = np.concatenate([p[1] for p in parts]).astype(int)
    w_extra = np.concatenate([p[2] for p in parts]).astype(float)

    # Lab rows that build_extra_dataset upweighted (adaptation_lab + shortssh_lab → weight != 1.0).
    # ssh_lab stays 1.0 and is NOT swept, matching the LAB_WEIGHT knob exactly.
    is_lab_upweighted = w_extra != 1.0

    Xv, yv, _tv, _wv, _cv = tm.extra_split(extra, "val")    # lab VALIDATION split (never fitted)

    return dict(Xn=Xn, yn=yn, X_extra=X_extra, y_extra=y_extra, w_extra=w_extra,
                is_lab_upweighted=is_lab_upweighted, Xv=Xv, yv=yv,
                n_lab_up=int(is_lab_upweighted.sum()), n_val=len(yv))


def make_rf():
    return RandomForestClassifier(**tm.FINAL_PARAMS, random_state=42, n_jobs=-1, class_weight="balanced")


def cv_macro_f1(d, w_extra):
    """Same CV as train_model.cv_eval: folds on the natural training rows, extra added to each
    TRAIN fold only, a fresh scaler per fold, RF with class_weight='balanced' + sample weights."""
    Xn, yn, X_extra, y_extra = d["Xn"], d["yn"], d["X_extra"], d["y_extra"]
    folds = StratifiedKFold(tm.TUNE_FOLDS, shuffle=True, random_state=42).split(Xn, yn)
    scores = []
    for tr, va in folds:
        Xtr = np.vstack([Xn[tr], X_extra]) if len(X_extra) else Xn[tr]
        ya = np.concatenate([yn[tr], y_extra]).astype(int)
        wa = np.concatenate([np.ones(len(tr)), w_extra])
        sc = StandardScaler().fit(Xtr)
        m = make_rf()
        m.fit(sc.transform(Xtr), ya, sample_weight=wa)
        pred = m.predict(sc.transform(Xn[va]))
        scores.append(f1_score(yn[va], pred, average="macro"))
    return float(np.mean(scores))


def lab_val_metrics(d, w_extra):
    """Fit on the whole training set (scaler on all train, like the final fit) and score the lab
    VALIDATION split: risk accuracy, High recall, benign false-positive rate."""
    Xn, yn, X_extra, y_extra = d["Xn"], d["yn"], d["X_extra"], d["y_extra"]
    Xv, yv = d["Xv"], d["yv"]
    if len(yv) == 0:
        return None
    Xtr = np.vstack([Xn, X_extra]) if len(X_extra) else Xn
    ya = np.concatenate([yn, y_extra]).astype(int)
    wa = np.concatenate([np.ones(len(yn)), w_extra])
    sc = StandardScaler().fit(Xtr)
    m = make_rf()
    m.fit(sc.transform(Xtr), ya, sample_weight=wa)
    pred = m.predict(sc.transform(Xv))

    acc = accuracy_score(yv, pred)
    high_recall = recall_score(yv, pred, labels=[2], average="macro", zero_division=0) if (yv == 2).any() else None
    benign = yv == 0
    fpr = float((pred[benign] != 0).mean()) if benign.any() else None
    return acc, high_recall, fpr


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    weights = [float(a) for a in argv] if argv else DEFAULT_WEIGHTS

    print("Lab sample-weight sweep (everything else identical to train_model.py)")
    print("Loading CIC-IDS2017 + lab flows…")
    d = build_matrices()
    print(f"  CIC train rows: {len(d['yn']):,} · extra (med+rare+lab) rows: {len(d['y_extra']):,}"
          f" · upweighted lab rows: {d['n_lab_up']:,} · lab val rows: {d['n_val']:,}")
    print(f"  (deployed build_extra_dataset.LAB_WEIGHT = 50.0 on adaptation_lab + shortssh_lab; ssh_lab stays 1.0)\n")

    header = f"{'Lab Weight':>11} | {'CV Macro F1':>11} | {'Lab Val Acc':>11} | {'High Recall':>11} | {'FPR':>6}"
    print(header)
    print("-" * len(header))
    for w in weights:
        we = d["w_extra"].copy()
        we[d["is_lab_upweighted"]] = w          # reproduce LAB_WEIGHT = w exactly
        cv = cv_macro_f1(d, we)
        lab = lab_val_metrics(d, we)
        if lab is None:
            print(f"{w:>11.1f} | {cv:>11.4f} | {'—':>11} | {'—':>11} | {'—':>6}")
            continue
        acc, hr, fpr = lab
        acc_s = f"{acc:>10.1%}"
        hr_s = f"{hr:>10.1%}" if hr is not None else f"{'—':>11}"
        fpr_s = f"{fpr:>5.1%}" if fpr is not None else f"{'—':>6}"
        print(f"{w:>11.1f} | {cv:>11.4f} | {acc_s} | {hr_s} | {fpr_s}")

    print("\nPick the weight using the VALIDATION columns, not the final test set.")
    print("CV Macro F1 is the model-selection metric (test set untouched).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
