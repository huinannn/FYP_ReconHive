# ============================================================
# detect/ml_classifier/train_model.py — Train + save the ML classifier
# ============================================================
# HOW TO USE (full guide: README.md in the project root):
#   1. Put the 8 CIC-IDS2017 MachineLearningCSV files in detect/ml_classifier/data/cicids2017_csv/
#      (from www.unb.ca/cic/datasets/ids-2017.html)
#   2. Keep data/extra_dataset.csv (verified lab flows: SSH guessing, SQL injection, Heartbleed,
#      benign controls — rebuilt by offline/build_extra_dataset.py)
#   3. Run from the project root:  python3 src/detect/ml_classifier/train_model.py
#        --stage-only --stage-dir DIR   train + check, write the bundle to DIR, keep production
#        --tune                          full RandomizedSearchCV hyperparameter search + SMOTE experiment
#   4. This creates detect/ml_classifier/models/classifier.pkl, attack_classifier.pkl, scaler.pkl,
#      eval_results.json (previous production is backed up first to backup/backupN)
#   5. Start the dashboard — it will automatically load the model
#
# The model uses CIC-IDS2017 flow features exactly as the dataset defines them;
# detect/live_monitor/feature_extractor.py computes the same features from live traffic.
# ============================================================
import os, sys, pickle, json, glob, argparse
import shutil
import tempfile
import time
import numpy  as np
import pandas as pd
from sklearn.ensemble        import RandomForestClassifier
from sklearn.tree            import DecisionTreeClassifier
from sklearn.preprocessing   import StandardScaler
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics         import (roc_auc_score, 
    accuracy_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score
)
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.padding import Padding
from rich         import box
try:
    from xgboost import XGBClassifier
except ImportError:          # optional: comparison runs without it
    XGBClassifier = None

# The algorithm that gets saved and used by the live system (after hyperparameter tuning).
# Decision Tree and XGBoost are trained only for comparison.
FINAL_MODEL = "Random Forest"

sys.dont_write_bytecode = True   # no __pycache__ folders
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))   # src/
from config import DATASET_PATH as DATA_DIR, MODELS_DIR as ML_DIR
from detect.live_monitor.feature_extractor import FEATURES
os.makedirs(ML_DIR, exist_ok=True)

FEATURE_COLS = FEATURES        # same list, same order as the live feature extractor
LABEL_COL    = "risk_label"    # 0=low, 1=medium, 2=high
ATTACK_COL   = "attack_type"   # Benign, PortScan, Brute Force, DoS, … (see ATTACK_TYPES)
DEFAULT_ROWS = 300_000         # random sample of the 2.8M flows, keeps training fast
RISK_COLOR   = {"Low": "green", "Medium": "yellow", "High": "red"}

# ── Extra verified lab data — data/extra_dataset.csv (built by offline/build_extra_dataset.py) ──
# Same 21 features, explicit risk_label (0/1/2) + attack_type per flow, a campaign-level split
# (train / val / test) and a sample weight. Only TRAIN rows are fitted; val/test rows are scored.
# It is the project's own capture and cannot be re-downloaded, so it is committed (see .gitignore).
REPO_ROOT          = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXTRA_CSV_DEFAULT  = os.path.join(DATA_DIR, "extra_dataset.csv")
EXTRA_REQUIRED     = ["risk_label", "attack_type", "split", "weight"]

# Deployed Random Forest settings. With the verified lab flows added to training (incl. short-SSH),
# these original settings beat the earlier lab-tuned ones (160/None/0.7) on EVERY measure — Medium
# recall 0.943 vs 0.886, CIC macro F1 0.939 vs 0.939, lab-validation attacks 22/22 vs 20/22, same
# AWS SSH detection — so no separate tuning is needed; deployed == the fair comparison settings.
# Used for both forests unless --tune is given.
FINAL_PARAMS = {"n_estimators": 100, "max_depth": 15, "min_samples_split": 2,
                "min_samples_leaf": 1, "max_features": "sqrt"}
RARE_IN_RISK = True     # rare CIC attack flows outside the sample also train the risk model (never in test)

console = Console(highlight=False)   # coloured terminal output (rich)

# ─────────────────────────────────────────────────────────────
#  Dataset loader
# ─────────────────────────────────────────────────────────────

def map_label(label) -> int:
    """Risk level from the CIC-IDS2017 label. Every label is checked through map_attack first,
    so an unknown label stops training instead of silently becoming High."""
    attack = map_attack(label)
    if attack == "Benign": return 0
    if attack in ("PortScan", "Infiltration"): return 1   # reconnaissance
    return 2  # DDoS, DoS, brute force (FTP/SSH-Patator), web attacks, bot, heartbleed

# Attack type: the CIC-IDS2017 labels grouped by what the attacker does. A second model
# learns these, so a detection can be mapped to the exact MITRE ATT&CK technique.
ATTACK_TYPES = ["Benign", "PortScan", "Infiltration", "Brute Force", "DoS", "DDoS", "Web Attack", "Bot", "Heartbleed"]
RARE_TYPES   = ["Infiltration", "Web Attack", "Bot", "Heartbleed"]   # < 2,000 flows in the whole dataset

def map_attack(label) -> str:
    l = str(label).upper()
    if l == "BENIGN":          return "Benign"
    if "PORTSCAN" in l:        return "PortScan"
    if "INFILTR" in l:         return "Infiltration"
    if "PATATOR" in l or "BRUTE" in l: return "Brute Force"   # FTP/SSH-Patator + Web Attack – Brute Force
    if l == "DDOS":            return "DDoS"
    if l.startswith("DOS"):    return "DoS"                   # Hulk, GoldenEye, slowloris, Slowhttptest
    if "WEB ATTACK" in l:      return "Web Attack"            # XSS, SQL injection
    if l == "BOT":             return "Bot"
    if "HEARTBLEED" in l:      return "Heartbleed"
    # never guess: an unknown label would be trained as normal traffic (or as High) without anyone noticing
    raise ValueError(f"Unknown CIC-IDS2017 label {label!r}: add it to map_attack() in train_model.py")

def load_cicids(path: str) -> pd.DataFrame:
    """
    CIC-IDS2017 "MachineLearningCSV" files. `path` is either one merged CSV
    or a folder holding the 8 daily CSVs (they are combined automatically).
    One row = one network flow (CICFlowMeter). Label column = ' Label'.
    """
    files = (sorted(glob.glob(os.path.join(path, "*.csv"))) if os.path.isdir(path) else [path])
    if not files:
        raise ValueError(f"No CSV files found in {path}")
    wanted = set(FEATURE_COLS) | {"Label"}
    parts = []
    for f in files:
        console.print(f"  [dim]reading {os.path.basename(f)}[/]")
        part = pd.read_csv(f, usecols=lambda c: c.strip() in wanted,
                           encoding="latin-1", low_memory=False)
        part.columns = part.columns.str.strip()
        parts.append(part)
    df = pd.concat(parts, ignore_index=True)
    df[LABEL_COL] = df["Label"].apply(map_label)
    df[ATTACK_COL] = df["Label"].apply(map_attack)

    # Flows with zero duration have rate = Infinity in the CSV; CICFlowMeter also
    # produced a few negative durations (a known bug). Live features use 0 for both.
    df[FEATURE_COLS] = df[FEATURE_COLS].replace([np.inf, -np.inf], np.nan).fillna(0).clip(lower=0)
    return df[FEATURE_COLS + [LABEL_COL, ATTACK_COL]]

# ─────────────────────────────────────────────────────────────
#  Main training pipeline
# ─────────────────────────────────────────────────────────────

DATASET_NAMES = ["cicids2017_csv", "cicids2017", "cicids2017.csv"]   # current folder first; old names still accepted
DEDUP = {"removed": 0, "before": 0}   # filled by load_unique, saved in eval_results.json

def load_unique():
    """CIC-IDS2017 with duplicate flows removed. Done first, before any sampling or split:
    the dataset repeats many identical flows, and a copy in both train and test would inflate scores."""
    for name in DATASET_NAMES:
        path = os.path.join(DATA_DIR, name)
        if not os.path.exists(path):
            continue
        full = load_cicids(path)
        before = len(full)
        full = full.drop_duplicates(subset=FEATURE_COLS + [ATTACK_COL]).reset_index(drop=True)
        DEDUP["removed"], DEDUP["before"] = before - len(full), before
        console.print(f"  [dim]removed {before - len(full):,} duplicate flows ({(before - len(full)) / before:.2%}) → {len(full):,} unique[/]")
        return full
    sys.exit(f"[TRAIN] CIC-IDS2017 not found. Put the 8 CSV files in {os.path.join(DATA_DIR, 'cicids2017_csv')}")

def natural_sample(full, max_rows=None):
    """The random sample with the natural class mix (the same rows every run: random_state=42)."""
    cap = max_rows or DEFAULT_ROWS
    if len(full) <= cap:
        return full
    console.print(f"  [dim]{len(full):,} flows → random sample of {cap:,} (use --sample to change)[/]")
    return full.sample(cap, random_state=42)

def load_dataset(max_rows: int = None, rare_extra: bool = False):
    """Return (df, dataset_name, dataset_key): the deduplicated natural sample (used by retrain.py).
    rare_extra=True also returns the rare-attack flows that are NOT in the sample (4th value)."""
    full = load_unique()
    df = natural_sample(full, max_rows)
    if rare_extra:
        return df, "CIC-IDS2017", "cicids", full[full[ATTACK_COL].isin(RARE_TYPES) & ~full.index.isin(df.index)]
    return df, "CIC-IDS2017", "cicids"

# ─────────────────────────────────────────────────────────────
#  Terminal output helpers (rich)
# ─────────────────────────────────────────────────────────────

CLASSES = ["Low", "Medium", "High"]
STEPS   = 8


def load_extra(csv_path):
    """The whole extra dataset, validated (None if no file → the pipeline trains CIC-only)."""
    if not csv_path or not os.path.exists(csv_path):
        return None
    df = pd.read_csv(csv_path)
    missing = [c for c in FEATURE_COLS + EXTRA_REQUIRED if c not in df.columns]
    if missing:
        raise ValueError(f"extra dataset is missing columns: {missing}")
    validate_extra(df)
    return df


def validate_extra(df):
    """Integrity rules: known splits/labels, label consistency, clean features, positive weights,
    and no campaign, flow or identical feature vector shared between splits (no leakage)."""
    if not set(df["split"].astype(str)) <= {"train", "val", "test"}:
        raise ValueError(f"extra dataset split must be train/val/test, got {sorted(set(df['split'].astype(str)))}")
    if not df["risk_label"].isin([0, 1, 2]).all():
        raise ValueError("extra dataset risk_label must be 0, 1 or 2")
    unknown = set(df["attack_type"].astype(str)) - set(ATTACK_TYPES)
    if unknown:
        raise ValueError(f"extra dataset has unknown attack_type {sorted(unknown)}")
    if (df["attack_type"].eq("Benign") != df["risk_label"].eq(0)).any():
        raise ValueError("extra dataset: attack_type 'Benign' must go with risk_label 0 (and only then)")
    X = df[FEATURE_COLS].to_numpy(dtype=float)
    if not np.isfinite(X).all() or (X < 0).any():
        raise ValueError("extra dataset features must be finite and nonnegative; repair source data")
    w = pd.to_numeric(df["weight"], errors="coerce").to_numpy(dtype=float)
    if not np.isfinite(w).all() or (w <= 0).any():
        raise ValueError("extra dataset weight must be a positive number")
    validate_split_separation(df)


def validate_split_separation(df, name="extra dataset"):
    """No campaign, connection, flow or identical feature vector may sit in two splits."""
    for column in ("session_id", "conn_id", "flow_fingerprint"):
        if column in df:
            valid = df[df[column].notna() & df[column].astype(str).str.strip().ne("")]
            if (valid.groupby(column)["split"].nunique() > 1).any():
                raise ValueError(f"{name} {column} overlaps across splits")
    if (df.groupby(FEATURE_COLS, dropna=False)["split"].nunique() > 1).any():
        raise ValueError(f"{name} identical feature vectors overlap across splits")


def extra_split(df, split):
    """Rows of ONE split → (X[21 features, FEATURES order], risk y, attack types, weights, counts).
    Row order is preserved, so retraining on the same file is reproducible."""
    if df is None:
        return (np.empty((0, len(FEATURE_COLS))), np.empty((0,), int), np.empty((0,), object),
                np.empty((0,)), {c: 0 for c in CLASSES})
    d = df[df["split"].astype(str) == split]
    y = d["risk_label"].to_numpy(dtype=int)
    return (d[FEATURE_COLS].to_numpy(dtype=float), y, d["attack_type"].astype(str).to_numpy(dtype=object),
            d["weight"].to_numpy(dtype=float), {c: int((y == i).sum()) for i, c in enumerate(CLASSES)})


def extra_attack_training(X, types, weights):
    """Only the attack rows (not Benign) of the extra TRAIN split feed the attack-type forest."""
    keep = np.asarray(types) != "Benign"
    return X[keep], np.asarray(types, dtype=object)[keep], np.asarray(weights, dtype=float)[keep]


def evaluate_extra(rf, attack_model, scaler, df, split):
    """Score one held-out extra split exactly like predictor.py: risk argmax, then the attack type
    only for Medium/High. Returns per-type results + a per-flow list (never used for fitting)."""
    X, y, types, _, _ = extra_split(df, split)
    if not len(y):
        return None
    Xs = scaler.transform(X)
    risk = rf.predict(Xs)
    kind = np.where(risk != 0, attack_model.predict(Xs), "Benign")
    benign, bad = y == 0, y != 0
    per_type = {}
    for t in [t for t in ATTACK_TYPES if t in set(types)]:
        m = types == t
        per_type[t] = {"n": int(m.sum()), "risk_correct": int((risk[m] == y[m]).sum()),
                       "risk_and_type_correct": int(((risk[m] == y[m]) & (kind[m] == t)).sum())}
    d = df[df["split"].astype(str) == split]
    flows = [{"source": s, "scenario": sc, "expected": f"{CLASSES[e]} / {t}", "predicted": f"{CLASSES[r]} / {k}",
              "ok": bool(e == r and t == k)}
             for s, sc, e, t, r, k in zip(d.get("source", [""] * len(y)), d.get("scenario", [""] * len(y)),
                                         y, types, risk, kind)]
    return {"n": int(len(y)), "per_type": per_type,
            "benign_fpr": round(float(np.mean(risk[benign] != 0)), 4) if benign.any() else None,
            "high_recall": round(float(np.mean(risk[y == 2] == 2)), 4) if (y == 2).any() else None,
            "all_correct": int(sum(f["ok"] for f in flows)), "attack_n": int(bad.sum()), "flows": flows}

# Hyperparameter tuning (Random Forest): random search over this space,
# scored by macro F1 with 3-fold CV on a stratified sample of the training set.
TUNE_SPACE  = {
    "n_estimators":      [100, 200, 300],
    "max_depth":         [10, 15, 20, 25, None],
    "min_samples_split": [2, 5, 10],
    "min_samples_leaf":  [1, 2, 4],
    "max_features":      ["sqrt", "log2"],
}
TUNE_ITER   = 12        # parameter combinations tried
TUNE_ROWS   = 60_000    # training rows used for the search (keeps it to a few minutes)
TUNE_FOLDS  = 3

# Class balancing: the deployed model uses balanced class weights. SMOTE is run as
# an experiment (oversampling the training set only) so both can be compared.
USE_SMOTE   = False     # True = deploy the SMOTE-trained model instead
ENRICH_MEDIUM = False   # True = add the unique Medium flows outside the sample to training (experiment: lower F1)

def _done(n, title, detail="", secs=None):
    """One finished step:  ✓ [n/8] title   detail   time"""
    t = f"[dim]{secs:6.1f}s[/]" if secs is not None else ""
    console.print(f" [green]✓[/] [bold]\\[{n}/{STEPS}][/] {title:<30} {detail:<36} {t}")

def _section(title):
    console.print()
    console.rule(f"[bold cyan]{title}", align="left", style="cyan")

def _scores(y_true, preds):
    return {"accuracy":  round(accuracy_score(y_true, preds), 4),
            "precision": round(precision_score(y_true, preds, average="macro", zero_division=0), 4),
            "recall":    round(recall_score(y_true, preds, average="macro", zero_division=0), 4),
            "f1_macro":  round(f1_score(y_true, preds, average="macro"), 4)}

def _share(y):
    n = np.bincount(y, minlength=3)
    return {cls: {"count": int(n[i]), "share": round(n[i] / n.sum(), 4)} for i, cls in enumerate(CLASSES)}


def portscan_similarity(full):
    """How alike are the unique PortScan flows? (a limitation to report, not a cleaning step)"""
    ps = full[full[ATTACK_COL] == "PortScan"][FEATURE_COLS]
    if ps.empty:
        return {}
    sig = lambda v: float(f"{v:.2g}") if v else 0.0          # 2 significant digits
    near = ps.apply(lambda col: col.map(sig)).value_counts()   # flows that look the same at 2-digit precision
    tiny = (ps["Total Fwd Packets"] <= 2) & (ps["Total Backward Packets"] <= 2)
    short = ps["Flow Duration"] < 1000                          # under 1 ms (µs in CIC-IDS2017)
    return {"unique_flows": int(len(ps)), "near_identical_groups": int(len(near)),
            "largest_group_share": round(float(near.iloc[0] / len(ps)), 4),
            "top10_groups_share": round(float(near.iloc[:10].sum() / len(ps)), 4),
            "probe_like_share": round(float(tiny.mean()), 4), "under_1ms_share": round(float(short.mean()), 4),
            "note": "All CIC-IDS2017 PortScan traffic comes from one scanning session (one attacker host, "
                    "Friday afternoon). After deduplication the flows are not exact copies, but most are tiny "
                    "1-2 packet probes from the same tool and host, so the Medium class has low diversity: "
                    "results may not generalise to other scanners, slower scans or different networks."}

def _val_metrics(y, preds, proba):
    """Validation numbers used for selection: macro F1, Medium P/R/F1, High recall, ROC AUC."""
    r = classification_report(y, preds, labels=[0, 1, 2], target_names=CLASSES, output_dict=True, zero_division=0)
    return {"accuracy": round(accuracy_score(y, preds), 4),
            "precision": round(r["macro avg"]["precision"], 4), "recall": round(r["macro avg"]["recall"], 4),
            "f1_macro": round(r["macro avg"]["f1-score"], 4),
            "medium_precision": round(r["Medium"]["precision"], 4), "medium_recall": round(r["Medium"]["recall"], 4),
            "medium_f1": round(r["Medium"]["f1-score"], 4), "high_recall": round(r["High"]["recall"], 4),
            "roc_auc": round(float(roc_auc_score(y, proba, multi_class="ovr", average="macro")), 4)}

def train(max_rows: int = None, extra_csv: str = EXTRA_CSV_DEFAULT, promote: bool = True,
          stage_dir: str = None, tune: bool = False):
    from sklearn.model_selection import StratifiedKFold, ParameterSampler
    from sklearn.metrics import roc_curve
    from imblearn.over_sampling import SMOTE
    t_start = time.perf_counter()
    extra = load_extra(extra_csv)          # validated before the slow CIC load
    has_extra = extra is not None
    console.print(Panel.fit(
        f"[bold]ReconHive · ML Training[/]\n"
        f"[dim]Dataset    [/]  CIC-IDS2017{' + Lab Data' if has_extra else ''}\n"
        f"[dim]Features   [/]  {len(FEATURE_COLS)} network flow features\n"
        f"[dim]Risk levels[/]  Low · Medium · High\n"
        f"[dim]Algorithm  [/]  {FINAL_MODEL}",
        border_style="cyan", padding=(0, 2)))

    # previous results (same seeds → same test set), for the before/after comparison
    prev_path = os.path.join(ML_DIR, "eval_results.json")
    prev = json.load(open(prev_path)) if os.path.exists(prev_path) else {}

    # 1. Load + deduplicate ───────────────────────────────────
    t0 = time.perf_counter()
    with console.status("[cyan]Loading CIC-IDS2017…"):
        full = load_unique()
        natural = natural_sample(full, max_rows)
        portscan = portscan_similarity(full)
    if has_extra:   # the verified lab dataset read from data/extra_dataset.csv
        by = extra.groupby("attack_type").size().to_dict()
        console.print(f"  [dim]reading extra_dataset.csv → {len(extra)} verified lab flows "
                      f"({', '.join(f'{k} {v}' for k, v in sorted(by.items()))})[/]")
    _done(1, "Dataset preparation",
          f"{len(full):,} unique · sample {len(natural):,}", time.perf_counter() - t0)

    # 2. Untouched test set with the natural class mix, THEN enrich training only ─────
    t0 = time.perf_counter()
    idx_tr, idx_te = train_test_split(natural.index.values, test_size=0.25, random_state=42,
                                      stratify=natural[LABEL_COL].values)
    train_nat, test = natural.loc[idx_tr], natural.loc[idx_te]
    extra_med = full[(full[LABEL_COL] == 1) & ~full.index.isin(natural.index)]    # never in the sample → never in test
    if not ENRICH_MEDIUM:
        extra_med = extra_med.iloc[:0]
    rare = full[full[ATTACK_COL].isin(RARE_TYPES) & ~full.index.isin(natural.index)]
    X = lambda d: np.nan_to_num(d[FEATURE_COLS].values.astype(float))
    Xn, yn, Xe, ye = X(train_nat), train_nat[LABEL_COL].values.astype(int), X(extra_med), extra_med[LABEL_COL].values.astype(int)
    Xt, yt = X(test), test[LABEL_COL].values.astype(int)
    # Rare CIC attacks outside the sample (never in test) also train the risk model.
    rare_risk = rare if RARE_IN_RISK else rare.iloc[:0]
    Xr, yr = X(rare_risk), rare_risk[LABEL_COL].values.astype(int)
    # Verified extra lab TRAINING rows (train split only; val/test are scored after the fit).
    Xm, ym, am, wm, extra_train_counts = extra_split(extra, "train")
    empty = np.empty((0, Xn.shape[1]))
    # Extra rows added to EVERY training fold and the final fit (never to validation / test).
    # Order (CIC extra Medium, rare CIC, lab) is fixed so the same data gives the same forest.
    parts     = [(Xe, ye, np.ones(len(ye))), (Xr, yr, np.ones(len(yr))), (Xm, ym, wm)]
    X_extra   = np.vstack([p[0] for p in parts if len(p[1])]) if any(len(p[1]) for p in parts) else empty
    y_extra   = np.concatenate([p[1] for p in parts]).astype(int)
    w_extra   = np.concatenate([p[2] for p in parts]).astype(float)
    scaler = StandardScaler().fit(np.vstack([Xn, X_extra]) if len(X_extra) else Xn)   # fitted on TRAIN only
    Xn_s, Xt_s = scaler.transform(Xn), scaler.transform(Xt)
    X_extra_s = scaler.transform(X_extra) if len(X_extra) else empty
    count = lambda y: {c: int((np.asarray(y) == i).sum()) for i, c in enumerate(CLASSES)}
    distribution = {"unique_dataset": count(full[LABEL_COL].values), "natural_sample": count(natural[LABEL_COL].values),
                    "test_untouched": count(yt), "train_before_enrichment": count(yn),
                    "added_medium": count(ye), "rare_cic_train": count(yr), "extra_lab_train": count(ym),
                    "train_after_enrichment": count(np.concatenate([yn, y_extra]).astype(int))}
    _done(2, "Dataset splitting and scaling", f"{len(yn) + len(y_extra):,} train / {len(yt):,} test",
          time.perf_counter() - t0)

    # Validation: stratified folds of the NATURAL training rows. The extra Medium / rare / lab flows
    # are added to each TRAINING fold only, so every validation fold keeps the natural class mix.
    # Leakage-free scaling: a fresh StandardScaler is fitted INSIDE each fold on that fold's training
    # rows only, so validation rows never influence the scaler. (The final fit and held-out test in
    # step 6 keep the scaler fitted on the whole training set — test rows are never in
    # any fit, so that path has no leakage either.) Same procedure for Decision Tree, RF and XGBoost.
    folds = list(StratifiedKFold(TUNE_FOLDS, shuffle=True, random_state=42).split(Xn, yn))
    def cv_eval(make, enrich=True, smote=False, weighted=False):
        oof, proba, f1s, fit_s = np.zeros(len(yn), int), np.zeros((len(yn), 3)), [], 0.0
        for tr, va in folds:
            Xtr, ya, wa = Xn[tr], yn[tr], np.ones(len(tr))                       # RAW training-fold rows
            if enrich and len(X_extra):
                Xtr, ya, wa = np.vstack([Xtr, X_extra]), np.concatenate([ya, y_extra]), np.concatenate([wa, w_extra])
            fold_scaler = StandardScaler().fit(Xtr)                              # fitted on THIS fold's training rows only
            Xa, Xva = fold_scaler.transform(Xtr), fold_scaler.transform(Xn[va])
            if smote:
                Xa, ya = SMOTE(random_state=42).fit_resample(Xa, ya)              # training fold only
                wa = np.ones(len(ya))
            m, t1 = make(), time.perf_counter()
            # lab sample weights always apply; XGBoost has no class_weight, so it also gets balanced weights
            m.fit(Xa, ya, sample_weight=wa * compute_sample_weight("balanced", ya) if weighted else wa)
            fit_s += time.perf_counter() - t1
            oof[va], proba[va] = m.predict(Xva), m.predict_proba(Xva)
            f1s.append(f1_score(yn[va], oof[va], average="macro"))
        return {**_val_metrics(yn, oof, proba), "fold_f1": [round(float(v), 4) for v in f1s], "fit_s": round(fit_s / len(folds), 2)}

    # 3. Compare algorithms by CV (default settings, balanced weights) ─────
    t0 = time.perf_counter()
    candidates = {
        "Decision Tree": (lambda: DecisionTreeClassifier(max_depth=8, random_state=42, class_weight="balanced"), False),
        "Random Forest": (lambda: RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42,
                                                         n_jobs=-1, class_weight="balanced"), False)}
    if XGBClassifier is not None:
        candidates["XGBoost"] = (lambda: XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, tree_method="hist",
                                                       n_jobs=-1, random_state=42, eval_metric="mlogloss"), True)
    comparison = []
    for name, (make, weighted) in candidates.items():
        with console.status(f"[cyan]{TUNE_FOLDS}-fold CV: {name}…"):
            r = cv_eval(make, weighted=weighted)
        console.print(f"        [dim]·[/] {name:<23} CV macro F1 {r['f1_macro']:.4f} · Medium F1 {r['medium_f1']:.4f}")
        comparison.append({"algorithm": name, **{k: r[k] for k in ("accuracy", "precision", "recall", "f1_macro",
                           "medium_f1", "high_recall", "roc_auc")}, "train_s": r["fit_s"], "predict_ms_per_1k": None,
                           "selected": name == FINAL_MODEL, "basis": f"{TUNE_FOLDS}-fold CV on training"})
    cmp_s = time.perf_counter() - t0
    _done(3, "Algorithm evaluation", f"{len(candidates)} algorithms", cmp_s)

    # 4. Settings: the lab-validated FINAL_PARAMS (default), or --tune = random search by CIC CV ─────
    t0 = time.perf_counter()
    default_rf = next(c for c in comparison if c["algorithm"] == FINAL_MODEL)
    default_params = {"n_estimators": 100, "max_depth": 15, "min_samples_split": 2, "min_samples_leaf": 1, "max_features": "sqrt"}
    make_rf = lambda p: (lambda: RandomForestClassifier(**p, random_state=42, n_jobs=-1, class_weight="balanced"))
    trials = []
    if tune:
        for i, p in enumerate(ParameterSampler(TUNE_SPACE, n_iter=TUNE_ITER, random_state=42), 1):
            with console.status(f"[cyan]Tuning {FINAL_MODEL}: setting {i}/{TUNE_ITER} × {TUNE_FOLDS}-fold CV on "
                                f"{len(yn) + len(y_extra):,} rows…"):
                r = cv_eval(make_rf(p))
            trials.append({"params": p, "cv_f1": r["f1_macro"], "validation": r})
        trials.sort(key=lambda t: (-t["cv_f1"], -t["validation"]["medium_f1"]))
        default_val = cv_eval(make_rf(default_params))
        # selection by CV (never by test): tuned only if its CV macro F1 beats the default settings
        use_tuned = (trials[0]["cv_f1"], trials[0]["validation"]["medium_f1"]) > (default_val["f1_macro"], default_val["medium_f1"])
        best_params = trials[0]["params"] if use_tuned else default_params
        selected_val = trials[0]["validation"] if use_tuned else default_val
        method = "random search, stratified CV (CIC folds)"
    else:
        with console.status(f"[cyan]{TUNE_FOLDS}-fold CV of the lab-validated settings…"):
            selected_val = cv_eval(make_rf(FINAL_PARAMS))
        default_val = {k: default_rf[k] for k in ("accuracy", "precision", "recall", "f1_macro", "medium_f1", "high_recall", "roc_auc")}
        use_tuned, best_params = True, dict(FINAL_PARAMS)
        method = "fixed settings selected on fresh lab validation sessions (MODEL_IMPROVEMENT_20261114.md)"
    # Algorithm comparison stays on ONE basis: all three at their default settings (step 3), so it is a
    # fair DT vs RF vs XGBoost comparison. The deployed RF's lab-tuned settings and their CV scores are
    # kept separately here (and shown in the "Hyperparameter settings" section), never mixed into the
    # comparison row — otherwise RF would be shown tuned-for-lab while XGBoost stays at default.
    default_rf["deployed"] = {k: selected_val[k] for k in ("accuracy", "precision", "recall", "f1_macro", "medium_f1", "high_recall", "roc_auc")}
    default_rf["untuned_f1_macro"] = default_rf["f1_macro"]   # == comparison f1 (both default settings)
    tuning = {"method": method, "n_iter": TUNE_ITER if tune else 0, "cv": TUNE_FOLDS, "rows": len(yn) + len(y_extra),
              "scoring": "f1_macro (validation folds keep the natural class mix)", "space": TUNE_SPACE if tune else None,
              "best_params": best_params, "tuned_selected": use_tuned,
              "best_cv_f1": trials[0]["cv_f1"] if trials else selected_val["f1_macro"],
              "default_cv_f1": default_val["f1_macro"],
              "trials": [{"params": t["params"], "cv_f1": t["cv_f1"], "medium_f1": t["validation"]["medium_f1"]} for t in trials],
              "seconds": round(time.perf_counter() - t0, 1)}
    _done(4, "Hyperparameter tuning" if tune else "Hyperparameter evaluation",
          f"Random Forest · CV F1 {selected_val['f1_macro']:.4f}", time.perf_counter() - t0)

    # 5. Class balancing: class weights vs SMOTE (only with --tune; it is an experiment) ─────
    t0 = time.perf_counter()
    if tune:
        with console.status("[cyan]SMOTE experiment (training folds only)…"):
            smote_val = cv_eval(lambda: RandomForestClassifier(**best_params, random_state=42, n_jobs=-1), smote=True)
    else:
        smote_val = None
    smote = {"used": USE_SMOTE and tune, "basis": "CV", "class_weights": selected_val, "smote": smote_val,
             "seconds": round(time.perf_counter() - t0, 1)}
    _done(5, "Class balancing", f"weights F1 {selected_val['f1_macro']:.4f} · "
          + (f"SMOTE {smote_val['f1_macro']:.4f}" if smote_val else "SMOTE skipped"), time.perf_counter() - t0)

    # Previous pipeline on the SAME validation folds (its settings, no enrichment), recorded for comparison
    new_val = smote_val if (USE_SMOTE and smote_val) else selected_val
    prev_val, checks, better = None, None, True
    if tune:
        prev_params = (prev.get("tuning") or {}).get("best_params") or default_params
        prev_params = {k: prev_params[k] for k in default_params if k in prev_params}
        with console.status("[cyan]Validating the previous pipeline on the same folds…"):
            prev_val = cv_eval(make_rf(prev_params), enrich=False)
        checks = {"medium_f1": new_val["medium_f1"] >= prev_val["medium_f1"],
                  "f1_macro": new_val["f1_macro"] >= prev_val["f1_macro"] - 0.002,
                  "high_recall": new_val["high_recall"] >= prev_val["high_recall"] - 0.002}
        better = all(checks.values())     # info only: the new model is always saved over the old one

    # 6. Final model: fit on the whole training set, then evaluate on the untouched test set ─────
    t0 = time.perf_counter()
    X_train_s = np.vstack([Xn_s, X_extra_s]) if len(X_extra_s) else Xn_s
    y_train   = np.concatenate([yn, y_extra]) if len(y_extra) else yn
    w_train   = np.concatenate([np.ones(len(yn)), w_extra])
    with console.status(f"[cyan]Training the selected {FINAL_MODEL} on {len(y_train):,} rows…"):
        if USE_SMOTE and tune:
            Xs, ys = SMOTE(random_state=42).fit_resample(X_train_s, y_train)
            rf = RandomForestClassifier(**best_params, random_state=42, n_jobs=-1).fit(Xs, ys)
        else:
            rf = RandomForestClassifier(**best_params, random_state=42, n_jobs=-1,
                                        class_weight="balanced").fit(X_train_s, y_train, sample_weight=w_train)
    # Evaluate once on the untouched test set as part of step 6 ─────
    rf_preds, proba = rf.predict(Xt_s), rf.predict_proba(Xt_s)
    cm = confusion_matrix(yt, rf_preds, labels=[0, 1, 2])
    report = classification_report(yt, rf_preds, labels=[0, 1, 2], target_names=CLASSES, output_dict=True, zero_division=0)
    test_m = _val_metrics(yt, rf_preds, proba)
    grid = np.concatenate([[0], np.logspace(-5, 0, 80)])
    roc = {"curves": {}, "macro_auc": test_m["roc_auc"]}
    for i, cls in enumerate(CLASSES):
        fpr, tpr, _ = roc_curve(yt == i, proba[:, i])
        roc["curves"][cls] = {"auc": round(float(roc_auc_score(yt == i, proba[:, i])), 4),
                              "fpr": [round(float(v), 6) for v in grid], "tpr": [round(float(v), 4) for v in np.interp(grid, fpr, tpr)]}
    pcr = prev.get("class_report") or {}
    previous_test = {"f1_macro": prev.get("f1_macro"), "medium_precision": (pcr.get("Medium") or {}).get("precision"),
                     "medium_recall": (pcr.get("Medium") or {}).get("recall"), "medium_f1": (pcr.get("Medium") or {}).get("f1-score"),
                     "high_recall": (pcr.get("High") or {}).get("recall"), "roc_auc": (prev.get("roc") or {}).get("macro_auc"),
                     "trained_at": prev.get("trained_at")} if prev else None
    _done(6, "Risk model training", f"macro F1 {test_m['f1_macro']:.4f} · Medium F1 {test_m['medium_f1']:.4f}",
          time.perf_counter() - t0)

    # 7. Attack-type model: attack flows of training + extra Medium + rare attacks + lab train (never test rows) ─────
    t0 = time.perf_counter()
    extra_atk = full[full.index.isin(extra_med.index.union(rare.index))]
    atk = train_nat[train_nat[ATTACK_COL] != "Benign"]
    Xm_atk, ym_atk, wm_atk = extra_attack_training(Xm, am, wm)
    Xa = scaler.transform(np.vstack([X(atk), X(extra_atk), Xm_atk]))
    ya = np.concatenate([atk[ATTACK_COL].values, extra_atk[ATTACK_COL].values, ym_atk])
    wa = np.concatenate([np.ones(len(atk) + len(extra_atk)), wm_atk])
    with console.status("[cyan]Training the attack-type model on attack flows…"):
        attack_model = RandomForestClassifier(**best_params, random_state=42, n_jobs=-1,
                                              class_weight="balanced").fit(Xa, ya, sample_weight=wa)

    # Held-out extra lab VAL + TEST (different campaigns from lab train, never fitted), scored through
    # the same risk → attack-type gate as predictor.py. Kept SEPARATE from the CIC test.
    extra_eval = {"train_rows": int(len(ym)), "train_distribution": extra_train_counts,
                  "file": os.path.relpath(extra_csv, REPO_ROOT) if has_extra else None,
                  "val": evaluate_extra(rf, attack_model, scaler, extra, "val") if has_extra else None,
                  "test": evaluate_extra(rf, attack_model, scaler, extra, "test") if has_extra else None,
                  "limitation": ("One VMware lab, related configurations and small supports — "
                                 "indicative, NOT statistical generalisation evidence.")}
    a_test = test[ATTACK_COL].values
    atk_te = a_test != "Benign"
    a_true, a_pred = a_test[atk_te], attack_model.predict(Xt_s[atk_te])
    present = [t for t in ATTACK_TYPES if t in set(a_true) | set(a_pred)]
    a_rep = classification_report(a_true, a_pred, labels=present, output_dict=True, zero_division=0)
    flagged = rf_preds != 0
    e2e_pred = attack_model.predict(Xt_s[flagged]) if flagged.any() else np.array([])
    attack_eval = {
        "types": present, "accuracy": round(accuracy_score(a_true, a_pred), 4),
        "f1_macro": round(f1_score(a_true, a_pred, labels=present, average="macro", zero_division=0), 4),
        "precision_macro": round(precision_score(a_true, a_pred, labels=present, average="macro", zero_division=0), 4),
        "recall_macro": round(recall_score(a_true, a_pred, labels=present, average="macro", zero_division=0), 4),
        "per_type": {t: {"precision": round(a_rep[t]["precision"], 4), "recall": round(a_rep[t]["recall"], 4),
                         "f1": round(a_rep[t]["f1-score"], 4), "support": int(a_rep[t]["support"]),
                         "train": int((ya == t).sum())} for t in present},
        "test_attacks": int(atk_te.sum()), "rare_extra": len(extra_atk),
        "extra_attack_train_rows": int(len(ym_atk)),
        "end_to_end": {"flagged": int(flagged.sum()), "correct": round(float(np.mean(e2e_pred == a_test[flagged])) if flagged.any() else 0.0, 4),
                       "benign_flagged": int((a_test[flagged] == "Benign").sum()),
                       "all_attack_support": int(atk_te.sum()),
                       "all_attack_correct_type_recall": float(np.sum((e2e_pred == a_test[flagged]) & (a_test[flagged] != "Benign")) / atk_te.sum()) if atk_te.any() else None,
                       "missed_by_risk_gate": int((atk_te & ~flagged).sum())},
        "confusion": confusion_matrix(a_true, a_pred, labels=present).tolist()}
    _done(7, "Attack type model training", f"{len(present)} types · accuracy {attack_eval['accuracy']:.2%}", time.perf_counter() - t0)

    # 8. Save: the new model replaces the old one in models/ ─────
    t0 = time.perf_counter()
    imp = sorted(zip(FEATURE_COLS, rf.feature_importances_), key=lambda x: -x[1])
    total_s = time.perf_counter() - t_start
    eval_result = {
        "accuracy": test_m["accuracy"], "f1_macro": test_m["f1_macro"],
        "cv_mean": round(float(np.mean(new_val["fold_f1"])), 4), "cv_std": round(float(np.std(new_val["fold_f1"])), 4),
        "confusion_matrix": cm.tolist(), "feature_importance": {k: round(float(v), 4) for k, v in imp},
        "class_report": report, "roc": roc, "tuning": tuning, "smote": smote, "attack_types": attack_eval,
        "evaluation_protocol": ("Deduplicated CIC-IDS2017 → natural random sample → stratified 75/25 split; the 25% test set "
                                "keeps the natural class mix and is used once. Training only is enriched with every unique "
                                "Medium flow outside the sample. Tuning, model choice and balancing use stratified CV on "
                                "the training rows (validation folds keep the natural mix); the scaler is refitted inside "
                                "each CV fold on its training rows only, so no validation leakage."),
        "validation": {"selected": new_val, "previous_pipeline": prev_val, "checks": checks, "not_worse_than_previous": better},
        "test_metrics": test_m, "previous_test": previous_test,
        "distribution": distribution, "portscan_check": portscan, "extra_dataset": extra_eval,
        "dataset_size": len(natural), "duplicates_removed": DEDUP["removed"], "dataset_before_dedup": DEDUP["before"],
        "train_size": int(len(y_train)), "test_size": int(len(yt)), "medium_added": int(len(ye)),
        "rare_cic_train_size": int(len(yr)), "extra_train_size": int(len(ym)),
        "feature_cols": FEATURE_COLS,
        "dataset_name": "CIC-IDS2017 + extra dataset" if len(ym) else "CIC-IDS2017",
        "dataset_key": "cicids", "model_name": FINAL_MODEL,
        "comparison": comparison, "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "training_s": round(total_s, 1)}

    # SAFE SAVE: build + validate the new artifacts in a TEMPORARY dir (no persistent staging folder).
    # On promote: snapshot the current production into the next numbered backup (backup/backupN) FIRST,
    # then atomically swap the new files in; if the swap fails, restore from that backup. The temp dir
    # is always removed afterwards. If validation fails, production is left untouched and NO backup is
    # created. --stage-only writes to an explicit dir (or a temp dir) and never touches production.
    from detect.ml_classifier import model_backup as mb
    backup_root = os.path.join(os.path.dirname(DATA_DIR), "backup")   # src/detect/ml_classifier/backup
    use_temp    = stage_dir is None
    staging     = stage_dir or tempfile.mkdtemp(prefix="reconhive_stage_")
    try:
        mb.stage_artifacts(staging, rf, scaler, attack_model, eval_result)
        mb.validate_staging(staging, len(FEATURE_COLS))      # bad pair → raises here, before any backup
        if promote:
            backup_dir, _ = mb.create_version_backup(ML_DIR, backup_root)   # snapshot OLD production
            problems = mb.verify_version_backup(backup_dir)
            if problems:
                raise RuntimeError("backup verification failed: " + "; ".join(problems))
            try:
                mb.promote_from_staging(staging, ML_DIR)      # atomic swap new → models/
            except Exception:
                mb.restore_from_backup(backup_dir, ML_DIR)    # promotion failed → restore previous
                raise
            _done(8, "Model saving", f"promoted → models/ · {backup_dir.name}",
                  time.perf_counter() - t0)
        else:
            _done(8, "Staged model validation", "staged · production untouched",
                  time.perf_counter() - t0)
    finally:
        if use_temp:
            shutil.rmtree(staging, ignore_errors=True)        # remove temporary training artifacts

    # ── Results (terminal summary; everything is also saved in eval_results.json) ──
    def _t(*cols):
        tbl = Table(box=box.ROUNDED, border_style="dim", header_style="bold")
        for i, c in enumerate(cols): tbl.add_column(c, justify="left" if i == 0 else "right")
        return tbl

    _section("Class Distribution")
    tbl = _t("Data", *[f"[{RISK_COLOR[c]}]{c}[/]" for c in CLASSES])
    _extra_label = "Train (CIC + Rare CIC + Lab" + (" + extra Medium" if len(ye) else "") + ")"
    for k, label in (("natural_sample", "Sample"), ("test_untouched", "Test (CIC)"),
                     ("train_before_enrichment", "Train (CIC)"), ("train_after_enrichment", _extra_label))[:4 if len(y_extra) else 3]:
        d = distribution[k]; n = sum(d.values()) or 1
        tbl.add_row(label, *[f"{d[c]:,} ({d[c] / n:.2%})" for c in CLASSES])
    console.print(tbl)
    console.print(f"[dim]Low = BENIGN · Medium = PortScan, Infiltration · High = DDoS, DoS, Patator, Web attack, Bot, Heartbleed\n"
                  f"{DEDUP['removed']:,} duplicate flows removed first"
                  + (f" · {len(ye):,} extra unique Medium flows added to training only" if len(ye) else "") + "[/]")

    _section("Algorithm Evaluation")
    tbl = _t("Algorithm", "Accuracy", "Precision", "Recall", "F1 macro", "Train time")
    top = max(c["f1_macro"] for c in comparison)
    for c in comparison:
        tbl.add_row(("★ " if c["selected"] else "  ") + c["algorithm"], f"{c['accuracy']:.2%}", f"{c['precision']:.2%}",
                    f"{c['recall']:.2%}", f"{c['f1_macro']:.4f}" + (" ▲" if c["f1_macro"] == top else ""), f"{c['train_s']:.2f}s",
                    style="bold green" if c["selected"] else None)
    console.print(tbl)
    console.print(f"[dim]★ = deployed · ▲ = highest F1 · evaluated with stratified {TUNE_FOLDS}-fold cross-validation (test set not used)[/]")

    if tune and tuning["trials"]:   # --tune only: the real combinations the random search tried, best first
        _section("Hyperparameter Search Results")
        tbl = _t("Trees", "Depth", "Min Split", "Min Leaf", "Features", "Macro F1")
        for tr in tuning["trials"]:
            p = tr["params"]
            tbl.add_row(str(p["n_estimators"]), str(p["max_depth"]), str(p["min_samples_split"]),
                        str(p["min_samples_leaf"]), str(p["max_features"]), f"{tr['cv_f1']:.4f}")
        console.print(tbl)
        console.print(f"[dim]{TUNE_ITER} combinations · {TUNE_FOLDS}-fold CV · best searched {tuning['best_cv_f1']:.4f} vs "
                      f"predefined {tuning['default_cv_f1']:.4f} → "
                      + ("tuned parameters selected" if use_tuned else "predefined parameters retained") + "[/]")

    if smote_val:
        _section("Class balancing: class weights vs SMOTE")
        tbl = _t("CV (training)", "Accuracy", "F1 macro", "High R", "Medium R")
        for label, v, on in (("Class weights", selected_val, not USE_SMOTE), ("SMOTE", smote_val, USE_SMOTE)):
            tbl.add_row(("★ " if on else "  ") + label, f"{v['accuracy']:.2%}", f"{v['f1_macro']:.4f}",
                        f"{v['high_recall']:.2%}", f"{v['medium_recall']:.2%}")
        console.print(tbl)
        console.print("[dim]R = recall · both evaluated by cross-validation · SMOTE is applied to the training folds only.[/]")

    _section(f"{FINAL_MODEL} Hyperparameters")
    tbl = _t("Parameter", "Value")
    for k in default_params: tbl.add_row(k, str(best_params[k]))
    tbl.add_section()
    tbl.add_row("Selection method", f"RandomizedSearchCV — {TUNE_ITER} settings" if tune else "Predefined settings")
    tbl.add_row("Validation method", f"{TUNE_FOLDS}-fold cross-validation")
    tbl.add_row("Balancing method", "SMOTE" if (USE_SMOTE and tune) else "Balanced class weights")
    tbl.add_row("Sample weighting", "Enabled")
    tbl.add_row("CV macro F1", f"{selected_val['f1_macro']:.4f}")
    console.print(tbl)

    _section("Risk Classification Performance")
    tbl = _t("Class", "Precision", "Recall", "F1", "ROC AUC", "Test flows", "Train flows")
    tr_dist = distribution["train_after_enrichment"]
    for c in CLASSES:
        r = report[c]
        tbl.add_row(f"[{RISK_COLOR[c]}]{c}[/]", f"{r['precision']:.2%}", f"{r['recall']:.2%}", f"{r['f1-score']:.4f}",
                    f"{roc['curves'][c]['auc']:.4f}", f"{int(r['support']):,}", f"{tr_dist[c]:,}")
    tbl.add_section()
    ma = report["macro avg"]
    tbl.add_row("Macro avg", f"{ma['precision']:.2%}", f"{ma['recall']:.2%}", f"{ma['f1-score']:.4f}", f"{roc['macro_auc']:.4f}",
                f"{len(yt):,}", f"{sum(tr_dist.values()):,}")
    console.print(tbl)

    _section("Confusion Matrix")
    tbl = _t("Actual ↓  Predicted →", *[f"[{RISK_COLOR[c]}]{c}[/]" for c in CLASSES])
    for i, c in enumerate(CLASSES):
        tbl.add_row(f"[{RISK_COLOR[c]}]{c}[/]", *[f"[{'green' if i == j else 'red'}]{v:,}[/]" for j, v in enumerate(cm[i])])
    console.print(tbl)
    console.print("[dim]Green = correct · red = misclassified[/]")

    _section("Attack Type Performance")
    tbl = _t("Attack type", "Precision", "Recall", "F1", "Test flows", "Train flows")
    rows = list(attack_eval["per_type"].values())
    for t_, r in attack_eval["per_type"].items():
        tbl.add_row(t_, f"{r['precision']:.2%}", f"{r['recall']:.2%}", f"{r['f1']:.4f}", f"{r['support']:,}", f"{r['train']:,}")
    tbl.add_section()
    tbl.add_row("Macro avg", f"{attack_eval['precision_macro']:.2%}", f"{attack_eval['recall_macro']:.2%}",
                f"{attack_eval['f1_macro']:.4f}", f"{sum(r['support'] for r in rows):,}", f"{sum(r['train'] for r in rows):,}")
    console.print(tbl)
    e2e = attack_eval["end_to_end"]
    _section("Combined Model Performance")
    tbl = _t("Metric", "Value")
    tbl.add_row("Flagged flows", f"{e2e['flagged']:,}")
    tbl.add_row("Correct attack type", f"{e2e['correct']:.2%}")
    tbl.add_row("Missed attacks", f"{e2e['missed_by_risk_gate']:,}")
    tbl.add_row("False positives", f"{e2e['benign_flagged']:,}")
    console.print(tbl)
    console.print("[dim]Of the flows rated Medium/High by the risk model, how many the attack-type model labelled correctly.[/]")

    for split_name in ("val", "test"):
        ev = extra_eval.get(split_name)
        if not ev:
            continue
        _section("Lab Validation Results" if split_name == "val" else "Lab Test Results")
        tbl = _t("Behaviour", "Flows", "Correct risk", "Correct risk + type")
        for t_, r in ev["per_type"].items():
            ok = r["risk_and_type_correct"] == r["n"]
            tbl.add_row(f"{t_} ({'Low' if t_ == 'Benign' else 'High'})", str(r["n"]), f"{r['risk_correct']}/{r['n']}",
                        f"[{'green' if ok else 'red'}]{r['risk_and_type_correct']}/{r['n']}[/]")
        console.print(tbl)
        for f in ev["flows"]:
            if not f["ok"]:
                console.print(f"  [red]✗[/] {f['source']}:{f['scenario']}  expected {f['expected']} → got {f['predicted']}")
        console.print(f"[dim]High recall {ev['high_recall']} · benign false-positive rate {ev['benign_fpr']} · "
                      f"small lab set — indicative only[/]")

    _section("Feature Importance")
    for i, (k, v) in enumerate(imp, 1):
        console.print(f" {i:2}  {k:<28} {v:.4f}  [cyan]{'█' * max(1, round(v / imp[0][1] * 30))}[/]")

    if promote:
        _section("Saved Model Files")
        for f, what in (("classifier.pkl", "Risk classification model"), ("attack_classifier.pkl", "Attack type classification model"),
                        ("scaler.pkl", "Feature scaler"), ("eval_results.json", "Evaluation results")):
            console.print(f" [green]✓[/]  models/{f:<22} [dim]{what}[/]")
    else:
        _section("Staged Model Validation")
        console.print(" [green]✓[/]  Models validated in a temporary directory  [dim]production models unchanged[/]")
    if not better and prev_val:
        console.print("[yellow]Note: in cross-validation this model scored lower than the previous one "
                      f"(Medium F1 {new_val['medium_f1']:.4f} vs {prev_val['medium_f1']:.4f}).[/]")

    _section("Execution Time")
    for label, secs in (("Algorithm evaluation", cmp_s), ("Hyperparameter " + ("tuning" if tune else "evaluation"), tuning["seconds"]),
                        ("Class balancing", smote["seconds"]), ("Total", total_s)):
        console.print(f" {label:<22} {int(secs // 60)}m {secs % 60:04.1f}s" if secs >= 60 else f" {label:<22} {secs:.1f}s")

    console.print()
    lab_te = extra_eval.get("test")
    et = f"{int(total_s // 60)}m {total_s % 60:04.1f}s" if total_s >= 60 else f"{total_s:.1f}s"
    lab_block = ""
    if lab_te:
        lab_block = ("\n[bold]Lab Evaluation[/]\n"
                     f"Correct risk and type   {lab_te['all_correct']}/{lab_te['n']}\n"
                     f"Accuracy                {lab_te['all_correct'] / lab_te['n']:.2%}\n"
                     "[dim]Lab results are indicative due to the small test set.[/]\n")
    console.print(Panel.fit(
        f"[bold green]✓ Training Complete[/]\n"
        f"Final model       {FINAL_MODEL}\n"
        f"Training flows    {tuning['rows']:,}\n"
        f"Test flows        {len(yt):,}\n"
        f"Execution time    {et}\n"
        "\n[bold]Risk Classification[/]\n"
        f"Accuracy          {test_m['accuracy']:.2%}\n"
        f"Macro F1          {test_m['f1_macro']:.2%}\n"
        f"ROC AUC           {test_m['roc_auc']:.2%}\n"
        "\n[bold]Attack Type Classification[/]\n"
        f"Accuracy          {attack_eval['accuracy']:.2%}\n"
        f"Macro F1          {attack_eval['f1_macro']:.2%}\n"
        "\n[bold]Combined Performance[/]\n"
        f"Correct attack type among flagged flows: {e2e['correct']:.2%}\n"
        f"{lab_block}"
        "[dim]Charts: ML Classifier page[/]", border_style="green", padding=(0, 2)))

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Train the ReconHive risk classifier (CIC-IDS2017 + extra lab flows)")
    ap.add_argument("--sample", type=int, metavar="N",
                    help=f"randomly sample N flows from CIC-IDS2017 (default {DEFAULT_ROWS})")
    ap.add_argument("--extra", default=EXTRA_CSV_DEFAULT, metavar="CSV",
                    help="verified extra lab dataset (default data/extra_dataset.csv; '' to train CIC-only)")
    ap.add_argument("--tune", action="store_true",
                    help="run the full RandomizedSearchCV hyperparameter search + SMOTE experiment")
    ap.add_argument("--stage-only", action="store_true",
                    help="train + validate only; do NOT create a backup or replace the production model")
    ap.add_argument("--stage-dir", default=None, metavar="DIR",
                    help="with --stage-only, keep the staged artifacts in DIR (default: a temp dir that is removed)")
    args = ap.parse_args()
    train(args.sample, extra_csv=(args.extra or None), promote=not args.stage_only,
          stage_dir=(args.stage_dir if args.stage_only else None), tune=args.tune)
