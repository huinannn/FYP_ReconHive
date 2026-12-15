# ============================================================
# validate_dataset.py — READ-ONLY offline check of the DEPLOYED classifier.
# ============================================================
# What this does:
#   Takes representative Low / Medium (PortScan) / High (SSH brute force, DDoS)
#   flows from the SAME held-out CIC-IDS2017 test split the training used
#   (test_size=0.25, random_state=42 — these rows were NEVER trained on), and
#   runs each one through predictor.predict() — the exact pipeline ReconHive
#   uses live. It then prints the true label, predicted risk, confidence and
#   whether they match.
#
# What this proves:
#   That the saved Random Forest + scaler classify known attack flows correctly.
#   This is DATASET validation. It is NOT the same as live Kali testing:
#     • dataset validation  → "can the model label an attack flow?"  (this file)
#     • live Kali testing    → "does attack traffic reach the EC2 and get
#                               captured so the model ever sees it?"  (separate)
#   An all-Low result on AWS with a PASS here means the model is fine and the
#   gap is capture/visibility (e.g. AWS Security Group filtering), not the ML.
#
# Safety: read-only. It does NOT retrain, and does NOT write or change the
# model, scaler, SQLite database, AWS, firewall rules, or any settings.
#
#   Run from the project root  C:\Users\Thong Hui Nan\Documents\FYP :
#     python src\detect\ml_classifier\validate_dataset.py
#     python src\detect\ml_classifier\validate_dataset.py --per-class 8
# ============================================================
import os, sys, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
SRC  = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))   # ...\FYP\src (offline/ is one level deeper)
sys.path.insert(0, SRC)

import numpy as np
from sklearn.model_selection import train_test_split

from detect.ml_classifier import predictor
from detect.ml_classifier.train_model import (
    load_unique, natural_sample, DEFAULT_ROWS, LABEL_COL, ATTACK_COL, FEATURE_COLS)

LEVEL_NAME = {0: "low", 1: "medium", 2: "high"}

# Which attack types represent each risk class (all present in the test split).
# Grouping follows train_model.map_label: PortScan/Infiltration = Medium;
# Brute Force (incl. SSH-/FTP-Patator), DoS, DDoS, etc. = High; Benign = Low.
GROUPS = [
    ("LOW",    0, ["Benign"]),
    ("MEDIUM", 1, ["PortScan"]),                  # reconnaissance (the Kali nmap case)
    ("HIGH",   2, ["Brute Force", "DDoS"]),       # SSH/FTP-Patator brute force + DDoS
]


def build_test_split():
    """Reproduce EXACTLY the held-out test set train_model.py uses, so these
    rows are the ones the deployed model was never trained on."""
    full    = load_unique()
    natural = natural_sample(full, DEFAULT_ROWS)
    _, idx_te = train_test_split(
        natural.index.values, test_size=0.25, random_state=42,
        stratify=natural[LABEL_COL].values)
    return natural.loc[idx_te]


def pick(test, attack_types, n, seed=42):
    """Up to n representative rows of the given attack types, from the test set."""
    rows = test[test[ATTACK_COL].isin(attack_types)]
    if rows.empty:
        return rows
    return rows.sample(min(n, len(rows)), random_state=seed)


def main():
    ap = argparse.ArgumentParser(description="Read-only validation of the deployed classifier on held-out CIC-IDS2017 flows")
    ap.add_argument("--per-class", type=int, default=5, help="samples per attack type (default 5)")
    args = ap.parse_args()

    print("=" * 72)
    print(" ReconHive — DATASET validation (read-only, deployed model)")
    print(" Held-out CIC-IDS2017 test flows → predictor.predict() (live pipeline)")
    print("=" * 72)

    # Fail clearly if the model isn't there, instead of a confusing traceback.
    try:
        predictor._load()
    except FileNotFoundError as e:
        print(f"\n  No trained model found: {e}")
        print("  Train first:  python src\\detect\\ml_classifier\\train_model.py")
        sys.exit(1)

    print("\nLoading held-out test split (this may take ~30-60 s)…")
    test = build_test_split()
    print(f"Held-out test flows available: {len(test):,}\n")

    overall_ok = overall_total = 0
    header = f"  {'true attack':<14}{'true':<8}{'predicted':<11}{'conf':>7}  {'attack_type (model)':<22}match"
    for title, true_level, attack_types in GROUPS:
        print("-" * 72)
        print(f"{title}  (expected risk = {LEVEL_NAME[true_level].upper()})")
        print(header)
        grp_ok = grp_n = 0
        for atk in attack_types:                       # sample each attack type separately for coverage
            rows = pick(test, [atk], args.per_class)
            if rows.empty:
                print(f"  ({atk}: none in the test split)")
                continue
            for _, row in rows.iterrows():
                feats  = {name: float(row[name]) for name in FEATURE_COLS}
                vector = [feats[name] for name in FEATURE_COLS]
                res    = predictor.predict(vector, feats)
                pred   = res["risk_level"]
                match  = (pred == LEVEL_NAME[true_level])
                grp_ok += match; grp_n += 1
                at = res.get("attack_type") or "-"
                print(f"  {str(row[ATTACK_COL]):<14}{LEVEL_NAME[true_level]:<8}{pred:<11}"
                      f"{res['confidence']*100:>6.1f}%  {at:<22}{'OK' if match else 'MISS'}")
        if not grp_n:
            continue
        overall_ok += grp_ok; overall_total += grp_n
        print(f"  → {title}: {grp_ok}/{grp_n} correct ({grp_ok/grp_n:.0%})")

    print("=" * 72)
    if overall_total:
        print(f" TOTAL: {overall_ok}/{overall_total} correct ({overall_ok/overall_total:.0%})")
    print(" Note: this validates the MODEL on dataset flows. It does NOT test the")
    print(" live capture path — that still needs the controlled Kali decoy-port test.")
    print("=" * 72)


if __name__ == "__main__":
    main()
