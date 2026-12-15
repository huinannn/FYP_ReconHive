"""Build data/extra_dataset.csv: every verified lab flow the trainer uses beside CIC-IDS2017.

Sources (read-only):
  1. models/archive/ssh_dataset_combined.csv - consolidated SSH capture; only supervised-eligible
     rows are kept (verified label, attributed auth, not direction-reversed). Weight 1.
  2. models/evaluations/adaptation_20261114_c58d/labelled_flows.csv - fresh preregistered lab
     campaigns (SSH guessing, SQL injection, Heartbleed, benign controls). Weight 50.

Output columns: the 21 FEATURES, then risk_label (0/1/2), attack_type, split (train/val/test),
weight, source, session_id, flow_fingerprint, scenario. Train-only rows are fitted; val/test rows
are only scored. Row order is kept (SSH first, then lab) so retraining is reproducible.

Run from the project root:  python src/detect/ml_classifier/offline/build_extra_dataset.py
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))
from detect.live_monitor.feature_extractor import FEATURES
from detect.ml_classifier.offline.audit_ssh import eligible, LABELS

SSH_SOURCE = ROOT / "models/archive/ssh_dataset_combined.csv"
LAB_SOURCE = ROOT / "models/evaluations/adaptation_20261114_c58d/labelled_flows.csv"
SHORT_SSH_SOURCE = ROOT / "models/evaluations/shortssh_20261114/labelled_flows.csv"   # optional; see build_short_ssh_dataset.py
OUTPUT = ROOT / "src/detect/ml_classifier/data/extra_dataset.csv"
LAB_WEIGHT = 50.0     
META = ["risk_label", "attack_type", "split", "weight", "source", "session_id", "flow_fingerprint", "scenario"]


def from_ssh(path):
    df = eligible(pd.read_csv(path))
    risk = df.flow_label.map(LABELS).astype(int)
    return pd.DataFrame({**{f: df[f].astype(float) for f in FEATURES},
                         "risk_label": risk,
                         "attack_type": risk.map({0: "Benign", 2: "Brute Force"}),
                         "split": df.split.astype(str), "weight": 1.0, "source": "ssh_lab",
                         "session_id": "ssh:" + df.session_id.astype(str),
                         "flow_fingerprint": df.flow_fingerprint.astype(str),
                         "scenario": df.flow_label.astype(str)})


def from_lab(path):
    df = pd.read_csv(path)
    return pd.DataFrame({**{f: df[f].astype(float) for f in FEATURES},
                         "risk_label": df.risk_label.astype(int), "attack_type": df.attack_type.astype(str),
                         "split": df.split.astype(str), "weight": LAB_WEIGHT, "source": "adaptation_lab",
                         "session_id": "lab:" + df.session_id.astype(str),
                         "flow_fingerprint": df.flow_fingerprint.astype(str),
                         "scenario": df.kind.astype(str)})


def from_short_ssh(path):
    df = pd.read_csv(path)
    return pd.DataFrame({**{f: df[f].astype(float) for f in FEATURES},
                         "risk_label": df.risk_label.astype(int), "attack_type": df.attack_type.astype(str),
                         "split": df.split.astype(str), "weight": LAB_WEIGHT, "source": "shortssh_lab",
                         "session_id": "shortssh:" + df.session_id.astype(str),
                         "flow_fingerprint": df.flow_fingerprint.astype(str),
                         "scenario": df.tool.astype(str) + ":" + df.kind.astype(str)})


def check(out):
    if out.flow_fingerprint.duplicated().any():
        raise ValueError("Duplicate flow fingerprints across sources")
    for col in ("session_id", "flow_fingerprint"):
        if (out.groupby(col).split.nunique() > 1).any():
            raise ValueError(f"{col} appears in more than one split")
    if (out.groupby(FEATURES, dropna=False).split.nunique() > 1).any():
        raise ValueError("Identical feature vectors appear in more than one split")
    if not set(out.split) <= {"train", "val", "test"}:
        raise ValueError(f"Unexpected split values {set(out.split)}")


def build(output=OUTPUT):
    frames = [from_ssh(SSH_SOURCE), from_lab(LAB_SOURCE)]
    if SHORT_SSH_SOURCE.exists():
        frames.append(from_short_ssh(SHORT_SSH_SOURCE))
        print(f"including short-SSH source: {SHORT_SSH_SOURCE.relative_to(ROOT)}")
    out = pd.concat(frames, ignore_index=True)
    check(out)
    output.parent.mkdir(parents=True, exist_ok=True)
    out[FEATURES + META].to_csv(output, index=False)
    print(f"Wrote {len(out)} rows -> {output.relative_to(ROOT)}")
    print(out.groupby(["split", "source", "attack_type"]).size().to_string())
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=OUTPUT)
    build(ap.parse_args().out)
