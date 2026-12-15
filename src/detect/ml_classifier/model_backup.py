"""Versioned model backup + safe staged-save + rollback for ReconHive training.

Model folder layout:

    detect/ml_classifier/models/            current production artifacts
    detect/ml_classifier/backup/backup1/    previous production version  (+ manifest.json)
    detect/ml_classifier/backup/backup2/    older version
    detect/ml_classifier/backup/backup3/    …and so on

Every training run that PROMOTES snapshots the current production artifacts into the NEXT free
numbered folder (with a SHA256 manifest) BEFORE the new model replaces them. Numbered backups are
never overwritten, renamed or auto-deleted. New artifacts are built and validated in a TEMPORARY
directory (no persistent staging folder); on success the temp dir is removed, on failure production
is left untouched (or restored). Nothing here touches the live monitor, mitigation, the database,
the dashboard or AWS; the production files are only ever read until promote_from_staging() runs.
"""
import hashlib
import json
import os
import pickle
import re
import shutil
import time
from pathlib import Path

import numpy as np

PROD_FILES = ("classifier.pkl", "scaler.pkl", "attack_classifier.pkl", "eval_results.json")
_BACKUP_RE = re.compile(r"backup(\d+)$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def default_backup_root():
    """detect/ml_classifier/backup — the parent of the numbered version folders."""
    return Path(__file__).resolve().parent / "backup"


# ── numbered version backups ──────────────────────────────────────────────────

def list_backups(backup_root):
    """Existing numbered backups, ascending by number: [(n, Path), …]. A non-existent root is empty."""
    root = Path(backup_root)
    found = []
    if root.is_dir():
        for p in root.iterdir():
            m = _BACKUP_RE.fullmatch(p.name)
            if m and p.is_dir():
                found.append((int(m.group(1)), p))
    return sorted(found)


def next_backup_dir(backup_root):
    """Lowest UNUSED backupN path under backup_root. Numbers are never reused, so an existing backup
    is never overwritten (max existing + 1)."""
    nums = [n for n, _ in list_backups(backup_root)]
    return Path(backup_root) / f"backup{(max(nums) + 1) if nums else 1}"


def create_version_backup(models_dir, backup_root=None, now=None):
    """Copy the CURRENT production artifacts into the next free numbered folder and write a SHA256
    manifest. Non-destructive: refuses to write into an existing numbered folder. A production file
    that is missing is recorded exists=False (never invented). Returns (dest_path, manifest)."""
    md = Path(models_dir)
    root = Path(backup_root) if backup_root else default_backup_root()
    dest = next_backup_dir(root)
    if dest.exists():
        raise FileExistsError(f"refusing to overwrite existing backup: {dest}")
    dest.mkdir(parents=True)
    manifest = {"created": now or time.strftime("%Y-%m-%d %H:%M:%S"),
                "version": dest.name, "source": str(md), "files": {}}
    for name in PROD_FILES:
        src = md / name
        if src.is_file():
            shutil.copy2(src, dest / name)
            manifest["files"][name] = {"exists": True,
                                       "size": (dest / name).stat().st_size,
                                       "sha256": sha256_file(dest / name)}
        else:
            manifest["files"][name] = {"exists": False, "size": None, "sha256": None}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return dest, manifest


def verify_version_backup(dest):
    """Re-hash every copied file against the manifest. Returns a list of problems (empty = intact)."""
    dest = Path(dest)
    manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
    problems = []
    for name, rec in manifest["files"].items():
        if not rec["exists"]:
            continue
        bp = dest / name
        if not bp.is_file():
            problems.append(f"missing backup copy: {bp}")
        elif sha256_file(bp) != rec["sha256"]:
            problems.append(f"hash mismatch: {bp}")
    return problems


def restore_from_backup(dest, models_dir):
    """Rollback: copy the production artifacts back from a numbered backup over the current ones.
    Returns the list of restored filenames."""
    dest, md = Path(dest), Path(models_dir)
    manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
    restored = []
    for name, rec in manifest["files"].items():
        if rec["exists"] and (dest / name).is_file():
            shutil.copy2(dest / name, md / name)
            restored.append(name)
    return restored


# ── staged save (temp dir) / validate / atomic promote ────────────────────────

def stage_artifacts(staging_dir, rf, scaler, attack_model, eval_result):
    """Write the newly trained artifacts into a (usually TEMPORARY) staging directory. No production
    file is touched."""
    s = Path(staging_dir)
    s.mkdir(parents=True, exist_ok=True)
    for name, obj in (("classifier.pkl", rf), ("scaler.pkl", scaler), ("attack_classifier.pkl", attack_model)):
        with open(s / name, "wb") as f:
            pickle.dump(obj, f)
    (s / "eval_results.json").write_text(json.dumps(eval_result, indent=2), encoding="utf-8")
    return s


def validate_staging(staging_dir, n_features):
    """Load the staged pair back and confirm it is a usable 21-feature risk model: all four artifacts
    present, correct feature count, risk classes within {0,1,2}, matched scaler, and a working smoke
    prediction. Raises on any problem so a bad pair never reaches production."""
    s = Path(staging_dir)
    for name in PROD_FILES:
        if not (s / name).is_file():
            raise FileNotFoundError(f"staged artifact missing: {s / name}")
    with open(s / "classifier.pkl", "rb") as f: model = pickle.load(f)
    with open(s / "scaler.pkl", "rb") as f:     scaler = pickle.load(f)
    from detect.ml_classifier import predictor
    predictor._validate(model, scaler)                       # same contract the live loader enforces
    model.predict(scaler.transform(np.zeros((1, n_features))))   # smoke prediction
    return True


def promote_from_staging(staging_dir, models_dir):
    """Atomically replace the production files with the validated staged ones. Re-validates first,
    snapshots current production bytes, and if any file fails to replace, restores the ones already
    replaced — so a half-updated classifier/scaler pair is never left behind. The caller is expected to
    have created a numbered backup first (see create_version_backup); this is the extra in-flight
    safety net on top of it."""
    s, md = Path(staging_dir), Path(models_dir)
    validate_staging(s, _n_features())                       # re-validate right before promoting
    snapshot = {name: (md / name).read_bytes() for name in PROD_FILES if (md / name).is_file()}
    replaced = []
    try:
        for name in PROD_FILES:
            tmp = md / (name + ".new")
            shutil.copy2(s / name, tmp)
            os.replace(tmp, md / name)                       # atomic per file
            replaced.append(name)
    except Exception:
        for name in replaced:                                # roll back the files already swapped
            if name in snapshot:
                (md / name).write_bytes(snapshot[name])
        raise
    return [str(md / n) for n in PROD_FILES]


def _n_features():
    from detect.live_monitor.feature_extractor import FEATURES
    return len(FEATURES)


# ── comparison on a shared held-out set (no contamination) ───────────────────

def evaluate_pair_on(model, scaler, X, y):
    """Accuracy + HIGH recall of one (model, scaler) pair on a given held-out (X, y). Pure read —
    used to compare the new model against an archived version on the SAME rows."""
    from sklearn.metrics import accuracy_score, recall_score
    if len(y) == 0:
        return {"n": 0, "note": "no rows"}
    pred = model.predict(scaler.transform(np.nan_to_num(np.asarray(X, dtype=float))))
    y = np.asarray(y, dtype=int)
    return {"n": int(len(y)),
            "accuracy": round(float(accuracy_score(y, pred)), 4),
            "high_recall": round(float(recall_score(y, pred, labels=[2], average="macro", zero_division=0)), 4)}


def main(argv=None):   # pragma: no cover (CLI)
    """Manually snapshot the CURRENT production model into the next numbered backup (e.g. before a
    hand-edit). Training does this automatically on promote, so this is only for ad-hoc backups."""
    import argparse
    here = Path(__file__).resolve()
    ap = argparse.ArgumentParser(description="Snapshot current production model into the next numbered backup")
    ap.add_argument("--models-dir", default=str(here.parent / "models"))
    ap.add_argument("--backup-root", default=str(default_backup_root()))
    args = ap.parse_args(argv)
    dest, manifest = create_version_backup(args.models_dir, args.backup_root)
    problems = verify_version_backup(dest)
    print(json.dumps(manifest, indent=2))
    print(f"created {dest}")
    print("backup verified OK" if not problems else "BACKUP PROBLEMS:\n" + "\n".join(problems))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
