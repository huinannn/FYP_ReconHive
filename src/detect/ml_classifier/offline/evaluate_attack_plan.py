"""Evaluate all eight planned attack types with the real gated pipeline, without fitting."""
import argparse
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "src"))
from detect.ml_classifier import train_model as tm
from detect.ml_classifier.offline.audit_ssh import sha

EXPECTED_RISK = {t: 0 if t == "Benign" else 1 if t in ("PortScan", "Infiltration") else 2
                 for t in tm.ATTACK_TYPES}


def evaluate(truth, risk_pred, attack_pred):
    truth, risk_pred, attack_pred = np.asarray(truth), np.asarray(risk_pred), np.asarray(attack_pred)
    risk_true = np.array([EXPECTED_RISK[t] for t in truth])
    gated = np.where(risk_pred != 0, attack_pred, "Benign")
    report = classification_report(truth, gated, labels=tm.ATTACK_TYPES, output_dict=True, zero_division=0)
    categories = []
    for category in tm.ATTACK_TYPES[1:]:
        mask = truth == category
        support = int(mask.sum())
        categories.append({
            "attack_type": category, "expected_risk": EXPECTED_RISK[category], "support": support,
            "status": "not tested: no held-out samples" if not support else "very limited support" if support < 30 else "offline evaluated",
            "correct_risk_recall": float(np.mean(risk_pred[mask] == EXPECTED_RISK[category])) if support else None,
            "attack_detection_recall": float(np.mean(risk_pred[mask] != 0)) if support else None,
            "ungated_type_recall": float(np.mean(attack_pred[mask] == category)) if support else None,
            "gated_type_recall": float(np.mean(gated[mask] == category)) if support else None,
            "joint_risk_and_type_recall": float(np.mean((risk_pred[mask] == EXPECTED_RISK[category]) & (gated[mask] == category))) if support else None,
            "gated_type_precision": report[category]["precision"] if support else None,
            "gated_type_f1": report[category]["f1-score"] if support else None,
            "risk_gate_misses": int(np.sum(risk_pred[mask] == 0)),
        })
    benign = truth == "Benign"
    return {"n": len(truth), "per_attack": categories,
            "benign_support": int(benign.sum()),
            "benign_fpr": float(np.mean(risk_pred[benign] != 0)) if benign.any() else None,
            "risk_report": classification_report(risk_true, risk_pred, labels=[0, 1, 2], output_dict=True, zero_division=0),
            "risk_confusion_order": [0, 1, 2],
            "risk_confusion_matrix": confusion_matrix(risk_true, risk_pred, labels=[0, 1, 2]).tolist(),
            "pipeline_confusion_order": tm.ATTACK_TYPES,
            "pipeline_confusion_matrix": confusion_matrix(truth, gated, labels=tm.ATTACK_TYPES).tolist(),
            "pipeline_classification_report": report}


def run(output, candidate):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    candidate = Path(candidate).resolve()
    provenance = json.loads((candidate / "experiment.json").read_text())
    for relative, digest in provenance["cic_sources"].items():
        if sha(ROOT / relative) != digest:
            raise ValueError(f"CIC source changed since training: {relative}")
    full = tm.load_unique()
    natural = tm.natural_sample(full)
    _, test_index = train_test_split(natural.index.to_numpy(), test_size=.25, random_state=42,
                                    stratify=natural[tm.LABEL_COL])
    test = natural.loc[test_index]
    X = test[tm.FEATURE_COLS].to_numpy(float)
    truth = test[tm.ATTACK_COL].to_numpy()
    bundles = {"production": ROOT / "src/detect/ml_classifier/models", "candidate": candidate}
    results, hashes, comparison, predictions = {}, {}, [], pd.DataFrame({"cic_row_index": test_index, "actual_attack": truth})
    for name, directory in bundles.items():
        paths = {k: directory / (k + ".pkl") for k in ("classifier", "scaler", "attack_classifier")}
        hashes[name] = {k: sha(path) for k, path in paths.items()}
        objects = {k: pickle.loads(path.read_bytes()) for k, path in paths.items()}
        for obj in objects.values():
            if obj.n_features_in_ != len(tm.FEATURE_COLS):
                raise ValueError("Model bundle feature count mismatch")
        scaled = objects["scaler"].transform(X)
        rp = objects["classifier"].predict(scaled)
        ap = objects["attack_classifier"].predict(scaled)
        results[name] = evaluate(truth, rp, ap)
        for row in results[name]["per_attack"]:
            comparison.append({"model": name, **row})
        predictions[name + "_risk"] = rp
        predictions[name + "_ungated_attack"] = ap
        predictions[name + "_gated_attack"] = np.where(rp != 0, ap, "Benign")
        pd.DataFrame(results[name]["risk_confusion_matrix"], index=["Low", "Medium", "High"],
                     columns=["Low", "Medium", "High"]).to_csv(output / (name + "_risk_confusion.csv"))
        pd.DataFrame(results[name]["pipeline_confusion_matrix"], index=tm.ATTACK_TYPES,
                     columns=tm.ATTACK_TYPES).to_csv(output / (name + "_pipeline_confusion.csv"))
        if hashes[name] != {k: sha(path) for k, path in paths.items()}:
            raise AssertionError("Artifacts changed during evaluation")
    pd.DataFrame(comparison).to_csv(output / "attack_plan_results.csv", index=False)
    predictions.to_csv(output / "cic_predictions.csv", index=False)
    result = {"evaluation_scope": "offline CIC row holdout; no live VM attacks were executed",
              "candidate_provenance": "Exact source hashes and deterministic training split verified",
              "production_provenance": "Potentially contaminated: historic training split not verifiable",
              "limitations": ["CIC row holdout is not campaign-separated generalisation evidence.",
                              "Heartbleed has no held-out support; Infiltration has extremely limited support.",
                              "Lab HTTP load, beacons and file access need verified attack evidence before labelling."],
              "artifacts": hashes, "results": results}
    (output / "evaluation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# Eight-category offline evaluation", "",
             "Candidate trained on CIC training rows plus verified SSH training sessions. Production remains unchanged.", "",
             "These results use 75,000 CIC rows, not live attacks on your VMs. Historical production split provenance is uncertain.", "",
             "| Attack | Expected risk | Test flows | Production correct risk + type | Candidate correct risk + type | Candidate gated type precision |",
             "|---|---|---:|---:|---:|---:|"]
    def pct(value):
        return "Untested" if value is None else f"{value:.2%}"
    old = {r["attack_type"]: r for r in results["production"]["per_attack"]}
    for row in results["candidate"]["per_attack"]:
        lines.append(f"| {row['attack_type']} | {['Low', 'Medium', 'High'][row['expected_risk']]} | {row['support']} | "
                     f"{pct(old[row['attack_type']]['joint_risk_and_type_recall'])} | {pct(row['joint_risk_and_type_recall'])} | {pct(row['gated_type_precision'])} |")
    lines += ["", "Joint recall requires BOTH the expected risk and correct gated attack type on the same actual attack flow.",
              "Infiltration has only one test flow. Heartbleed has none; no accuracy claim is possible.", "",
              f"Production benign false-positive rate: {results['production']['benign_fpr']:.4%}; candidate: {results['candidate']['benign_fpr']:.4%}.",
              "", "The candidate is experimental: newer SSH tests still contain misses. It was not promoted.", "",
              "See attack_plan_results.csv for separate detection, risk, type and joint metrics; confusion CSVs have actual rows and predicted columns."]
    (output / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--candidate", default="models/experiments/ssh_audited_candidate_20261114")
    args = parser.parse_args()
    run(args.output, args.candidate)
