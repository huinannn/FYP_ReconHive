"""Tests for the read-only Original-vs-Model-A evaluation tool: metrics, per-attack-type,
split leakage, feature order, label exclusion, model/scaler pairing, and read-only behaviour."""
import csv
import pickle
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detect.ml_classifier.offline import evaluate_models as em
from detect.ml_classifier import train_model as tm
from detect.live_monitor.feature_extractor import FEATURES
from config import MODEL_PATH, SCALER_PATH

META = ["flow_label", "split", "src_port", "auth_failures", "session_id", "campaign_label"]


def write_modern_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        w = csv.DictWriter(handle, fieldnames=list(FEATURES) + META)
        w.writeheader()
        for r in rows:
            base = {name: 0.0 for name in FEATURES}; base.update(r); w.writerow(base)


def dump(obj, path):
    with open(path, "wb") as h:
        pickle.dump(obj, h)
    return path


class EvaluateModelsTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        X = np.random.default_rng(0).random((30, 21))
        self.scaler = StandardScaler().fit(X); Xs = self.scaler.transform(X)
        self.m_low = RandomForestClassifier(n_estimators=5, random_state=0).fit(Xs, [0, 1, 2] * 10)
        self.m_all0 = RandomForestClassifier(n_estimators=5, random_state=0).fit(Xs, [0] * 30)
        self.m_all2 = RandomForestClassifier(n_estimators=5, random_state=0).fit(Xs, [2] * 30)

    def test_metrics_calculation(self):
        y = np.array([0, 0, 2, 2])
        res_low = em.metrics(y, np.array([0, 0, 0, 0]))
        self.assertEqual(res_low["high_recall"], 0.0)
        self.assertEqual(res_low["benign_fpr"], 0.0)
        self.assertEqual(res_low["confusion_matrix"], [[2, 0, 0], [0, 0, 0], [2, 0, 0]])
        res_hi = em.metrics(y, np.array([0, 0, 2, 2]))
        self.assertEqual(res_hi["high_recall"], 1.0)
        self.assertEqual(res_hi["per_class"]["HIGH"]["support"], 2)

    def test_by_attack_type(self):
        y = np.array([2, 2, 1, 1])
        preds = np.array([2, 0, 1, 1])
        atk = np.array(["SSH-Patator", "SSH-Patator", "PortScan", "PortScan"])
        out = em.by_attack_type(y, preds, atk)
        self.assertEqual(out["SSH-Patator"]["support"], 2)
        self.assertEqual(out["SSH-Patator"]["recall"], 0.5)          # 1 of 2 predicted HIGH
        self.assertEqual(out["SSH-Patator"]["true_class"], "HIGH")
        self.assertEqual(out["PortScan"]["recall"], 1.0)

    def test_reconstruct_split_no_leakage_and_deterministic(self):
        natural = pd.DataFrame({tm.LABEL_COL: [0, 1, 2] * 20}, index=range(60))
        idx_tr, idx_te = em.reconstruct_split(natural)
        self.assertTrue(set(idx_tr).isdisjoint(set(idx_te)))         # train ∩ test = ∅
        self.assertEqual(len(idx_tr) + len(idx_te), 60)
        _, idx_te2 = em.reconstruct_split(natural)
        self.assertEqual(list(idx_te), list(idx_te2))                # reproducible

    def test_importance_table_feature_order(self):
        rows = em.importance_table(self.m_low, self.m_all2)
        self.assertEqual(len(rows), 21)
        self.assertEqual({r["feature"] for r in rows}, set(FEATURES))
        self.assertTrue(all("diff" in r for r in rows))

    def test_evaluate_modern_excludes_unlabelled(self):
        csvp = self.dir / "m.csv"
        write_modern_csv(csvp, [
            {"flow_label": "password_guessing", "split": "test", "src_port": 55270, "auth_failures": 5, "session_id": "a"},
            {"flow_label": "benign_login", "split": "test", "src_port": 7, "auth_failures": 0, "session_id": "a"},
            {"flow_label": "unlabelled", "split": "test", "src_port": 55258, "auth_failures": 0, "session_id": "a"},  # excluded
            {"flow_label": "password_guessing", "split": "train", "src_port": 1, "auth_failures": 6, "session_id": "b"},
        ])
        models = {"original": (self.m_all0, self.scaler), "model_a": (self.m_all2, self.scaler)}
        block = em.evaluate_modern(models, csvp)
        self.assertEqual(block["n_labelled"], 2)                     # the unlabelled test row is dropped
        self.assertEqual(len(block["per_flow"]), 2)
        self.assertEqual({f["src_port"] for f in block["per_flow"]}, {55270, 7})
        # the two models are paired with their own files → different predictions on the same flow
        self.assertEqual(block["per_flow"][0]["original_pred"], "LOW")
        self.assertEqual(block["per_flow"][0]["model_a_pred"], "HIGH")

    def test_model_scaler_pairing(self):
        p0 = dump(self.m_all0, self.dir / "m0.pkl")
        p2 = dump(self.m_all2, self.dir / "m2.pkl")
        ps = dump(self.scaler, self.dir / "s.pkl")
        model0, scaler0 = em.load_pair(p0, ps)
        model2, _ = em.load_pair(p2, ps)
        self.assertEqual(em.predict_batch(model0, scaler0, np.ones((1, 21)))[0][0], 0)
        self.assertEqual(em.predict_batch(model2, scaler0, np.ones((1, 21)))[0][0], 2)

    def test_read_only_no_overwrite_no_db(self):
        before = {p: Path(p).read_bytes() for p in (MODEL_PATH, SCALER_PATH) if Path(p).exists()}
        from database import db
        model, scaler = em.load_pair(MODEL_PATH, SCALER_PATH)
        with patch.object(db, "execute") as ex, patch.object(db, "executemany") as exm:
            em.predict_batch(model, scaler, np.ones((2, 21)))
            em.metrics(np.array([0, 2]), np.array([0, 2]))
        ex.assert_not_called(); exm.assert_not_called()
        for path, data in before.items():
            self.assertEqual(Path(path).read_bytes(), data)          # production files untouched


if __name__ == "__main__":
    unittest.main()
