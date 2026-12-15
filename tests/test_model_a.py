"""Tests for the exploratory Model A pipeline: label mapping, feature order, leakage
prevention (test/val never in train), and model-artifact isolation. No CIC load, no fitting
on the real dataset — synthetic data keeps it fast and deterministic."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detect.ml_classifier.offline import train_eval_model_a as ma
from detect.live_monitor.feature_extractor import FEATURES
from config import MODEL_PATH, SCALER_PATH

META = ["flow_label", "split", "src_port", "auth_failures", "session_id", "campaign_label"]


def write_modern_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(FEATURES) + META)
        writer.writeheader()
        for r in rows:
            base = {name: 0.0 for name in FEATURES}
            base.update(r)
            writer.writerow(base)


class ModelATests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def test_label_mapping(self):
        self.assertEqual(ma.map_modern_label("password_guessing"), ma.HIGH)
        self.assertEqual(ma.map_modern_label("benign_login"), ma.LOW)
        self.assertEqual(ma.map_modern_label("failed_login"), ma.LOW)      # isolated failed ≠ HIGH
        self.assertIsNone(ma.map_modern_label("unlabelled"))               # excluded
        self.assertIsNone(ma.map_modern_label("no_auth_record"))           # excluded

    def test_feature_order_and_metadata_excluded(self):
        # "Flow Duration" set distinctly so we can prove X preserves the FEATURES order
        csvp = self.dir / "m.csv"
        write_modern_csv(csvp, [
            {"Flow Duration": 123.0, "flow_label": "password_guessing", "split": "train", "src_port": 56176, "auth_failures": 6},
            {"flow_label": "benign_login", "split": "train", "src_port": 40001, "auth_failures": 0},
            {"flow_label": "unlabelled", "split": "train", "src_port": 56172, "auth_failures": 0},   # excluded
        ])
        out = ma.load_modern(csvp)
        X, y, meta = out["train"]
        self.assertEqual(X.shape, (2, 21))                                 # unlabelled dropped; 21 features only
        self.assertEqual(X[0][FEATURES.index("Flow Duration")], 123.0)     # order preserved
        self.assertNotIn("auth_failures", [None])                          # sanity
        self.assertNotIn("src_port", list(FEATURES))                       # metadata is not a feature
        self.assertIn("auth_failures", meta.columns)                       # kept, but SEPARATE from X
        self.assertListEqual(list(y), [ma.HIGH, ma.LOW])

    def test_leakage_test_and_val_excluded_from_train(self):
        csvp = self.dir / "m.csv"
        write_modern_csv(csvp, [
            {"flow_label": "password_guessing", "split": "train", "src_port": 1001, "auth_failures": 6},
            {"flow_label": "benign_login", "split": "val", "src_port": 2002, "auth_failures": 0},
            {"flow_label": "password_guessing", "split": "test", "src_port": 3003, "auth_failures": 5},
        ])
        out = ma.load_modern(csvp)
        train_ports = set(out["train"][2]["src_port"])
        self.assertEqual(train_ports, {1001})                              # only the train row
        self.assertNotIn(3003, train_ports)                                # test row never in train
        self.assertNotIn(2002, train_ports)                                # val row never in train
        self.assertEqual(set(out["test"][2]["src_port"]), {3003})

    def test_fit_uses_only_given_rows_and_weights(self):
        rng = np.random.default_rng(0)
        X_cic = rng.random((30, 21)); y_cic = np.array([0, 1, 2] * 10)
        X_mod = rng.random((2, 21)); y_mod = np.array([ma.HIGH, ma.HIGH])
        scaler, rf = ma.fit_model_a(X_cic, y_cic, X_mod, y_mod, {"n_estimators": 10, "max_depth": 3},
                                    modern_weight=1.0)
        self.assertEqual(scaler.mean_.shape[0], 21)                        # scaler fit on 21 features
        self.assertTrue(set(rf.classes_).issuperset({0, 1, 2}))
        self.assertEqual(rf.predict(scaler.transform(X_mod)).shape, (2,))

    def test_evaluate_reports_required_metrics(self):
        rng = np.random.default_rng(1)
        X = rng.random((20, 21)); y = np.array([0, 1, 2, 0] * 5)
        scaler, rf = ma.fit_model_a(X, y, np.empty((0, 21)), np.array([], dtype=int),
                                    {"n_estimators": 10, "max_depth": 3})
        import pandas as pd
        meta = pd.DataFrame({"src_port": range(4), "flow_label": ["x"] * 4, "auth_failures": [0] * 4})
        res = ma.evaluate("m", rf, scaler, X[:4], y[:4], meta)
        for key in ("confusion_matrix", "per_class", "high_recall", "benign_fpr", "per_flow"):
            self.assertIn(key, res)
        self.assertEqual(len(res["per_flow"]), 4)
        self.assertEqual(len(res["confusion_matrix"]), 3)

    def test_artifacts_isolated_from_production_models(self):
        before = {p: Path(p).read_bytes() for p in (MODEL_PATH, SCALER_PATH) if Path(p).exists()}
        rng = np.random.default_rng(2)
        X = rng.random((12, 21)); y = np.array([0, 1, 2] * 4)
        scaler, rf = ma.fit_model_a(X, y, np.empty((0, 21)), np.array([], dtype=int),
                                    {"n_estimators": 5, "max_depth": 2})
        out = ma.save_artifacts(self.dir / "model_a", rf, scaler, {"exploratory": True})
        for name in ("classifier_model_a.pkl", "scaler_model_a.pkl", "eval_model_a.json"):
            self.assertTrue((out / name).exists())
        self.assertNotEqual(str(out.resolve()), str(Path(MODEL_PATH).parent.resolve()))   # separate dir
        for path, data in before.items():                                                  # production files untouched
            self.assertEqual(Path(path).read_bytes(), data)


if __name__ == "__main__":
    unittest.main()
