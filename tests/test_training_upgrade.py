"""Tests for the CIC-IDS2017 + extra lab dataset training upgrade: dataset loading/filtering, feature
order/dimensionality, label mapping, train/test separation, model/scaler compatibility, backup
integrity, safe staged save + rollback, attack-type compatibility, and real prediction via
predictor.py. Nothing here runs the full CIC pipeline or overwrites production artifacts."""
import csv
import pickle
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detect.ml_classifier import train_model as tm
from detect.ml_classifier import model_backup as mb
from detect.live_monitor.feature_extractor import FEATURES

META = ["risk_label", "attack_type", "split", "weight", "source", "session_id", "flow_fingerprint", "scenario"]


def write_extra_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(FEATURES) + META)
        w.writeheader()
        for i, r in enumerate(rows):
            base = {name: float(i) for name in FEATURES}      # distinct vectors by default
            base.update({"risk_label": 0, "attack_type": "Benign", "split": "train", "weight": 1.0,
                         "source": "lab", "session_id": f"s{i}", "flow_fingerprint": f"f{i}", "scenario": "x"})
            base.update(r)
            w.writerow(base)


def make_pair(tmp, label="m", n_features=21, cls=(0, 1, 2)):
    rng = np.random.default_rng(0)
    X = rng.random((60, n_features))
    y = [cls[i % len(cls)] for i in range(60)]
    scaler = StandardScaler().fit(X)
    model = RandomForestClassifier(n_estimators=6, random_state=0).fit(scaler.transform(X), y)
    attack = RandomForestClassifier(n_estimators=4, random_state=0).fit(
        scaler.transform(X), ["Benign", "PortScan", "Brute Force"] * 20)
    return model, scaler, attack


class ExtraDatasetTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.csv = self.dir / "extra.csv"

    def test_split_labels_weights_and_feature_order(self):
        ordered = {name: float(i) for i, name in enumerate(FEATURES)}
        write_extra_csv(self.csv, [
            {**ordered, "risk_label": 2, "attack_type": "Web Attack", "weight": 50},
            {"risk_label": 0, "attack_type": "Benign"},
            {"risk_label": 2, "attack_type": "Heartbleed", "split": "test"},
        ])
        X, y, types, w, counts = tm.extra_split(tm.load_extra(self.csv), "train")
        self.assertEqual(X.shape, (2, 21))
        self.assertEqual(list(X[0]), [float(i) for i in range(21)])   # exact FEATURES order preserved
        self.assertEqual(y.tolist(), [2, 0])                          # file order preserved
        self.assertEqual(types.tolist(), ["Web Attack", "Benign"])
        self.assertEqual(w.tolist(), [50.0, 1.0])
        self.assertEqual(counts, {"Low": 1, "Medium": 0, "High": 1})
        self.assertEqual(len(tm.extra_split(tm.load_extra(self.csv), "test")[1]), 1)

    def test_cross_split_session_rejected(self):
        write_extra_csv(self.csv, [{"session_id": "same"}, {"session_id": "same", "split": "test"}])
        with self.assertRaisesRegex(ValueError, "session_id overlaps"):
            tm.load_extra(self.csv)

    def test_identical_vector_across_splits_rejected(self):
        write_extra_csv(self.csv, [{"Flow Duration": 5.0, **{n: 1.0 for n in FEATURES}},
                                   {**{n: 1.0 for n in FEATURES}, "split": "val"}])
        with self.assertRaisesRegex(ValueError, "identical feature vectors"):
            tm.load_extra(self.csv)

    def test_inconsistent_label_rejected(self):
        write_extra_csv(self.csv, [{"risk_label": 2, "attack_type": "Benign"}])
        with self.assertRaisesRegex(ValueError, "Benign"):
            tm.load_extra(self.csv)

    def test_unknown_attack_type_rejected(self):
        write_extra_csv(self.csv, [{"risk_label": 2, "attack_type": "Ransomware"}])
        with self.assertRaisesRegex(ValueError, "unknown attack_type"):
            tm.load_extra(self.csv)

    def test_nonfinite_features_and_bad_weight_rejected(self):
        write_extra_csv(self.csv, [{"Flow Duration": float("inf")}])
        with self.assertRaisesRegex(ValueError, "finite and nonnegative"):
            tm.load_extra(self.csv)
        write_extra_csv(self.csv, [{"weight": 0}])
        with self.assertRaisesRegex(ValueError, "positive"):
            tm.load_extra(self.csv)

    def test_attack_training_excludes_benign_rows(self):
        X = np.arange(3 * len(FEATURES)).reshape(3, len(FEATURES))
        ax, ay, aw = tm.extra_attack_training(X, ["Benign", "Heartbleed", "Brute Force"], [1, 50, 1])
        np.testing.assert_array_equal(ax, X[[1, 2]])
        self.assertEqual(ay.tolist(), ["Heartbleed", "Brute Force"])
        self.assertEqual(aw.tolist(), [50.0, 1.0])

    def test_missing_file_falls_back_to_cic_only(self):
        self.assertIsNone(tm.load_extra(self.dir / "nope.csv"))
        X, y, _, _, _ = tm.extra_split(None, "train")
        self.assertEqual(X.shape, (0, 21))
        self.assertEqual(len(y), 0)

    def test_shipped_extra_dataset_is_valid(self):
        df = tm.load_extra(tm.EXTRA_CSV_DEFAULT)
        self.assertIsNotNone(df, "data/extra_dataset.csv must ship with the code")
        for split in ("train", "val", "test"):
            self.assertGreater(len(tm.extra_split(df, split)[1]), 0)

    def test_evaluate_extra_gates_attack_type_like_predictor(self):
        write_extra_csv(self.csv, [{"risk_label": 0, "attack_type": "Benign", "split": "test"},
                                   {"risk_label": 2, "attack_type": "Brute Force", "split": "test"}])
        df = tm.load_extra(self.csv)
        X = np.random.default_rng(0).random((40, len(FEATURES)))
        scaler = StandardScaler().fit(X)
        all_low = RandomForestClassifier(n_estimators=3, random_state=0).fit(scaler.transform(X), [0] * 40)
        atk = RandomForestClassifier(n_estimators=3, random_state=0).fit(scaler.transform(X), ["Brute Force"] * 40)
        ev = tm.evaluate_extra(all_low, atk, scaler, df, "test")
        self.assertEqual(ev["benign_fpr"], 0.0)
        self.assertEqual(ev["high_recall"], 0.0)
        self.assertEqual(ev["flows"][1]["predicted"], "Low / Benign")   # Low risk → no attack type

    def test_cic_label_mapping_unchanged(self):
        self.assertEqual(tm.map_label("BENIGN"), 0)
        self.assertEqual(tm.map_label("PortScan"), 1)
        self.assertEqual(tm.map_label("SSH-Patator"), 2)
        self.assertEqual(tm.map_attack("FTP-Patator"), "Brute Force")


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.models = self.root / "models"
        self.models.mkdir()
        for n in mb.PROD_FILES:
            (self.models / n).write_bytes(b"PROD-" + n.encode())
        self.backup_root = self.root / "backup"

    def test_numbered_backup_increments_and_hashes_match(self):
        d1, m1 = mb.create_version_backup(self.models, self.backup_root)
        self.assertEqual(d1.name, "backup1")
        self.assertEqual(mb.verify_version_backup(d1), [])       # every copied file matches its hash
        self.assertTrue(all(r["exists"] and r["sha256"] for r in m1["files"].values()))
        d2, _ = mb.create_version_backup(self.models, self.backup_root)
        self.assertEqual(d2.name, "backup2")                     # next free number, never reused

    def test_never_overwrites_existing_numbered_backup(self):
        d1, _ = mb.create_version_backup(self.models, self.backup_root)
        # a stray backup3 already present → the next one must jump past it, not overwrite
        (self.backup_root / "backup3").mkdir()
        d, _ = mb.create_version_backup(self.models, self.backup_root)
        self.assertEqual(d.name, "backup4")
        self.assertTrue((self.backup_root / "backup3").exists())  # pre-existing backup left intact

    def test_missing_production_file_recorded_not_invented(self):
        (self.models / "attack_classifier.pkl").unlink()
        _, m = mb.create_version_backup(self.models, self.backup_root)
        self.assertFalse(m["files"]["attack_classifier.pkl"]["exists"])
        self.assertTrue(m["files"]["classifier.pkl"]["exists"])   # the rest still backed up


class SafeSaveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.models = self.root / "models"; self.models.mkdir()
        for n in mb.PROD_FILES:
            (self.models / n).write_bytes(b"OLD-" + n.encode())
        self.staging = self.root / "staging"
        self.backup_root = self.root / "backup"
        self.rf, self.scaler, self.attack = make_pair(self.root)

    def _stage(self):
        mb.stage_artifacts(self.staging, self.rf, self.scaler, self.attack, {"ok": True})
        mb.validate_staging(self.staging, len(FEATURES))

    def test_validate_rejects_incompatible_staged_pair(self):
        bad_rf, bad_scaler, bad_attack = make_pair(self.root, n_features=10)
        mb.stage_artifacts(self.staging, bad_rf, bad_scaler, bad_attack, {})
        with self.assertRaises(Exception):
            mb.validate_staging(self.staging, len(FEATURES))

    def test_backup_then_promote_replaces_production(self):
        self._stage()
        backup_dir, _ = mb.create_version_backup(self.models, self.backup_root)   # snapshot OLD first
        self.assertEqual(mb.verify_version_backup(backup_dir), [])
        mb.promote_from_staging(self.staging, self.models)
        with open(self.models / "classifier.pkl", "rb") as f:
            promoted = pickle.load(f)
        self.assertEqual(getattr(promoted, "n_features_in_", None), len(FEATURES))   # production now the new model
        # the numbered backup still holds the OLD bytes, untouched
        self.assertEqual((backup_dir / "classifier.pkl").read_bytes(), b"OLD-classifier.pkl")

    def test_promote_is_atomic_on_failure(self):
        self._stage()
        before = {n: (self.models / n).read_bytes() for n in mb.PROD_FILES}
        real_replace = mb.os.replace
        calls = {"n": 0}
        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("simulated mid-promote failure")
            return real_replace(src, dst)
        with patch.object(mb.os, "replace", side_effect=flaky):
            with self.assertRaises(OSError):
                mb.promote_from_staging(self.staging, self.models)
        after = {n: (self.models / n).read_bytes() for n in mb.PROD_FILES}
        self.assertEqual(before, after)                         # no half-updated pair left behind

    def test_rollback_restores_previous_models(self):
        originals = {n: (self.models / n).read_bytes() for n in mb.PROD_FILES}
        backup_dir, _ = mb.create_version_backup(self.models, self.backup_root)
        self._stage()
        mb.promote_from_staging(self.staging, self.models)       # production is now the new model
        restored = mb.restore_from_backup(backup_dir, self.models)
        self.assertEqual(set(restored), set(mb.PROD_FILES))
        for n in mb.PROD_FILES:
            self.assertEqual((self.models / n).read_bytes(), originals[n])   # back to the previous version


class PredictionAndCompareTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.staging = self.root / "staging"
        self.rf, self.scaler, self.attack = make_pair(self.root)
        mb.stage_artifacts(self.staging, self.rf, self.scaler, self.attack, {})

    def test_prediction_through_production_predictor(self):
        from detect.ml_classifier import predictor
        saved = (predictor._model, predictor._scaler, dict(predictor._active), predictor._attack)
        try:
            predictor._model = predictor._scaler = None
            predictor.select_model(name="staged", model_path=str(self.staging / "classifier.pkl"),
                                   scaler_path=str(self.staging / "scaler.pkl"))
            out = predictor.predict([0.0] * len(FEATURES), {n: 0.0 for n in FEATURES})
            self.assertIn(out["risk_level"], ("low", "medium", "high"))
            self.assertEqual(out["method"], "ml")
        finally:
            predictor._model, predictor._scaler, predictor._active = saved[0], saved[1], saved[2]
            predictor._attack = saved[3]

    def test_compare_pair_on_shared_heldout(self):
        # a model that always predicts HIGH → recall 1.0 of the HIGH rows on a shared held-out set
        X = np.zeros((4, len(FEATURES)))
        y = np.array([2, 2, 0, 0])
        all_high = RandomForestClassifier(n_estimators=3, random_state=0).fit(
            self.scaler.transform(np.random.default_rng(1).random((20, len(FEATURES)))), [2] * 20)
        res = mb.evaluate_pair_on(all_high, self.scaler, X, y)
        self.assertEqual(res["n"], 4)
        self.assertEqual(res["high_recall"], 1.0)

    def test_attack_classifier_compatibility(self):
        # the preserved attack-type model still predicts a known MITRE-mappable type on a 21-vector
        pred = self.attack.predict(self.scaler.transform(np.zeros((1, len(FEATURES)))))
        self.assertIn(str(pred[0]), set(tm.ATTACK_TYPES))


if __name__ == "__main__":
    unittest.main()
