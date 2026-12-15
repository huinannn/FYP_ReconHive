"""Tests for the reversible, validated ML model-selection mechanism:
model selection, scaler/feature compatibility rejection, live prediction, DB logging preserved,
detection-only (no outward side effects) and immediate rollback to the original model.

Nothing here writes the original classifier.pkl / scaler.pkl or the Model A artifacts."""
import pickle
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config
from detect.ml_classifier import predictor
from detect.live_monitor.feature_extractor import FEATURES


def make_pair(tmp, label, n_features=21, cls=(0, 1, 2)):
    """A valid (classifier, scaler) pair fitted on n_features; saved to tmp/<label>_*.pkl."""
    rng = np.random.default_rng(0)
    X = rng.random((60, n_features))
    y = [cls[i % len(cls)] for i in range(60)]
    scaler = StandardScaler().fit(X)
    model = RandomForestClassifier(n_estimators=6, random_state=0).fit(scaler.transform(X), y)
    mp, sp = tmp / f"{label}_model.pkl", tmp / f"{label}_scaler.pkl"
    with open(mp, "wb") as f: pickle.dump(model, f)
    with open(sp, "wb") as f: pickle.dump(scaler, f)
    return str(mp), str(sp), model, scaler


class ModelSelectionTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        # isolate predictor + config global state and restore it after each test
        self._saved = (predictor._model, predictor._scaler, dict(predictor._active),
                       config.DETECTION_ONLY, dict(config.MODEL_CHOICES), config.ACTIVE_MODEL)
        predictor._model = predictor._scaler = None
        self._saved_attack = predictor._attack
        predictor._active = {"name": None, "model_path": None, "scaler_path": None}
        self.addCleanup(self._restore)

    def _restore(self):
        predictor._attack = self._saved_attack
        (predictor._model, predictor._scaler, predictor._active,
         config.DETECTION_ONLY, config.MODEL_CHOICES, config.ACTIVE_MODEL) = (
            self._saved[0], self._saved[1], dict(self._saved[2]),
            self._saved[3], dict(self._saved[4]), self._saved[5])

    # 1. model selection: switch to a named / explicit pair and it becomes the live model
    def test_select_model_by_name_and_path(self):
        orig = make_pair(self.dir, "orig")
        a = make_pair(self.dir, "a")
        config.MODEL_CHOICES = {"original": (orig[0], orig[1]), "model_a": (a[0], a[1])}
        self.assertEqual(predictor.select_model("model_a"), "model_a")
        self.assertEqual(predictor.active_model()["name"], "model_a")
        self.assertEqual(predictor.active_model()["model_path"], a[0])
        # explicit-path selection also works
        self.assertEqual(predictor.select_model(name="custom", model_path=orig[0], scaler_path=orig[1]), "custom")
        self.assertEqual(predictor._active["name"], "custom")

    # 2. scaler/feature compatibility: a mismatched pair is REJECTED and the live model is unchanged
    def test_rejects_incompatible_pair_and_keeps_current(self):
        good = make_pair(self.dir, "good")
        bad = make_pair(self.dir, "bad", n_features=10)            # 10-feature model ≠ 21-feature extractor
        predictor.select_model(name="good", model_path=good[0], scaler_path=good[1])
        with self.assertRaises(predictor.ModelValidationError):
            predictor.select_model(name="bad", model_path=bad[0], scaler_path=bad[1])
        self.assertEqual(predictor._active["name"], "good")        # the bad pair never went live
        self.assertEqual(getattr(predictor._model, "n_features_in_", None), len(FEATURES))  # still the good model

    # 4. missing artifacts are rejected (not silently ignored)
    def test_missing_artifacts_rejected(self):
        with self.assertRaises(FileNotFoundError):
            predictor.select_model(name="ghost", model_path=str(self.dir / "nope.pkl"),
                                   scaler_path=str(self.dir / "nope2.pkl"))
        with self.assertRaises(predictor.ModelValidationError):
            predictor.select_model(model_path=str(self.dir / "only_model.pkl"))   # scaler missing arg

    # classes outside the risk mapping {0,1,2} are rejected
    def test_rejects_out_of_range_classes(self):
        bad = make_pair(self.dir, "weird", cls=(0, 5))             # class 5 is not a risk level
        with self.assertRaises(predictor.ModelValidationError):
            predictor.select_model(name="weird", model_path=bad[0], scaler_path=bad[1])

    # 3. live prediction: the selected model drives predict() and returns the full analysis dict
    def test_live_prediction_uses_selected_model(self):
        a = make_pair(self.dir, "a")
        predictor.select_model(name="model_a", model_path=a[0], scaler_path=a[1])
        feats = {name: 0.0 for name in FEATURES}
        out = predictor.predict([0.0] * len(FEATURES), feats)
        self.assertIn(out["risk_level"], ("low", "medium", "high"))
        self.assertEqual(out["method"], "ml")
        self.assertEqual(set(out["probabilities"]), {"low", "medium", "high"})

    # 5. rollback: use_original() restores the original model immediately
    def test_rollback_to_original(self):
        orig = make_pair(self.dir, "orig")
        a = make_pair(self.dir, "a")
        config.MODEL_CHOICES = {"original": (orig[0], orig[1]), "model_a": (a[0], a[1])}
        before = {p: Path(p).read_bytes() for p in (orig[0], orig[1])}
        predictor.select_model("model_a")
        self.assertEqual(predictor._active["name"], "model_a")
        self.assertEqual(predictor.use_original(), "original")
        self.assertEqual(predictor._active["name"], "original")
        for p, data in before.items():                             # original files never written
            self.assertEqual(Path(p).read_bytes(), data)

    # the original pair is only ever READ when selected (no overwrite)
    def test_original_files_not_overwritten_on_select(self):
        orig = make_pair(self.dir, "orig")
        config.MODEL_CHOICES = {"original": (orig[0], orig[1])}
        before = {p: Path(p).read_bytes() for p in (orig[0], orig[1])}
        predictor.select_model("original")
        predictor.predict([0.0] * len(FEATURES), {n: 0.0 for n in FEATURES})
        for p, data in before.items():
            self.assertEqual(Path(p).read_bytes(), data)


class DetectionOnlyTests(unittest.TestCase):
    def setUp(self):
        from detect.live_monitor import monitor
        self.monitor = monitor
        self._saved_detect = config.DETECTION_ONLY
        self.addCleanup(lambda: setattr(config, "DETECTION_ONLY", self._saved_detect))
        # a rule that always says "redirect now", and no real IP-list / honeypot / email calls
        self._rule = self.monitor._rule
        self.addCleanup(lambda: setattr(self.monitor, "_rule", self._rule))
        self.monitor._rule = types.SimpleNamespace(add=lambda ip, lvl, now: "3 HIGH flows in 60s")

    def _run_high(self):
        with patch.object(self.monitor, "redirect_ip", return_value=True) as redirect, \
             patch.object(self.monitor, "send_alert_email") as email, \
             patch.object(self.monitor, "mark_redirected") as mark, \
             patch.object(self.monitor, "log_alert") as log_alert, \
             patch.object(self.monitor, "is_redirected", return_value=False), \
             patch.object(self.monitor, "is_whitelisted", return_value=False):
            self.monitor._act_on("9.9.9.9", {"risk_level": "high", "explanation": ["x"]}, None, 1)
            return redirect, email, mark, log_alert

    # 9. detection-only: HIGH is logged for the dashboard but NO redirect and NO email happen
    def test_detection_only_suppresses_mitigation_and_email(self):
        config.DETECTION_ONLY = True
        redirect, email, mark, log_alert = self._run_high()
        redirect.assert_not_called()
        email.assert_not_called()
        mark.assert_not_called()
        log_alert.assert_called_once()                             # still visible on the dashboard
        self.assertIn("DETECTION-ONLY", log_alert.call_args.args[2])

    # full mode (default): HIGH triggers the honeypot redirect as before
    def test_full_mode_performs_mitigation(self):
        config.DETECTION_ONLY = False
        redirect, email, mark, log_alert = self._run_high()
        redirect.assert_called_once_with("9.9.9.9")
        mark.assert_called_once()

    # 8. DB logging of the real ML prediction is preserved regardless of mode
    def test_prediction_is_logged_to_db(self):
        config.DETECTION_ONLY = True
        flow = types.SimpleNamespace(src="8.8.8.8", dport=22, proto=6,
                                     fwd_lens=[1, 2], bwd_lens=[3], packet_capture=None)
        result = {"risk_level": "low", "explanation": ["x"]}
        with patch.object(self.monitor, "compute_features", return_value={n: 0.0 for n in FEATURES}), \
             patch.object(self.monitor, "get_ml_vector", return_value=[0.0] * len(FEATURES)), \
             patch.object(self.monitor, "predict", return_value=result), \
             patch.object(self.monitor, "log_traffic", return_value=7) as log_traffic, \
             patch.object(self.monitor, "_act_on") as act:
            self.monitor._rate_flow(flow)
        log_traffic.assert_called_once()                           # prediction row still written
        self.assertIs(log_traffic.call_args.args[3], result)       # the real ML result is logged
        act.assert_called_once()                                   # routing still runs (it just does less)


if __name__ == "__main__":
    unittest.main()
