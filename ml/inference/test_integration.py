"""Separate native-model contract tests using a tiny temporary fitted fixture."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

from ml.inference.integration import IntegrationInferenceEngine
from ml.inference.predict import FeatureBatch, FeatureContractError, sha256
from ml.preprocessing import deterministic_flows as native


class IntegrationInferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name)
        cls.features = pd.DataFrame(
            [[0.0, 1, 0, 40, 0, 0, 0, 2, 0],
             [0.2, 2, 1, 120, 80, 40, 20, 18, 16]], columns=list(native.FEATURES))
        model = RandomForestClassifier(n_estimators=100, random_state=42,
                                       class_weight="balanced", n_jobs=-1)
        with joblib.parallel_backend("sequential"):
            model.fit(pd.concat([cls.features] * 8, ignore_index=True), [0, 1] * 8)
        joblib.dump(model, cls.directory / "model.joblib")
        cls.contract = dict(artifact_version="temporary-native-test-v1",
            model_sha256=sha256(cls.directory / "model.joblib"), schema_version=native.SCHEMA,
            semantics_profile=native.VERSION, feature_names=list(native.FEATURES),
            feature_units=dict(native.FEATURES), classes=[0, 1],
            model_parameters=model.get_params(deep=False),
            extractor_source_sha256=sha256(native.__file__),
            runtime=dict(scikit_learn=sklearn.__version__))
        (cls.directory / "contract.json").write_text(json.dumps(cls.contract), encoding="utf-8")
        cls.engine = IntegrationInferenceEngine(cls.directory)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.batch = FeatureBatch(self.features.copy(deep=True), native.SCHEMA, native.VERSION,
                                  dict(native.FEATURES), "capture:test", "a" * 64,
                                  ("capture:test#flow=1", "capture:test#flow=2"))

    def reject(self, frame, message):
        with self.assertRaisesRegex(FeatureContractError, message):
            self.engine.predict(replace(self.batch, features=frame))

    def bad_contract(self, key, value, message):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "model.joblib").write_bytes((self.directory / "model.joblib").read_bytes())
            contract = json.loads(json.dumps(self.contract))
            contract[key] = value
            (path / "contract.json").write_text(json.dumps(contract), encoding="utf-8")
            with self.assertRaisesRegex(FeatureContractError, message):
                IntegrationInferenceEngine(path)

    def test_reload_deterministic_predictions_scores_and_provenance(self):
        reloaded = IntegrationInferenceEngine(self.directory)
        expected = self.engine.predict(self.batch)
        self.assertEqual(expected, reloaded.predict(self.batch))
        self.assertEqual(expected, self.engine.predict(self.batch))
        self.assertEqual([r["prediction_value"] for r in expected], [0, 1])
        for row, reference in zip(expected, self.batch.evidence_references):
            self.assertFalse(row["score_is_calibrated"])
            self.assertFalse(row["operational_pcap_inference_enabled"])
            self.assertEqual(row["compatibility_status"], "native_contract_only; operational_pcap_not_connected")
            self.assertEqual(row["evidence_reference"], reference)
            self.assertEqual(row["source_sha256"], self.batch.source_sha256)
            self.assertEqual(row["model_version"], self.contract["artifact_version"])
            self.assertEqual(row["extractor_source_sha256"], sha256(native.__file__))
            self.assertTrue(0 <= row["uncalibrated_attack_score"] <= 1)
        json.dumps(expected, allow_nan=False)
        pd.testing.assert_frame_equal(self.batch.features, self.features)

    def test_prediction_backend_is_sequential_without_parameter_mutation(self):
        from joblib.parallel import get_active_backend
        original_predict = self.engine.model.predict

        def checked(frame):
            backend, _ = get_active_backend()
            self.assertEqual(type(backend).__name__, "SequentialBackend")
            self.assertEqual(backend.effective_n_jobs(-1), 1)
            return original_predict(frame)

        with patch.object(self.engine.model, "predict", side_effect=checked):
            self.engine.predict(self.batch)
        self.assertEqual(self.engine.model.n_jobs, -1)
        self.assertEqual(self.engine.model.get_params(), self.contract["model_parameters"])

    def test_wrong_order(self):
        self.reject(self.features.iloc[:, ::-1], "names/order")

    def test_wrong_names(self):
        self.reject(self.features.rename(columns={"duration_seconds": "duration"}), "names/order")

    def test_duplicate_names(self):
        frame = self.features.copy()
        frame.columns = [list(native.FEATURES)[0]] * len(native.FEATURES)
        self.reject(frame, "names/order")

    def test_missing_or_extra_dimensions(self):
        for frame in (self.features.drop(columns="fwd_packets"), self.features.assign(extra=1)):
            with self.subTest(columns=list(frame.columns)):
                self.reject(frame, "dimensionality")

    def test_unnamed_wrong_shape_and_empty(self):
        for frame in (self.features.to_numpy(), np.zeros(9), np.zeros((1, 1, 9))):
            with self.subTest(shape=frame.shape):
                self.reject(frame, "two-dimensional DataFrame")
        self.reject(self.features.iloc[:0], "Empty")

    def test_nonfinite_and_missing(self):
        for value in (np.nan, np.inf, -np.inf):
            with self.subTest(value=value):
                frame = self.features.astype(float)
                frame.iloc[0, 0] = value
                self.reject(frame, "Non-finite")
        frame = self.features.astype("Float64")
        frame.iloc[0, 0] = pd.NA
        self.reject(frame, "Non-finite")

    def test_real_numeric_types_only(self):
        for frame in (self.features.astype(str), self.features.astype(bool), self.features.astype(complex)):
            with self.subTest(dtype=str(frame.dtypes.iloc[0])):
                self.reject(frame, "real numeric")

    def test_float32_overflow(self):
        frame = self.features.astype(float)
        frame.iloc[0, 0] = np.finfo(np.float64).max
        self.reject(frame, "overflow")

    def test_negative_values(self):
        frame = self.features.astype(float)
        frame.iloc[0, 0] = -1
        self.reject(frame, "nonnegative")

    def test_fractional_counters_and_invalid_flags(self):
        for column in list(native.FEATURES)[1:]:
            with self.subTest(column=column):
                frame = self.features.astype(float)
                frame.loc[0, column] = 0.5
                self.reject(frame, "integer-valued")
        frame = self.features.copy()
        frame.loc[0, "fwd_tcp_flag_or"] = 256
        self.reject(frame, "0..255")

    def test_forward_packet_required(self):
        frame = self.features.copy()
        frame.loc[0, "fwd_packets"] = 0
        self.reject(frame, "at least one")

    def test_schema_profile_units(self):
        for changes, message in ((dict(schema_version="wrong"), "schema version"),
                                 (dict(semantics_profile="wrong"), "semantics profile"),
                                 (dict(feature_units={}), "units/semantics")):
            with self.subTest(changes=changes), self.assertRaisesRegex(FeatureContractError, message):
                self.engine.predict(replace(self.batch, **changes))

    def test_invalid_source_provenance(self):
        for changes in (dict(source_reference=""), dict(source_reference=None),
                        dict(source_sha256="a" * 63), dict(source_sha256="G" * 64),
                        dict(source_sha256=None)):
            with self.subTest(changes=changes), self.assertRaisesRegex(FeatureContractError, "provenance"):
                self.engine.predict(replace(self.batch, **changes))

    def test_evidence_references(self):
        for refs in ((), ("same", "same"), ("", "valid"), (None, "valid"), "ab"):
            with self.subTest(refs=refs), self.assertRaisesRegex(FeatureContractError, "evidence reference"):
                self.engine.predict(replace(self.batch, evidence_references=refs))

    def test_wrong_batch_type(self):
        with self.assertRaisesRegex(FeatureContractError, "FeatureBatch"):
            self.engine.predict(self.features)

    def test_invalid_input_never_predicts(self):
        with patch.object(self.engine.model, "predict") as predict:
            with self.assertRaises(FeatureContractError):
                self.engine.predict(replace(self.batch, schema_version="wrong"))
            predict.assert_not_called()

    def test_model_digest_checked_before_deserialization(self):
        with patch("ml.inference.integration.joblib.load") as load:
            self.bad_contract("model_sha256", "0" * 64, "Model digest")
            load.assert_not_called()

    def test_missing_and_malformed_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(FeatureContractError, "unavailable or invalid"):
                IntegrationInferenceEngine(directory)
            (Path(directory) / "contract.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(FeatureContractError, "Incomplete"):
                IntegrationInferenceEngine(directory)
            (Path(directory) / "contract.json").write_text("[", encoding="utf-8")
            with self.assertRaisesRegex(FeatureContractError, "unavailable or invalid"):
                IntegrationInferenceEngine(directory)

    def test_contract_native_order_semantics_and_extractor_digest(self):
        for key, value in (("feature_names", list(reversed(list(native.FEATURES)))),
                           ("feature_units", {}), ("schema_version", "historical-78"),
                           ("semantics_profile", "other"), ("extractor_source_sha256", "0" * 64)):
            with self.subTest(key=key):
                self.bad_contract(key, value, "Native extractor/schema")

    def test_contract_runtime_and_classes(self):
        self.bad_contract("runtime", {}, "runtime differs")
        self.bad_contract("runtime", dict(scikit_learn="0.0"), "runtime differs")
        self.bad_contract("classes", [False, True], "binary classes")
        self.bad_contract("classes", [1, 0], "binary classes")

    def test_approved_configuration_required(self):
        for key, value in (("n_estimators", 10), ("random_state", 0),
                           ("class_weight", None), ("n_jobs", 1)):
            with self.subTest(key=key):
                params = dict(self.contract["model_parameters"], **{key: value})
                self.bad_contract("model_parameters", params, "approved configuration")

    def test_complete_parameters_checked(self):
        params = dict(self.contract["model_parameters"], max_depth=2)
        self.bad_contract("model_parameters", params, "complete recorded configuration")

    def test_model_metadata_checked(self):
        for name, value in (("n_features_in_", 8),
                            ("feature_names_in_", np.array(list(reversed(list(native.FEATURES))))),
                            ("classes_", np.array([1, 2])), ("class_weight", None)):
            with self.subTest(name=name), patch.object(self.engine.model, name, value):
                with self.assertRaises(FeatureContractError):
                    self.engine._validate_model()
        with patch.object(self.engine, "model", object()):
            with self.assertRaisesRegex(FeatureContractError, "RandomForestClassifier"):
                self.engine._validate_model()


if __name__ == "__main__":
    unittest.main()
