"""Contract failures and real artifact integration; no fitting or result writes."""

from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from ml.inference.predict import (
    CompatibilityError, FeatureContractError, InferenceEngine, ROOT,
)


class InferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required = (ROOT / "ml/training/random_forest_model.pkl",
                    ROOT / "ml/data/processed/network_traffic.csv")
        if not all(p.is_file() for p in required):
            raise unittest.SkipTest("Local historical model and benchmark dataset are required")
        cls.engine = InferenceEngine()
        cls.original = cls.engine.load_benchmark_batch(limit=5)

    def setUp(self):
        self.batch = replace(self.original, features=self.original.features.copy(deep=True),
                             feature_units=dict(self.original.feature_units))

    def reject_features(self, features, message):
        with self.assertRaisesRegex(FeatureContractError, message):
            self.engine.predict(replace(self.batch, features=features))

    def test_existing_artifact_predictions_and_scores(self):
        result = self.engine.predict(self.batch)
        expected = self.engine.model.predict(self.batch.features)
        scores = self.engine.model.predict_proba(self.batch.features)[:, 1]
        self.assertEqual([r["prediction_value"] for r in result], [1, 0, 1, 0, 0])
        self.assertEqual([r["prediction_value"] for r in result], expected.tolist())
        np.testing.assert_array_equal([r["uncalibrated_attack_score"] for r in result], scores)
        self.assertEqual(len(result), 5)
        for row, reference in zip(result, self.batch.evidence_references):
            self.assertFalse(row["score_is_calibrated"])
            self.assertEqual(row["evidence_reference"], reference)
            for key in ("model_version", "model_sha256", "schema_version", "semantics_profile",
                        "source_reference", "source_sha256", "compatibility_status"):
                self.assertTrue(row[key])
        json.dumps(result, allow_nan=False)
        pd.testing.assert_frame_equal(self.batch.features, self.original.features)

    def test_wrong_order(self):
        self.reject_features(self.batch.features.iloc[:, ::-1], "names/order")

    def test_wrong_name(self):
        self.reject_features(self.batch.features.rename(columns={"Flow Duration": "duration"}), "names/order")

    def test_duplicate_names(self):
        frame = self.batch.features.copy()
        columns = list(frame.columns)
        columns[1] = columns[0]
        frame.columns = columns
        self.reject_features(frame, "names/order")

    def test_missing_feature(self):
        self.reject_features(self.batch.features.drop(columns="Flow Duration"), "dimensionality")

    def test_extra_feature(self):
        self.reject_features(self.batch.features.assign(extra=0), "dimensionality")

    def test_unnamed_or_wrong_rank(self):
        for frame in (self.batch.features.to_numpy(), np.zeros(78), np.zeros((1, 1, 78))):
            with self.subTest(shape=frame.shape):
                self.reject_features(frame, "two-dimensional DataFrame")

    def test_nonfinite_values(self):
        for value in (np.nan, np.inf, -np.inf):
            with self.subTest(value=value):
                frame = self.batch.features.astype(float)
                frame.iloc[0, 0] = value
                self.reject_features(frame, "Non-finite")

    def test_nullable_missing_value(self):
        frame = self.batch.features.astype("Float64")
        frame.iloc[0, 0] = pd.NA
        self.reject_features(frame, "Non-finite")

    def test_float32_overflow(self):
        frame = self.batch.features.astype(float)
        frame.iloc[0, 0] = np.finfo(np.float64).max
        self.reject_features(frame, "overflow")

    def test_no_string_boolean_complex_coercion(self):
        for frame in (self.batch.features.astype(str), self.batch.features.astype(bool),
                      self.batch.features.astype(complex)):
            with self.subTest(dtype=str(frame.dtypes.iloc[0])):
                self.reject_features(frame, "real numeric")

    def test_empty(self):
        self.reject_features(self.batch.features.iloc[:0], "Empty")

    def test_wrong_schema(self):
        with self.assertRaisesRegex(FeatureContractError, "schema version"):
            self.engine.predict(replace(self.batch, schema_version="other"))

    def test_wrong_units(self):
        self.batch.feature_units["Flow Duration"] = "seconds"
        with self.assertRaisesRegex(FeatureContractError, "units"):
            self.engine.predict(self.batch)

    def test_missing_units(self):
        self.batch.feature_units.pop("Flow Duration")
        with self.assertRaisesRegex(FeatureContractError, "units"):
            self.engine.predict(self.batch)

    def test_unvalidated_profiles(self):
        for profile in ("python-cicflowmeter-0.5.0", "converted-cicflowmeter", "unknown"):
            with self.subTest(profile=profile), self.assertRaises(CompatibilityError):
                self.engine.predict(replace(self.batch, semantics_profile=profile))

    def test_bad_source_provenance(self):
        for changes in ({"source_reference": ""}, {"source_sha256": "0" * 64}):
            with self.subTest(changes=changes), self.assertRaisesRegex(FeatureContractError, "provenance"):
                self.engine.predict(replace(self.batch, **changes))

    def test_bad_evidence_references(self):
        for refs in ((), ("same",) * 5, ("", "b", "c", "d", "e")):
            with self.subTest(refs=refs), self.assertRaisesRegex(FeatureContractError, "evidence reference"):
                self.engine.predict(replace(self.batch, evidence_references=refs))

    def test_model_digest_checked_before_deserialization(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wrong.pkl"
            path.write_bytes(b"not a pickle")
            with self.assertRaisesRegex(FeatureContractError, "Model digest"):
                InferenceEngine(path)

    def test_model_metadata_must_match(self):
        changes = (
            ("n_features_in_", 77),
            ("feature_names_in_", np.array(list(reversed(self.engine.contract["feature_names"])))),
            ("classes_", np.array([1, 2])),
            ("class_weight", "balanced"),
        )
        for name, value in changes:
            with self.subTest(name=name), patch.object(self.engine.model, name, value):
                with self.assertRaises(FeatureContractError):
                    self.engine._validate_model()

    def test_invalid_batch_never_reaches_model(self):
        with patch.object(self.engine.model, "predict") as predict:
            with self.assertRaises(CompatibilityError):
                self.engine.predict(replace(self.batch, semantics_profile="python-cicflowmeter-0.5.0"))
            predict.assert_not_called()

    def test_wrong_input_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "features.csv"
            self.batch.features.to_csv(path, index=False)
            with self.assertRaises(CompatibilityError):
                self.engine.load_benchmark_batch(path)

    def test_invalid_limit(self):
        for limit in (0, -1, True, 1.5):
            with self.subTest(limit=limit), self.assertRaises(FeatureContractError):
                self.engine.load_benchmark_batch(limit=limit)

    def test_real_converted_pcap_remains_blocked(self):
        path = ROOT / "ml/data/processed/cic_flows.csv"
        if not path.is_file():
            self.skipTest("Local extracted PCAP fixture is required")
        spec = importlib.util.spec_from_file_location(
            "checked_adapter", ROOT / "ml/preprocessing/convert_features_checked.py")
        adapter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter)
        raw = pd.read_csv(path)
        features, metadata, rejected = adapter.convert(raw, list(self.batch.features.columns))
        self.assertEqual(len(features), 30)
        self.assertEqual(len(metadata), 30)
        self.assertTrue(rejected.empty)
        # All defined time conversions and per-second rates remain explicit.
        for name, source in adapter.FEATURE_MAP:
            scale = 1_000_000 if source in adapter.TIME_SOURCES else 1
            np.testing.assert_allclose(features[name], raw[source] * scale)
        converted = replace(self.batch, features=features,
                            semantics_profile="python-cicflowmeter-0.5.0",
                            evidence_references=tuple(f"pcap-flow:{i}" for i in range(30)))
        with self.assertRaises(CompatibilityError):
            self.engine.predict(converted)


if __name__ == "__main__":
    unittest.main()
