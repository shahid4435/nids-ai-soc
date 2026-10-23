"""Strict inference for the separate native-feature integration Random Forest.

Only load trusted local model directories: joblib deserialization executes code.
The contract checks extraction declarations, not the authenticity of an arbitrary
in-memory batch. This interface does not enable the SOC's PCAP inference path or
change the historical model's compatibility gate.
"""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from pandas.api.types import is_bool_dtype, is_complex_dtype, is_numeric_dtype
import sklearn
from sklearn.ensemble import RandomForestClassifier

from ml.inference.predict import FeatureBatch, FeatureContractError, sha256
from ml.preprocessing import deterministic_flows as native


def _digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(character in "0123456789abcdef" for character in value))


class IntegrationInferenceEngine:
    """Pinned native contract; no reordering, filling, coercion or calibration."""

    def __init__(self, model_directory):
        directory = Path(model_directory)
        try:
            self.contract = json.loads((directory / "contract.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FeatureContractError("Integration contract is unavailable or invalid") from exc
        self._validate_contract()
        model_path = directory / "model.joblib"
        if sha256(model_path) != self.contract["model_sha256"]:
            raise FeatureContractError("Model digest differs from the integration contract")
        self.model = joblib.load(model_path)
        self._validate_model()

    def _validate_contract(self):
        c = self.contract
        required = {"artifact_version", "model_sha256", "schema_version", "semantics_profile",
                    "feature_names", "feature_units", "classes", "model_parameters",
                    "extractor_source_sha256", "runtime"}
        if not isinstance(c, dict) or not required.issubset(c):
            raise FeatureContractError("Incomplete integration model contract")
        if (not isinstance(c["artifact_version"], str) or not c["artifact_version"].strip()
                or not _digest(c["model_sha256"])):
            raise FeatureContractError("Invalid integration artifact identity/digest")
        if (c["schema_version"] != native.SCHEMA or c["semantics_profile"] != native.VERSION
                or c["feature_names"] != list(native.FEATURES)
                or c["feature_units"] != native.FEATURES
                or c["extractor_source_sha256"] != sha256(native.__file__)):
            raise FeatureContractError("Native extractor/schema/names/order/units contract differs")
        if (c["classes"] != [0, 1] or any(type(value) is not int for value in c["classes"])):
            raise FeatureContractError("Expected binary classes [0, 1]")
        if (not isinstance(c["runtime"], dict)
                or c["runtime"].get("scikit_learn") != sklearn.__version__):
            raise FeatureContractError("scikit-learn runtime differs from the saved artifact")
        parameters = c["model_parameters"]
        fixed = dict(n_estimators=100, random_state=42, class_weight="balanced", n_jobs=-1)
        if not isinstance(parameters, dict) or any(parameters.get(k) != v for k, v in fixed.items()):
            raise FeatureContractError("Integration RF configuration differs from the approved configuration")

    def _validate_model(self):
        c, model = self.contract, self.model
        if not isinstance(model, RandomForestClassifier):
            raise FeatureContractError("Expected a RandomForestClassifier")
        if (list(getattr(model, "feature_names_in_", [])) != c["feature_names"]
                or getattr(model, "n_features_in_", None) != len(c["feature_names"])):
            raise FeatureContractError("Model feature names/order/dimensionality differ")
        classes = getattr(model, "classes_", np.array([]))
        if (list(classes) != c["classes"] or not np.issubdtype(classes.dtype, np.integer)):
            raise FeatureContractError("Expected binary classes [0, 1]")
        if model.get_params(deep=False) != c["model_parameters"]:
            raise FeatureContractError("Model parameters differ from the complete recorded configuration")

    def validate(self, batch):
        if not isinstance(batch, FeatureBatch):
            raise FeatureContractError("Expected a provenance-bearing FeatureBatch")
        if batch.schema_version != self.contract["schema_version"]:
            raise FeatureContractError("Incorrect schema version")
        if batch.semantics_profile != self.contract["semantics_profile"]:
            raise FeatureContractError("Incorrect native semantics profile")
        if batch.feature_units != self.contract["feature_units"]:
            raise FeatureContractError("Incorrect feature units/semantics")
        if (not isinstance(batch.source_reference, str) or not batch.source_reference.strip()
                or not _digest(batch.source_sha256)):
            raise FeatureContractError("Missing or invalid source provenance")
        frame = batch.features
        if not isinstance(frame, pd.DataFrame) or frame.ndim != 2:
            raise FeatureContractError("Features must be a named two-dimensional DataFrame")
        if frame.empty:
            raise FeatureContractError("Empty feature batches are not supported")
        if frame.shape[1] != len(native.FEATURES):
            raise FeatureContractError("Incorrect feature dimensionality; missing/extra features")
        if frame.columns.duplicated().any() or list(frame.columns) != list(native.FEATURES):
            raise FeatureContractError("Feature names/order differ; no automatic reordering")
        if any(not is_numeric_dtype(dtype) or is_bool_dtype(dtype) or is_complex_dtype(dtype)
               for dtype in frame.dtypes):
            raise FeatureContractError("Features must be real numeric values; no coercion/filling")
        values = frame.to_numpy(dtype=np.float64, na_value=np.nan)
        if not np.isfinite(values).all():
            raise FeatureContractError("Non-finite or missing feature values")
        if (np.abs(values) > np.finfo(np.float32).max).any():
            raise FeatureContractError("Feature values overflow the model's float32 input")
        if (values < 0).any():
            raise FeatureContractError("Native feature values must be nonnegative")
        if (values[:, 1:] != np.floor(values[:, 1:])).any():
            raise FeatureContractError("Packet counters/bytes/flag masks must be integer-valued")
        if (values[:, 7:] > 255).any():
            raise FeatureContractError("TCP flag masks must be within 0..255")
        if (values[:, 1] < 1).any():
            raise FeatureContractError("First-observed forward packet count must be at least one")
        refs = batch.evidence_references
        if (not isinstance(refs, (tuple, list)) or len(refs) != len(frame)
                or any(not isinstance(ref, str) or not ref.strip() for ref in refs)
                or len(set(refs)) != len(refs)):
            raise FeatureContractError("Each row needs a unique, nonempty evidence reference")

    def predict(self, batch):
        self.validate(batch)
        # SequentialBackend overrides effective prediction parallelism even though
        # the saved estimator retains its approved n_jobs=-1. Fixed tree reduction
        # order prevents thread-scheduling differences in uncalibrated score bits.
        with joblib.parallel_backend("sequential"):
            predictions = self.model.predict(batch.features)
            scores = self.model.predict_proba(batch.features)[:, list(self.model.classes_).index(1)]
        return [dict(
            prediction="ATTACK" if label == 1 else "BENIGN", prediction_value=int(label),
            uncalibrated_attack_score=float(score), score_is_calibrated=False,
            model_version=self.contract["artifact_version"],
            model_sha256=self.contract["model_sha256"], schema_version=batch.schema_version,
            semantics_profile=batch.semantics_profile, extractor_version=native.VERSION,
            extractor_source_sha256=self.contract["extractor_source_sha256"],
            compatibility_status="native_contract_only; operational_pcap_not_connected",
            operational_pcap_inference_enabled=False,
            source_reference=batch.source_reference, source_sha256=batch.source_sha256,
            evidence_reference=reference,
        ) for label, score, reference in zip(predictions, scores, batch.evidence_references)]
