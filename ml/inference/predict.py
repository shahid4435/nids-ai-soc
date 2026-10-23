"""Strict benchmark-schema inference. Current Python CICFlowMeter is blocked.

Run from the repository root: python -m ml.inference.predict --limit 5
Only load trusted, local joblib artifacts. No training or artifact writes occur.
"""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from pandas.api.types import is_bool_dtype, is_numeric_dtype, is_complex_dtype
from sklearn.ensemble import RandomForestClassifier


ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = Path(__file__).with_name("historical_rf_contract.json")


class FeatureContractError(ValueError):
    """Inputs, artifact identity, or provenance violate the contract."""


class CompatibilityError(FeatureContractError):
    """A source's extraction semantics have not been validated for this model."""


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class FeatureBatch:
    features: pd.DataFrame
    schema_version: str
    semantics_profile: str
    feature_units: dict
    source_reference: str
    source_sha256: str
    evidence_references: tuple[str, ...]


class InferenceEngine:
    """Pinned historical artifact; provenance declarations alone do not prove parity.

    Use load_benchmark_batch for file-verified benchmark inputs. Arbitrary PCAP
    features are intentionally unsupported, even after successful conversion.
    """

    def __init__(self, model_path=None):
        self.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
        path = Path(model_path) if model_path is not None else ROOT / self.contract["model_path"]
        if sha256(path) != self.contract["model_sha256"]:
            raise FeatureContractError("Model digest differs from the pinned artifact")
        self.model = joblib.load(path)
        self._validate_model()

    def _validate_model(self):
        c, model = self.contract, self.model
        if not isinstance(model, RandomForestClassifier):
            raise FeatureContractError("Expected a RandomForestClassifier")
        if (list(getattr(model, "feature_names_in_", [])) != c["feature_names"]
                or model.n_features_in_ != len(c["feature_names"])):
            raise FeatureContractError("Model feature names/order/dimensionality differ")
        if list(model.classes_) != c["classes"]:
            raise FeatureContractError("Expected binary classes [0, 1]")
        for name, value in c["model_parameters"].items():
            if getattr(model, name) != value:
                raise FeatureContractError(f"Model parameter differs: {name}")

    def validate(self, batch):
        c = self.contract
        if batch.semantics_profile != c["semantics_profile"]:
            from .compatibility import require_pcap_inference_allowed
            require_pcap_inference_allowed()
        if batch.schema_version != c["schema_version"]:
            raise FeatureContractError("Incorrect schema version")
        if batch.feature_units != c["feature_units"]:
            raise FeatureContractError("Incorrect units/native-semantics declaration")
        if not batch.source_reference or batch.source_sha256 != c["source_sha256"]:
            raise FeatureContractError("Expected provenance from the pinned historical dataset")
        frame = batch.features
        if not isinstance(frame, pd.DataFrame) or frame.ndim != 2:
            raise FeatureContractError("Features must be a named two-dimensional DataFrame")
        if frame.empty:
            raise FeatureContractError("Empty feature batches are not supported")
        if frame.shape[1] != len(c["feature_names"]):
            raise FeatureContractError("Incorrect feature dimensionality; missing/extra features")
        if frame.columns.duplicated().any() or list(frame.columns) != c["feature_names"]:
            raise FeatureContractError("Feature names/order differ; no automatic reordering")
        if any(not is_numeric_dtype(dtype) or is_bool_dtype(dtype) or is_complex_dtype(dtype)
               for dtype in frame.dtypes):
            raise FeatureContractError("Features must be real numeric values; no coercion/filling")
        values = frame.to_numpy(dtype=np.float64, na_value=np.nan)
        if not np.isfinite(values).all():
            raise FeatureContractError("Non-finite or missing feature values")
        if (np.abs(values) > np.finfo(np.float32).max).any():
            raise FeatureContractError("Feature values overflow the model's float32 input")
        refs = batch.evidence_references
        if (len(refs) != len(frame) or any(not isinstance(r, str) or not r.strip() for r in refs)
                or len(set(refs)) != len(refs)):
            raise FeatureContractError("Each row needs a unique, nonempty evidence reference")

    def predict(self, batch):
        self.validate(batch)
        predictions = self.model.predict(batch.features)
        attack_index = list(self.model.classes_).index(1)
        scores = self.model.predict_proba(batch.features)[:, attack_index]
        return [dict(
            prediction="ATTACK" if label == 1 else "BENIGN",
            prediction_value=int(label), uncalibrated_attack_score=float(score),
            score_is_calibrated=False,
            model_version=self.contract["artifact_version"],
            model_sha256=self.contract["model_sha256"],
            schema_version=batch.schema_version, semantics_profile=batch.semantics_profile,
            compatibility_status="benchmark_schema_only; pcap_unvalidated",
            source_reference=batch.source_reference, source_sha256=batch.source_sha256,
            evidence_reference=reference,
        ) for label, score, reference in zip(predictions, scores, batch.evidence_references)]

    def load_benchmark_batch(self, path=None, limit=5):
        """Read original CSV rows; verify file identity, never infer PCAP provenance.

        References use one-based data-row positions (header excluded). Reading the
        native CSV does not reproduce a held-out evaluation or certify its extractor.
        """
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise FeatureContractError("limit must be a positive integer")
        c = self.contract
        path = Path(path) if path is not None else ROOT / c["source_path"]
        if sha256(path) != c["source_sha256"]:
            raise CompatibilityError("Input is not the pinned benchmark CSV; PCAP adapters are unvalidated")
        frame = pd.read_csv(path, nrows=limit)
        if list(frame.columns) != c["feature_names"] + ["Label"]:
            raise FeatureContractError("Benchmark CSV header differs from the contract")
        batch = FeatureBatch(
            features=frame.drop(columns="Label"), schema_version=c["schema_version"],
            semantics_profile=c["semantics_profile"], feature_units=dict(c["feature_units"]),
            source_reference=str(path.resolve()), source_sha256=c["source_sha256"],
            evidence_references=tuple(f"{path.resolve()}#data-row={i}" for i in range(1, len(frame) + 1)),
        )
        self.validate(batch)
        return batch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Pinned benchmark CSV only; converted PCAP CSVs are rejected")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    try:
        engine = InferenceEngine()
        results = engine.predict(engine.load_benchmark_batch(args.input, args.limit))
    except (FeatureContractError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(results, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
