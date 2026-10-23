# Minimum inference interface

**Current separate native model:** P0 #5 adds [`IntegrationInferenceEngine`](integration.py) and the [trained nine-feature integration RF](../../documentation/integration_model/integration_rf_training.md). Use its own versioned contract; it never replaces the historical engine or bypasses the existing `pcap_unvalidated` gate. The compatibility findings and artifact inventory below describe the earlier historical-model stage.

The [semantic disposition and hard-gate stage](../../documentation/compatibility/DISPOSITIONS.md)
adds a reproducible all-feature assessment and explicit `compatibility_unvalidated`
reason. All 78 historical pairings remain unresolved; no PCAP contract is created.
Native benchmark inference and the historical artifact/contract stay unchanged.

The subsequent [78-feature compatibility resolution](../../documentation/compatibility/README.md)
confirms the current PCAP path must remain blocked, including newly demonstrated
first-packet duplication and irreversible CWR information loss. The pinned model
and inference contract are unchanged.

This module adds strict, structured inference around the existing saved Random
Forest. It does not train, promote, or modify models or research results. No SOC
modules are included.

## Compatibility decision

The only saved model found in the repository is
`ml/training/random_forest_model.pkl`, SHA-256
`0d3712afb303fdb8ae8fe8f71d0244a955b4d325518861fccd82e20879072f16`.
It has 78 named features, classes `[0, 1]`, 100 trees, random state 42, and
`class_weight=None`. These parameters and its schema agree with
`ml/training/train_model.py` and the processed benchmark CSV. There is no
historical fit manifest establishing its exact training lineage. It is not the
balanced forest used in the adaptive policy experiments; their reported metrics
must not be attributed to this artifact.

The contract pins the model and processed CSV by digest. This permits a
**benchmark-schema demonstration only**, not independent evaluation or validated
packet inference. The historical dataset extractor revision is unknown.

Python CICFlowMeter 0.5.0 is **blocked for operational inference**. The checked
adapter's 23 time-field conversions, feature order, and finite-value checks do
not resolve differences in lengths, standard deviation, flags, TCP headers,
subflows, active/idle collection, or flow segmentation. The existing pinned Java
core comparison records 54 matches and 24 mismatches across 78 comparisons
(13 features over six fixtures, not all 78 distinct features). That Java revision
is also not established as the historical dataset generator.

Evidence inspected:

- `ml/results/feature_conversion/20260923T051215_255622Z/conversion_report.json`
- `ml/results/reference_core_comparison/20260923T193347_289814Z/summary.json`
- `ml/preprocessing/audit_extractor_semantics.py` and its installed extractor
- `ml/detection/compare_ftp_ml.py` and saved comparison outputs

The repository contains labelled benchmark flow CSVs, but no suitable labelled
packet-derived feature dataset establishing this extractor/model pairing.
Controlled FTP scenarios have expected application behaviour, not independently
verified malicious/benign labels for every extracted flow. No new integration
model or labels have been created.

## Use

From the repository root, with the existing local environment and ignored
model/dataset artifacts available:

```bash
venv/bin/python -m ml.inference.predict --limit 5
venv/bin/python ml/detection/detect.py --limit 5
```

Both commands print JSON. `--input` accepts only a byte-identical copy of the
pinned processed benchmark CSV. A converted PCAP CSV, raw extractor CSV, or
modified dataset is rejected, even if column names match. File paths are resolved
relative to the module for default artifacts, rather than the current directory.
Evidence row references are one-based data rows, excluding the CSV header.

Reusable API:

```python
from ml.inference.predict import InferenceEngine

engine = InferenceEngine()
batch = engine.load_benchmark_batch(limit=5)
results = engine.predict(batch)
```

`FeatureBatch` also supports already-loaded, named features from a trusted caller
with an explicit schema, semantic profile, per-feature units, source digest, and
one unique evidence reference per row. The API checks those declarations; they
are not a mechanism for proving the origin of arbitrary in-memory data. Use the
file-verified loader for the demonstration. Do not relabel converted PCAP values
as historical CSV inputs to bypass the compatibility check.

Validation rejects wrong feature names/order/count, duplicate columns, missing
values, NaN/infinity, float32 overflow, nonnumeric/boolean/complex features,
unsupported profiles, incorrect units, and absent provenance. It never fills
zeros, reorders columns, rescales inputs, or coerces strings. Known duration/IAT/
active/idle units are microseconds and rates are per second. Remaining fields
are explicitly marked `native_training_csv`: their historical extraction
semantics are not certified. A units declaration alone cannot prove correctness.

Each result includes the binary prediction, **uncalibrated attack score**, model
version and digest, schema/profile versions, compatibility status, and source/
row evidence references. No threshold is changed and no calibration is claimed.

The old permissive `convert_features.py` and exploratory PCAP comparison scripts
remain historical diagnostics; they are not called by this interface and must
not be used as a validated operational inference path. `detect.py` now delegates
to this strict interface and no longer coerces/fills invalid values.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/inference -p 'test_*.py' -v
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/detection -p 'test_*.py' -v
```

Integration tests use the existing model, first five original CSV rows, and
30-flow extracted PCAP fixture, without fitting. They explicitly skip if their
ignored local artifacts are missing. The PCAP fixture passes the existing
adapter's numeric checks but is rejected by the inference compatibility gate.

The existing synthetic session controls and seven saved capture scenarios can
be replayed with `ftp_rule_validation.py` and `validate_ftp_attempts.py`, using
`--output` under a temporary directory to preserve historical results. No new
traffic capture or benchmark sweep is required. Current extractor diagnostics
still show five passing checks and three semantic mismatches; successful
diagnostic execution is not compatibility certification.

Verification on the supplied local artifacts: 24 inference tests passed with no
skips, 12 existing FTP unit tests passed, 17/17 synthetic session controls passed,
and 7/7 saved capture scenarios passed replay. Fresh extraction of
`data/pcap/bruteforce.pcap` produced 30 numeric-valid flows and zero rejected rows;
the inference gate correctly blocked them before scoring. Diagnostic/replay
outputs were confined to temporary directories. The current extractor audit
returned five matches and three mismatches (CWR counting, URG/CWR aliasing, idle
gap recording). The saved Java comparison was inspected, not rerun: its temporary
Java checkout and dependency JAR are no longer present.

A before/after SHA-256 inventory verified that 612 pre-existing ML files,
including training sources, datasets, model and results, were unchanged. The
only modified pre-existing ML file is the detection entry point. Existing user
changes elsewhere in the working tree were preserved.

## Remaining boundary

The protective interface is implemented; trustworthy PCAP ML inference remains
blocked by missing extraction equivalence or a suitable independently labelled
dataset produced by a shared, pinned extractor. Recover a reproducible compatible
extraction path, or obtain suitable labelled captures and create a separately
versioned Random Forest artifact/contract. Preserve all historical artifacts and
reported results. This prerequisite comes before claiming an end-to-end PCAP ML
detector. No broader ML research is required by this change.
