# Native integration Random Forest — P0 #5

**Trained, validated and final-test evaluated:** `iot23-native-rf-integration-v1`.
**READY FOR PCAP INTEGRATION** means technical readiness for the next bounded native-extractor wiring/parity stage. **It is not deployment-ready:** final held-out attack recall is **13.4985%**, and recall on exact patterns absent from training is **2/1,399 (0.1430%)**. No numerical operational acceptance target was approved, and none is invented after observing results. The existing SOC/historical PCAP path remains **`pcap_unvalidated`**; this task connects no operational detection path.

The [machine-readable report](integration_rf_training.json) records complete metrics, score distributions, supplementary strata, runtime, source provenance, artifact hashes and checks. The [approved strategy](train_validation_test_strategy.md) and its immutable JSON were followed without amendment. Their original design-stage authorization flags remain unchanged; the explicit P0 #5 request authorized this execution separately.

## Exact data and configuration

The existing completed P0 #4 verification was reused. No extraction, linkage, six-million-row ranking or partition materialization was repeated. Before fitting, the loader rehashed all 24 consumed-source pins, checked the sealed partition certificate, loaded the three exact selected streams, and verified raw JSON types, identities, original labels, packet/annotation lineage, timestamps, ordered feature arrays and collisions. Original official strings remain unchanged; the derived classifier explicitly encodes `Benign=0`, `Malicious=1`.

| Role | Source | Rows | Benign | Malicious |
|---|---|---:|---:|---:|
| Training | Capture-9 | 100,000 | 16,542 | 83,458 |
| Validation | Capture-3 | 4,125 | 2,898 | 1,227 |
| Final held-out test | Capture-34 | 2,484 | 869 | 1,615 |

Partition directory: `data/external/iot23/partitions/iot23-native-rf-split-v1/`.
Partition manifest SHA-256: `cee8dcf27730203e6aa03d7fa19da0d4e4efff640ea8cd743ce0ad53521b613b`.

Exactly one production fit:

```python
RandomForestClassifier(
    n_estimators=100, random_state=42, class_weight="balanced", n_jobs=-1
)
```

Other parameters are installed scikit-learn defaults, recorded in full in `fit_lock.json`, `contract.json` and `manifest.json`: Gini criterion, `max_features="sqrt"`, bootstrap enabled, unlimited depth, leaf minimum 1, split minimum 2, no OOB scoring, pruning, monotonic constraints or warm start. Runtime: Python **3.14.7**, scikit-learn **1.9.1**, NumPy **2.5.3**, pandas **3.0.6**, joblib **1.6.0**. The fit took approximately **1.165 seconds**; this is one observed runtime, not a benchmark.

Balanced weights use only selected training counts: Benign **3.0226091161890944**, Malicious **0.5991037408037576**. No manual sample weights, new sampling, synthetic rows, scaling, imputation, feature selection or threshold optimization occurred. `model.predict` retains ordered classes `[0,1]`, ties Benign; unrounded positive score must be strictly greater than 0.5 to select Malicious. Scores are **uncalibrated RF outputs**, not deployment probabilities.

## Native feature and inference contract

Extractor **`native-integration-flows-v1`**, schema **`native-packet-features-v1`**, extractor source SHA-256 **`8ca4c438e5fda28488eac552fc206c652cf04516f78925ea301b01a5c16f8579`**.

Ordered predictors:

1. `duration_seconds`
2. `fwd_packets`
3. `bwd_packets`
4. `fwd_ip_bytes`
5. `bwd_ip_bytes`
6. `fwd_payload_bytes`
7. `bwd_payload_bytes`
8. `fwd_tcp_flag_or`
9. `bwd_tcp_flag_or`

Duration is last minus first recorded packet epoch in seconds. Directions follow the first observed packet. IP bytes include IPv4 and transport headers; payload bytes follow the pinned TCP/UDP header subtraction. Masks OR the low eight TCP flag bits; UDP masks are zero. Active bound is 90 seconds, idle bound 240 seconds; timeout/EOF windows do not establish complete sessions. Supported input remains classic PCAP Ethernet/Linux cooked, unfragmented IPv4 TCP/UDP. IPv6, fragments, unsupported encapsulations/transport and truncated packets are outside this contract. Nanosecond timestamp representation does not establish nanosecond capture-clock accuracy.

Only these nine values reach the RF. IPs, ports, protocol, absolute timestamps, IDs, publisher detailed labels and provenance are metadata, never predictors. Missing/reordered/extra features, wrong schema/units, strings, booleans, complex values, NaN/Inf, negatives, float32 overflow, fractional counters and invalid masks are rejected. No zero-fill or coercion hides incompatibilities.

[`IntegrationInferenceEngine`](../../ml/inference/integration.py) consumes the existing provenance-bearing `FeatureBatch` and returns prediction, uncalibrated score, model/hash, schema/extractor versions and source/evidence references. It checks the native code hash and trusted local model contract. In-memory declarations cannot authenticate arbitrary packet evidence; the caller must preserve verified extraction provenance. The historical `InferenceEngine`, 78-feature contract and compatibility gate are unchanged.

Prediction uses joblib's sequential backend to keep tree-score summation order deterministic; the saved estimator retains approved `n_jobs=-1`. On **256 training rows**, the in-memory and reloaded artifact matched exactly, and two independent reloads produced byte-identical labels and scores. No second production fit was used to assert fit reproducibility.

## Locked validation and final results

`fit_lock.json` was persisted before fitting. Capture-3 validation completed with the predeclared configuration. No tuning or model-selection alternative was tried. The unchanged model/configuration, validation results and artifact digests were then pinned in `final_test_lock.json`. An exclusive `final_test_started.json` marker preceded the single Capture-34 assessment. Any existing output directory, including an interrupted release, is refused; recovery requires auditing saved stages rather than automatically scoring again.

Confusion matrices use actual rows / predicted columns in **Benign, Malicious** order.

| Metric | Validation — Capture-3 | Final held-out test — Capture-34 |
|---|---:|---:|
| Confusion matrix | `[[2898,0],[459,768]]` | `[[836,33],[1397,218]]` |
| Accuracy | 88.8727% | 42.4316% |
| Attack precision | 100.0000% | 86.8526% |
| Attack recall | 62.5917% | 13.4985% |
| Attack F1 | 76.9925% | 23.3655% |
| Benign false-positive rate | 0 / 2,898 = 0% | 33 / 869 = 3.7975% |
| Predicted Benign / Malicious | 3,357 / 768 | 2,233 / 251 |

| Role / actual class | Support | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Validation Benign | 2,898 | 86.3271% | 100% | 92.6619% |
| Validation Malicious | 1,227 | 100% | 62.5917% | 76.9925% |
| Final Benign | 869 | 37.4384% | 96.2025% | 53.9007% |
| Final Malicious | 1,615 | 86.8526% | 13.4985% | 23.3655% |

Validation uncalibrated scores range **0–0.73**, mean **0.182727**, median **0**. Final scores range **0–1**, mean **0.101433**, median **0**. Exact histograms/quantiles and class-conditioned distributions are retained in the JSON metrics; a high score is not calibrated confidence or proof of maliciousness.

## Collisions and supplementary strata

There are **zero duplicate/cross-partition record/native identities** and **zero source-capture intersections**. Source hashes and original labels match frozen releases. The selected-population collision audit was reproduced exactly without filtering or relabelling:

| Pair | Shared exact vectors | Affected rows, left / right | Cross-label vector pairs |
|---|---:|---:|---:|
| Training / validation | 1 | 51 / 11 | 0 |
| Training / final test | 6 | 83,844 / 830 | 1 |
| Validation / final test | 2 | 779 / 559 | 0 |

Distinct packet origins with equal nine-feature values remain in their approved roles. There is also one mixed-label exact vector within the test population. Equality uses actual ordered values, with duration normalized to float, no rounding/tolerance. Duration-omitted diagnostics and multiplicities remain in the dataset/fit manifests. All headline metrics retain the full holdouts.

| Supplementary stratum | Rows (Benign / Malicious) | Attack recall | Benign FPR |
|---|---:|---:|---:|
| Validation train-seen | 11 (11 / 0) | Undefined | 0% |
| Validation train-unseen | 4,114 (2,887 / 1,227) | 768 / 1,227 = 62.5917% | 0% |
| Final train-seen | 830 (614 / 216) | 216 / 216 = 100% | 33 / 614 = 5.3746% |
| Final train-unseen | 1,654 (255 / 1,399) | 2 / 1,399 = 0.1430% | 0% |

The final test has **559** rows (557 Benign / 2 Malicious) whose exact patterns also occur in validation, flagged separately in JSON. They remain in the full final test. Undefined ratios are JSON `null`, with denominators retained. These pattern strata are diagnostics, not new independent capture tests. Strong separation in observed pattern performance is evidence of weak transfer; it is not grounds to remove difficult rows, alter thresholds, refit or claim unknown-attack detection.

## Artifacts, provenance and reproducibility

Release directory: **`ml/models/iot23-native-rf-integration-v1/`**.

- `model.joblib`: 52,115 bytes; SHA-256 `085514c8555f27619bf4a6cb5f51523c654c4122f5a16a111e8075bb87bf39a3`.
- `contract.json`: separate native model identity, full RF parameters, runtime, units/order, segmentation, extractor hash and fit-lock pin.
- `fit_lock.json`: exact partition hashes/identities/counts, original source contract, policy, labels, code hashes and Git commit/dirty-worktree context.
- `validation_metrics.json`, `final_test_metrics.json`: complete retained-population and supplementary metrics.
- `validation_predictions.jsonl.gz`, `test_predictions.jsonl.gz`: original labels and immutable source-record/annotation/native/capture references with saved predictions/scores.
- `final_test_lock.json`, `final_test_started.json`: pre-score lock and exclusive assessment marker.
- `manifest.json`: all artifact hashes, source-release provenance, fitted status and limitations. Content ID: `model-release:sha256:bb41bb8e67a80ef83bfb394c985c4094444fc20fe532d1e029f19b45a9f2be87`.

Trace: **prediction → partition/source-record ID/line/hash → native flow and official annotation/data row → pinned frozen subset and original PCAP/annotation SHA-256**. Partition artifacts preserve packet ranges, source timing and endpoints. No original annotation, frozen subset, research model, dataset, threshold or historical result was modified. Existing Git policy excludes `*.joblib` and raw data; nothing was committed.

The executed fitting entry point was `venv/bin/python -B -m ml.training.train_integration_rf`. **Do not rerun fitting or rescore the final holdout to reproduce metrics.** From the repository root:

```bash
venv/bin/python -B -m ml.training.verify_integration_rf
venv/bin/python -B -m unittest ml.training.test_train_integration_rf ml.training.test_integration_metrics
venv/bin/python -B -m unittest discover -s ml/inference -p 'test_*.py'
```

The verifier checks all release artifact hashes, reloads the contract/model, checks partition pins and prediction-to-source identities, and recalculates both metric reports from saved ledgers. Both reports reproduced byte-identically with **zero new fits and zero final-test predictions**. Focused tests use tiny isolated fixtures; they never fit or score the production holdouts.

## Limits and historical separation

- Capture-3 retains **4.925020%** of native windows, with class-dependent selection: official Malicious prevalence 97.0942% falls to 29.7455% in retained rows. **11 strong windows** have unresolved transport-checksum diagnostics; no checksum repair or sample exclusion occurred.
- Capture-34 retains **37.860082%** of native flows. It was investigated before this strategy; this is a prospectively reserved pre-fit holdout, not a blind dataset. It is now exposed to this release's final evaluation and must not become a tuning set.
- One shared-laboratory capture per role does not establish IID sites/devices or millions of independent attacks. Packet-origin checks do not exhaustively establish semantic independence. Validation predates training; the split is not fully chronological. No IID bootstrap confidence intervals are asserted.
- Training retains one Malicious detailed-label category (`PartOfAHorizontalPortScan`); the test contains different detailed-label composition, mostly `C&C`. This contextual difference and feature collisions limit interpretation; the experiment does not isolate their causal contribution to errors.
- Capture-9 downsampling changes Malicious prevalence from 99.740388% to 83.458%; balanced weighting further changes the fitting prior. Holdouts retain their approved prevalence. No score calibration or operational prevalence estimate exists.
- The historical **78-feature CICIDS RF** and adaptive/grouped/retention experiments have different datasets/features/evaluation populations. Their metrics are neither replaced nor reproduced by this **nine-feature IoT-23 RF**. The balanced configuration is reused from the later research script; the original saved historical RF is unweighted. No direct accuracy ranking between model families is defensible here.

## Checks and next stage

New implementation/tests: `ml/training/train_integration_rf.py`, `ml/training/integration_metrics.py`, `ml/training/verify_integration_rf.py`, `ml/training/test_train_integration_rf.py`, `ml/training/test_integration_metrics.py`, `ml/inference/integration.py`, `ml/inference/test_integration.py`. New reports: this file and `integration_rf_training.json`. Three existing documents received status pointers: `train_validation_test_strategy.md`, `iot23_partition_materialization.md` and `ml/inference/README.md`. The ten generated release artifacts are listed above; no other existing files were changed.

**547 unique Python tests passed**, including **50 new tests**: focused training/metrics 25, inference/audit 72, preprocessing 221, incidents 167, SOC integration 19, pipeline 19, FTP 12, application service/HTTP 8, launcher 4. **17/17** synthetic session controls and **7/7** saved capture replays passed. Three HTTP tests required an approved retry outside the sandbox because localhost binding was denied; all passed. Existing freezer-fixture SQLite ResourceWarnings did not cause failures. Unrelated historical fitting experiments and browser/UI work were not rerun.

Preservation checks cover **774 pre-existing files**: **771 unchanged**, with only three explicit documentation status pointers modified. All **24 consumed source files** and **four partition streams** were SHA-256 reverified after fitting, including frozen datasets and the exclusion ledger. Historical ML artifacts/results and SOC behavior remain unchanged. `git diff --check` and explicit whitespace checks for new/untracked files pass.

**Next:** bounded PCAP-to-native-contract parity/provenance integration using this saved artifact, with honest model-prediction evidence and capability status. Preserve the historical gate and report the observed weak generalization. Do not retune this release against Capture-34, connect live monitoring or execute responses. New model-selection research is outside this completed stage.
