# ML architecture, research evidence and operational boundary

As of **23 October 2026**, historical CICIDS2017 RF/adaptive research is preserved;
a separate native nine-feature RF v1 has been trained/evaluated and **WITHHELD**.
Operational capture/intake never loads either model. `pcap_unvalidated` remains the
SOC status. This document does not authorize new training, acquisition or fitting.

## Three separate paths

| Path | What enters → what happens → what comes out | State / status / tests |
| --- | --- | --- |
| Historical benchmark model | Processed CICIDS2017 CSV → 78-feature RF → strict benchmark predictions and uncalibrated scores | `ml/training/random_forest_model.pkl`, `ml/inference/historical_rf_contract.json`; benchmark-only; `test_predict.py` |
| Historical adaptive research | Constructed old/incoming labelled pools → fixed/adaptive policies and retention/leakage/gate experiments → saved cycle/seed aggregates | `ml/training/`, ignored `ml/results/`; completed offline research, not a deployed monitoring/retraining service |
| Separate native integration | Original PCAP + official labels → deterministic nine-feature windows + strict linkage → frozen subsets/partitions → RF v1/evaluation/diagnosis | `data/external/iot23/`, `ml/models/iot23-native-rf-integration-v1/`; technical parity validated, operational adequacy rejected; native/linkage/partition/training/diagnostic unit tests |

The operational fourth path is **PCAP → FTP evidence/rules → SOC**, not a model.
Historical thresholds or acceptance results must never be presented as PeelSight's
live-network detection performance.

The Scapy-only deployment environment is intentionally not the research
environment. No complete project-wide pinned research requirements/lock file is
present. Native v1's contract records Python 3.14.7, NumPy 2.5.3, pandas 3.0.6,
scikit-learn 1.9.1 and joblib 1.6.0; those pins describe that release, not a proven
reconstruction of every historical experiment. Preserve/reproduce the appropriate
environment explicitly rather than upgrading packages to make deserialization work.
Native extraction/training tools live in the source checkout and are not all
shipped in the runtime wheel. Do not import optional model tooling into SOC startup.

## Historical data and standalone RF

`ml/preprocessing/prepare_data.py` reads CICIDS2017 `MachineLearningCVE` CSVs from
`ml/data/raw/`, strips columns/labels, maps BENIGN to 0 and all other original labels
to 1, removes non-finite/missing/duplicate rows, samples up to 100,000 rows per class
and shuffles with seed 42 into `ml/data/processed/network_traffic.csv`.
`train_model.py` uses stratified 80/20 splitting, 100 trees, seed 42 and `n_jobs=-1`,
then saves the standalone pickle. It also contains legacy coercion/zero filling;
that is **historical training behavior, not acceptable operational preprocessing**.
Both scripts execute work at module scope: do not casually import/run them.

The saved artifact has 78 named features and classes [0,1], `class_weight=None`.
Its SHA-256 is
`0d3712afb303fdb8ae8fe8f71d0244a955b4d325518861fccd82e20879072f16`.
The repository has no exact original fit-lineage manifest. The strict contract
pins the saved model and processed CSV, supporting a benchmark-schema demonstration
only. It is different from balanced forests fitted inside adaptive experiments.
Do not attribute their measurements to this standalone artifact.

`ml/inference/predict.py` implements `FeatureBatch`/`InferenceEngine`, also used by
`ml/detection/detect.py`. It rejects names/order/count/profile/unit mismatches,
missing/non-numeric/non-finite/overflowing values, absent evidence and wrong source
pins. No automatic reordering, rescaling, coercion or zero filling. Predictions
carry artifact/schema and row provenance; the attack score is **uncalibrated**.
Joblib/pickle loading is executable deserialization: trusted pinned local models
only, never uploads or arbitrary user-selected paths.

## Adaptive, drift, sample-size and retention research

The older `adaptive_retraining.py` and related exploration lead to the corrected
`adaptive_vs_fixed_safety.py` experiment. That later pilot uses genuine Benign
background and attack-only Friday DDoS/PortScan pools, source-row-disjoint old
train/test/reference/stream partitions, six 10,000-row windows with 5–50% introduced
attacks, and a before-update incoming recall measurement. It compares a fixed
detector, periodic updates every 1/2/3 windows, and output-shift-triggered RF refits.

Signals are model-output PSI, predicted-class-share change and mean confidence
change. The corrected pilot thresholds are 0.10 / 0.10 / 0.015, requiring at least
two signals for two cycles, or immediate strong distribution/confidence changes
0.14 / 0.02. These are **frozen experimental constants**, not calibrated network
alarms. PSI alone is not proof of accuracy loss or chronological concept drift.

`stable_traffic_control.py` tests a constructed stationary control;
`multiseed_validation.py` repeats seeds 42–46; `sample_size_followup.py` compares
sample sizes on a fixed schedule and `adaptive_sample_size.py` gives each sample
size its own trigger decisions. Main saved row-split means are 28.298% incoming
recall without retraining, 96.826% every window and 92.008% adaptive at a 5% attack
sample with 1.8 mean refits. The stable control triggered 0/30 windows. These are
specific controlled experiments, not field FPR or general optimum estimates.

Training after a trigger assumes immediately available correct attack labels;
attack-only selection uses an oracle. The application does not implement this
label-feedback loop, analyst label delay, production drift monitor or online tree
updating. Scripts create fresh forests/refits, not an incremental RF algorithm.

Retention and leakage are evaluated separately: `old_attack_retention.py`,
`duplicate_leakage_audit.py`, `group_split_check.py` and `grouped_policy_validation.py`.
Exact-feature grouping removes that kind of old train/test equality, not shared
capture/session/laboratory origin. Saved grouped adaptive results show old-recall
degradation despite good incoming recall: the grouped policy README records mean
97.230% old recall versus 99.818% fixed baseline. These sensitivity results must
not replace the earlier methodology or be treated as independent captures.

`retraining_acceptance_check.py` explores a separate candidate gate: reserve 10%
of grouped training fingerprints for validation; candidate recall must be within
0.5 percentage points of both initial/current models and FPR within 0.05 points.
Old test is scored afterward, not used in simulated acceptance. Rejected fits and
acquired labels still count as cost. See `ml/results/retraining_acceptance_check/METHOD.md`,
manifest and CSVs. The retrospective reused data and repeated validation remain
limitations; this is **research-only**, not a deployed promotion gate. Its saved
five-seed summary has two attempts/two acceptances and zero rejections per seed,
with identical gated/ungated recall/FPR outcomes. It therefore does not demonstrate
a retention improvement from rejection on this experiment.

Use saved per-seed/cycle outputs and method notes as authority for each experiment.
Both `documentation/retraining_experiments.md` and the older
`documentation/experiments/retraining_experiments.md` exist; they are not equivalent
current-status documents. Do not rerun scripts merely to read them: many write
fixed historical output paths or train at import.

## Historical 78-feature PCAP incompatibility

`pcap_to_cic.py`, legacy `convert_features.py`, checked conversion, extractor
probes and pinned Java comparisons are investigation tools, not an accepted
production feature path. Numeric width/name matching does not establish semantics.
Recorded issues include Python CICFlowMeter first-packet duplication, flag/CWR
information loss, packet/header lengths, deviation statistics, active/idle/subflow
behavior and segmentation. The historical generator revision is unknown.

The Java comparison's **54/78 matches** are 13 features × six probes, **not** 54 of
all 78 distinct feature definitions. The final semantic disposition leaves all
78 historical pairings unresolved. `ml/inference/compatibility.py` binds the pinned
assessment and **unconditionally refuses** PCAP inference; unavailable/stale
assessment still blocks. See [compatibility dispositions](../compatibility/DISPOSITIONS.md).
Repairing a few columns or declaring units cannot establish the missing historical
lineage. The old Zeek-to-CSV converter is also not an operational RF path.

## Native features, labels and frozen IoT-23 sources

`ml/preprocessing/deterministic_flows.py` independently defines
`native-integration-flows-v1` / `native-packet-features-v1`, source hash
`8ca4c438e5fda28488eac552fc206c652cf04516f78925ea301b01a5c16f8579`.
It reads classic PCAP link types 1/113, unfragmented IPv4 TCP/UDP; nanosecond epochs,
original packet ordinals, fixed order and stable flow identities. Windows use first
observed direction, 90-second active / 240-second idle bounds; FIN/RST are features,
not closure. These windows are not complete Zeek/TCP sessions. Unsupported/truncated
packets are accounted for, not silently repaired. No IP/port/epoch/label predictor.

Ordered features are:

```text
duration_seconds
fwd_packets, bwd_packets
fwd_ip_bytes, bwd_ip_bytes
fwd_payload_bytes, bwd_payload_bytes
fwd_tcp_flag_or, bwd_tcp_flag_or
```

Duration is last minus first epoch in seconds; IP bytes include IPv4/transport
headers; payload excludes decoded headers; flag values are low-eight-bit OR masks,
zero for UDP. First direction is not an attacker attribution. Source manifests pin
units/order, code, capture digest, segmentation, exclusions and row/packet references.

`iot23_annotations.py` preserves mixed-delimiter publisher records losslessly,
including original bytes/line/offset/hash and label strings. `validate_iot23.py`
and its bounded-memory `validate_iot23_disk.py` implementation compare exact tuple,
orientation, start/end, directional packet/IP-byte counters and one-to-one graph
degrees, with an explicit supported single-packet/unset-duration case. Packet
membership and group audits are additional evidence, not timestamp-nearness labels.
SQLite is scratch indexing for large linkage graphs, **not the SOC database**.

Frozen subset manifests under `data/external/iot23/subsets/` contain:

| Version | Strong rows | Benign | Malicious |
| --- | ---: | ---: | ---: |
| `iot23-capture9-strong-v1` | 6,371,824 | 16,542 | 6,355,282 |
| `iot23-capture3-strong-v1` | 4,125 | 2,898 | 1,227 |
| `iot23-capture34-strong-v1` | 2,484 | 869 | 1,615 |

Approved v1 partitions at `data/external/iot23/partitions/iot23-native-rf-split-v1/`
use Capture-9's 100,000 rows (all 16,542 Benign + 83,458 deterministic SHA-256-ranked
Malicious), all Capture-3 validation and all Capture-34 test. Materialization verifies
counts, pins, identity/capture separation, schema/numeric checks and collisions.
Different-origin equal vectors are retained with their true labels; equality is
not automatically copied-origin leakage. These are frozen **v1** assignments.

Capture-3 retention is only 4.925% of native windows, scan-heavy with three C&C rows
and 11 unresolved checksum-flagged strong windows. Capture-34 retention is 37.86%,
fragment/flow-boundary exclusions affect scope, and it is now **diagnostic-only**.
Preserve those limitations instead of silently dropping questionable rows.

## Integration RF v1 and confirmed failure

`train_integration_rf.py` fitted the separate 100-tree, seed-42, balanced RF with
strict pinned inputs; no sweep/threshold tuning. Release:
`ml/models/iot23-native-rf-integration-v1/`, containing model, contract, manifest,
fit/evaluation records and saved prediction ledgers. Model SHA-256:
`085514c8555f27619bf4a6cb5f51523c654c4122f5a16a111e8075bb87bf39a3`.
`IntegrationInferenceEngine` validates this native contract independently of the
historical engine. It is a technical standalone interface, not operational activation.

The [saved diagnosis](../integration_model/integration_rf_generalization_diagnosis.md)
supersedes the earlier training report's **technical** readiness wording:

- Test attack recall **218/1,615 = 13.4985%**, Benign FPR **33/869 = 3.7975%**.
- All 1,397 misses are publisher C&C; 1,395 are bidirectional payload flows in a
  feature region represented by 1,198 Benign and zero Malicious training rows.
- Training's 83,458 Malicious rows occupy only two exact vectors; 99.99893% of the
  full Capture-9 Malicious source shares one one-packet vector.
- 216 detected DDoS/scan flows and 33 Benign false positives have identical inputs.
  This is real representation ambiguity, not permission to rewrite labels.
- Contract/extractor parity holds across captures; no demonstrated feature-order,
  NaN or model-corruption issue explains the collapse. More Capture-9 rows alone
  are not an established remedy.

`diagnose_integration_rf.py` replays **saved ledgers**, not new predictions/training.
Its tests guard `fit/predict/predict_proba` against use. Treat v1 as a frozen lab
baseline. No operational accuracy, calibration or zero-day claim is supported.

## Data readiness, v2 and the only safe activation route

The [v2 plan](../integration_model/v2_data_feature_plan.md) is a specified 12-item
gate, **not an implemented gate runner**. It requires authoritative packet-backed
labels; two independent C&C training origins plus separate validation/new final
holdout; bidirectional payload-bearing malicious and comparable Benign cohorts;
supported diversity/control floors; semantic/collision/leakage clearance; frozen
contract/manifests/performance policy; and later explicit training authorization.
Its proposed numeric floors are engineering safeguards, not paper-derived power
guarantees. No v2 dataset/model has passed the gate.

Current findings to preserve:

- UNSW-NB15 `1.pcap`: official CSV candidates/corroboration did **not** establish
  authoritative native-row membership; trusted transferred labels remain zero.
- Captures 8/20: zero strong Malicious and zero strong R-region Benign controls;
  old annotation-adapter source pins differ from the current adapter.
- Capture-42: official acquired file ends in an incomplete PCAP record; failed
  extraction is preserved, not a usable partial training source.
- Capture-48: annotation screening only; no PCAP/strong-link validation. Capture-49
  is a **provisionally reserved, unacquired HOLDOUT**, not an accepted final group.
- Latest CTU-13 Scenario-5 assessment: **DEFER**. Pinned Argus reader/CSV/alternate
  export each show **24** explicit C&C rows, below the unchanged 100/origin floor.
  The historical 206 count is only partially reconciled. Packet linkage/native
  payload/control coverage remain unverified; no Scenario-5 PCAP was acquired.
- Dataset rights/provenance are source-specific: archived IoT-23 README permission
  notices conflict with the recorded later publisher FAQ/open release policy. The
  screening report preserves that distinction; no private authorization was obtained.
  Recheck applicable source/release rights before future acquisition/distribution.

A future release must first satisfy the v2 gate, lock its smallest evidence-supported
contract and new holdout, obtain explicit training approval, fit/evaluate a **separate
RF**, and pass predeclared independent performance/Benign-control checks. Only a
later explicitly reviewed operational contract/wiring change with end-to-end
regressions could alter `pcap_unvalidated`. Passing a dataset gate, matching nine
columns, training a model or editing a status flag does not grant that permission.
Capture-34 cannot be tuned on or reused as the untouched final holdout.
