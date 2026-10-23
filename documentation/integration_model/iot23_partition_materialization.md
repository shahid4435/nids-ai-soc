# IoT-23 integration RF partitions — P0 #4

**P0 #5 update:** These immutable partitions now back the [separate trained native integration RF](integration_rf_training.md). The P0 #4 results below remain the data-preparation record. Historical RF/operational PCAP inference remains `pcap_unvalidated`.

Policy: `peelsight-integration-rf-strategy-v1` · implementation/release: `iot23-approved-partitions-v1`.

**Status: READY FOR RF TRAINING.** The exact approved partitions passed source integrity, selection, provenance, numeric/schema, leakage and byte-identical regeneration checks. **No model was trained.**

## Approved assignment and artifacts

No split redesign. The [approved strategy](train_validation_test_strategy.md) and its [JSON](train_validation_test_strategy.json) remain the policy source. Artifacts are under:

`data/external/iot23/partitions/iot23-native-rf-split-v1/`

| Artifact | Source | Verified rows | Benign | Malicious |
|---|---|---:|---:|---:|
| `training.jsonl.gz` | `iot23-capture9-strong-v1` | 100,000 | 16,542 | 83,458 |
| `validation.jsonl.gz` | `iot23-capture3-strong-v1` | 4,125 | 2,898 | 1,227 |
| `test.jsonl.gz` | `iot23-capture34-strong-v1` | 2,484 | 869 | 1,615 |
| `training_not_selected.jsonl.gz` | Capture-9, training-only eligible source | 6,271,824 | 0 | 6,271,824 |

`manifest.json` pins the policy file/canonical policy hash, selector source hash, frozen release manifests/record files, consumed PCAP/annotation/provenance/native evidence, exact counts, contract, selected-row collisions and output digests. `verification.json` is published only after independent rank/provenance/numeric verification and regeneration reproduce all five canonical artifacts byte-for-byte. It is the completion/readiness record.

The complete source-validated identity/selection index is retained under `data/external/iot23/partitions/iot23-native-rf-split-v1-checkpoint/` as `source-index.sqlite` plus a hash-pinned `checkpoint.json`. This reusable intermediate preserves completed work rather than repeating millions of frozen-record parses after the interruption. It is accepted only alongside the successful original build and matching frozen-source fingerprints; an incomplete index cannot establish readiness.

The original frozen releases, their labels and their null partition fields remain unchanged. Their historical single-source `training_ready=false` fields are not rewritten; this new derived release records the combined partition readiness separately. Raw/derived data remain excluded by the existing Git data policy.

## Selection, representation and provenance

All Capture-9 Benign rows are included. For each eligible Malicious row the selector hashes exactly `ml.pipeline.schema.encode({policy_version, record_id, seed:42, source_manifest_id})`, without a newline. It keeps the first 83,458 by ascending `(SHA-256 hex, native_flow_id, official_flow_id, record_id)`. A bounded max-heap is checked against an independent complete SQLite `ORDER BY` over all eligible source rows. No features or holdout outcomes influence selection. Every unselected row is recorded with reason `training_budget_not_selected`, its immutable identities, original label, rank and frozen-record reference. No holdout row is discarded.

Partition rows use `nids-integration-partition-row-v1`. Each selected row preserves its role, capture ID, parent subset ID/version, immutable native/official/record identities, original primary/detailed labels, annotation reference, original packet ranges, timing and network context. `source_record` includes its **one-based uncompressed frozen JSONL line** and exact original line SHA-256. The parent manifest pins the complete original record file, PCAP and annotation bytes. Capture-9/3 already embed native features; Capture-34's frozen rows reference a separately pinned native-flow file, resolved without new extraction.

Trace:

`partition row → frozen subset ID + record ID/line/hash → official annotation SHA/data-row/UID + native flow/packet ranges → original PCAP SHA`

Only the nine ordered native features are predictors. `feature_values` arrays follow `manifest.feature_contract.feature_order`; the schema, units/semantics, segmentation and extractor version/code hash are preserved. IPs, ports, protocol, timestamps, IDs and annotation fields remain metadata. There is no label inference, binary remapping, model loading, fitting, imputation or silent zero-fill.

## Integrity and collision policy

The builder verifies frozen manifest content identities and all consumed file fingerprints before processing and rehashes consumed sources after processing. SQLite enforces unique source record/native identities globally and unique official UIDs/data-row references within each capture. All source rows and class/detail counts must match their frozen manifests. Materialized row counts and original class counts must match the approved policy exactly. A failure publishes no completion manifest/READY record; no repair or substitute sampling is attempted.

Every selected row passes existing `_check_flow` validation: native identity/schema, timing/duration, finite nonnegative real numeric values, integer counters/flags, flag ranges, packet lineage and packet counts. Additional checks reject values overflowing the RF's float32 input. Exact nine-feature order, dimensions, semantics, extractor version/hash and segmentation must agree with the approved native contract. Named JSON feature mappings are unordered; the emitted model array is explicitly ordered by the pinned contract, never by dictionary iteration from source JSON.

The audit reuses `_vector` from the existing validated-group comparison tool. It reports actual selected-training exact and duration-omitted overlap, within-partition repeated/mixed-label vectors, holdout train-seen/train-unseen label counts, and final-test patterns also present in validation. Distinct-origin equal feature vectors and their original labels are retained. No majority voting, collision-based filtering, invented similarity threshold or favourable holdout subset is used. Existing full-source packet-origin audits are fingerprint-verified; expensive raw-packet/extraction/linkage audits are not repeated.

## Reproduction and verification

From the repository root, using an unused output directory:

```bash
venv/bin/python -B -m ml.preprocessing.materialize_iot23_partitions build \
  --output data/external/iot23/partitions/iot23-native-rf-split-v1

venv/bin/python -B -m ml.preprocessing.verify_iot23_partition_checkpoint verify \
  --output data/external/iot23/partitions/iot23-native-rf-split-v1 \
  --checkpoint data/external/iot23/partitions/iot23-native-rf-split-v1-checkpoint
```

The first command refuses existing output and never writes within a frozen release. During this resumed run, a read-only SQLite backup captures the existing index only after all three source roles have committed and their source/selection class counts match the frozen/approved counts. This adds no writes to the running materializer or its sources. The checkpoint hash, policy fingerprint, source subset IDs and original selector-code hash are sealed in `checkpoint.json`. A successful original build, including its before/after frozen-source hashes, is required before checkpoint verification starts.

The second command rehashes the frozen sources and checkpoint, checks SQLite integrity and complete source/selection counts, recalculates every eligible Malicious-row SHA-256 rank, checks the complete SQL ranking, and validates every selected payload's identity, original label, annotation/packet provenance, timing and finite typed nine-feature array. It regenerates the three partitions, complete exclusion ledger and canonical manifest in a temporary sibling directory and compares all five artifacts by SHA-256 and byte length. Source/checkpoint hashes are checked again before publishing `verification.json` with `dataset_status=READY`. Thus the completed source scan is reused, not restarted. No cached label becomes a new label authority: provenance remains the original pinned frozen rows/official annotations verified by the successful first build.

Both commands refuse existing completion records. Gzip uses level 1, an empty filename and `mtime=0`; canonical JSONL rows have LF endings and approved identity order. Python/zlib runtime is pinned. There are no dates or checkout-specific absolute paths in generated artifact identity.

Verification combines the source-backed completed build with a separately sealed intermediate and independent rank/output checks; it is not merely an output checksum comparison. The existing `materialize_iot23_partitions verify` full frozen-source rebuild remains available for a fresh release without a reusable checkpoint, but was deliberately not launched for this interrupted run. Source or implementation changes require explicit version review rather than overwriting artifacts.

## Limitations and training boundary

- Capture-3 retains only 4.925020% of native flows, with strong class-selection bias and 11 strong checksum-flagged windows. All 4,125 approved rows are retained; checksum cause remains unresolved and no repair/filter is applied.
- Capture-34 covers 37.860082% of native flows and was previously investigated. It is a prospectively reserved pre-fit holdout, not a blind dataset.
- Shared laboratory dependencies, repeated scanning patterns, cross-label feature collisions and incomplete semantic-replay assessment remain. Distinct captures are not IID sites or millions of independent attack instances. Validation predates training; this is not a fully chronological deployment experiment.
- Sampling changes Capture-9's fitting prior. Future scores remain uncalibrated; no performance or real-network generalization claim is established here.

READY means only that these exact bounded laboratory partitions pass data preparation checks. RF fitting requires a separate task and separate artifact namespace. Operational/historical PCAP RF remains **`pcap_unvalidated`**. No historical research dataset, model, threshold, experiment/result, or SOC workflow is modified.

## Execution results

**485 Python tests passed:** preprocessing **221**, inference/audit **47**, SOC integration **19**, incident/SOC **167**, pipeline **19**, FTP **12**. The **33 new tests** comprise 23 materialization and 10 checkpoint-verification tests, including ranking/ties, complete accounting, provenance, duplicates/leakage, feature failures, byte-identical regeneration and tampering. Completed unaffected regression results were reused; only preprocessing was rerun after adding checkpoint verification. Existing Python 3.14 SQLite ResourceWarnings in pinned upstream freezer fixtures remain; no tests failed.

The interrupted original process was retained through completion. No Capture-9 source extraction/linkage or completed frozen-record parsing was restarted. Its complete source-validation SQLite stage was captured with a read-only backup, fingerprinted and checked against the successful build and immutable source releases. The independent verifier recalculated **6,355,282** Malicious-row SHA-256 ranks, validated **106,609** selected payloads, and regenerated **all five canonical artifacts byte-identically**. All **6,271,824** budget exclusions remain accounted for.

Integrity results: exact partition/class counts; **zero duplicate/cross-partition record/native identities**, **zero source-capture intersections**; unchanged original labels; complete frozen-record/annotation/packet/capture lineage; strict nine-feature schema, finite numeric values and float32 range; matching source/checkpoint hashes before and after verification. All three frozen sources and historical ML/SOC files remain unchanged. The source index is a reusable derived checkpoint, not a new label authority.

Selected-population feature collisions are retained and reported under the approved policy:

| Pair | Shared exact vectors | Left / right affected rows | Cross-label vector pairs |
|---|---:|---:|---:|
| training / validation | 1 | 51 / 11 | 0 |
| training / test | 6 | 83844 / 830 | 1 |
| validation / test | 2 | 779 / 559 | 0 |

Full exact/coarse overlap, repeated/mixed-label vectors and train-seen/train-unseen class counts are in the [machine-readable execution report](iot23_partition_materialization.json) and dataset manifest. These are predictor-pattern collisions from evidenced distinct origins, not confirmed copied captures; no collision-driven sample removal or label voting occurred.

Before/after SHA-256 preservation checks cover **762 pre-existing files**, with only the two explicit documentation status notes permitted to change. `git diff --check` and explicit whitespace checks for all new/untracked implementation, test and report files pass. The approved strategy JSON remains an immutable design snapshot because its exact SHA-256 is pinned by this release; current execution readiness is recorded here and in `verification.json`.

**Next stage:** a separately requested integration RF training/evaluation task using these exact artifacts. Dataset readiness does not enable operational inference: PCAP RF remains **`pcap_unvalidated`**. Capture-3 selection/checksum limits, Capture-34 prior investigation, shared-laboratory dependencies and pattern collisions remain explicit.
