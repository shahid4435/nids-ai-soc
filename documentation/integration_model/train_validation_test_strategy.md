# Integration Random Forest: capture-separated evaluation strategy

**P0 #5 execution update:** The separately authorized [native RF training and locked final evaluation](integration_rf_training.md) are complete. The approved policy, source releases and strategy JSON remain unchanged; original design-stage statements below describe their historical scope.

**P0 #4 execution update:** The [exact approved partitions are materialized and verified](iot23_partition_materialization.md), including deterministic ranking, complete provenance and byte-identical regeneration. **Dataset READY FOR RF TRAINING; no model trained.** This document and its immutable JSON preserve the approved design; current execution results are in the linked report. No split policy changed.

2026-10-19 · `peelsight-integration-rf-strategy-v1`

**Recommended: Capture-9 training / Capture-3 validation / Capture-34 final test.** Fit a future, separately versioned Random Forest on **100,000** Capture-9 rows: all **16,542 Benign** plus **83,458 Malicious**, selected deterministically without replacement. Use all **4,125** Capture-3 and **2,484** Capture-34 strong rows for their respective holdouts.

**Design only. No rows have been selected, partition manifests created, or model trained.** The [JSON companion](train_validation_test_strategy.json) pins the actual releases and evidence and records this proposed policy. Frozen releases retain `partition=null` and `training_ready=false`. Operational PCAP RF stays **`pcap_unvalidated`**. This document does not enable inference or change historical research, labels, or SOC behavior.

## Evidence and available populations

Only frozen, packet-verified, strong one-to-one publisher associations are eligible. Unknown, ambiguous, non-strong and conflicting associations remain excluded exactly as recorded in the releases. Labels remain original `Benign` / `Malicious`; a future derived training matrix may explicitly map these to `0` / `1`, retaining the original strings and provenance. Detailed publisher labels are context, never the source of a new binary label.

| Source release under `data/external/iot23/subsets/` | Strong rows | Benign | Malicious | Strong/native coverage | Recorded capture period |
|---|---:|---:|---:|---:|---|
| `iot23-capture9-strong-v1` | 6,371,824 | 16,542 | 6,355,282 | 99.920682% of 6,376,882 | July 25–26, 2018 |
| `iot23-capture3-strong-v1` | 4,125 | 2,898 | 1,227 | 4.925020% of 83,756 | May 19–21, 2018 |
| `iot23-capture34-strong-v1` | 2,484 | 869 | 1,615 | 37.860082% of 6,561 | December 21–22, 2018 |

Counts and class strings come from each frozen `manifest.json`, not scenario names. The companion pins manifest file SHA-256, content-derived manifest ID, record-file SHA-256, PCAP/annotation SHA-256, extractor contract, linkage version and validation evidence. Per-record identities, annotation bytes/references, exact timing and packet ranges are in the pinned record files. No expensive extraction or linkage was rerun for this design.

Publisher detailed-label context differs substantially: Capture-9's retained Malicious rows are all `PartOfAHorizontalPortScan`; Capture-3 retains 1,205 of that string, 19 `Attack` and 3 `C&C`; Capture-34 retains 1,399 `C&C`, 113 `DDoS` and 103 `PartOfAHorizontalPortScan`. These are original annotation counts, not newly inferred behavior. Training does not cover every detailed category in the test; no unknown-attack or zero-day capability follows from this setup.

Source evidence: [Capture-9 validation](iot23_capture9_validation.md), [Capture-9 freeze](iot23_capture9_frozen_subset.md), [Capture-3 validation](iot23_capture3_validation.md), [Capture-34 subset/provenance](iot23_subset_and_groups.md), plus the saved pairwise comparison files pinned in JSON. Capture-3/9 acquisition hashes identify authenticated official-source bytes; they are not independently published PCAP checksums.

## Assignment alternatives and decision

All valid alternatives below keep whole capture groups separate. Their class counts are the source counts above; no random within-capture split can create an independent validation group. The original approximately 60/20/20-by-groups acquisition target yields **one group per partition** here; equal row proportions are neither possible nor required. Shared-laboratory and feature-collision risks apply to every arrangement.

| Rank | Training / validation / final test | Size and class consequences | Decision |
|---|---|---|---|
| **1** | **9 / 3 / 34** | Largest available benign training pool; cap fit at 100,000. Complete validation: 2,898 B / 1,227 M. Complete test: 869 B / 1,615 M. | **Recommended.** Capture-34 has stronger linkage coverage and broader retained attack context than Capture-3. Validation is enough for bounded integration checks, not broad threshold optimization. |
| 2 | 3 / 9 / 34 | Training only 4,125 rows (2,898 B / 1,227 M); validation 6,371,824 rows, overwhelmingly one annotated scan category. | Defensible fully chronological May → July → December alternative. The small, strongly selected population and checksum uncertainty affect fitting rather than only validation; large repetitive validation adds cost without independent scenarios. |
| 3 | 9 / 34 / 3 | Same proposed training cap; stronger 2,484-row validation; final test only Capture-3's selected 4,125 rows. | Defensible but weaker final population. Report final metrics solely as performance on the 4.925%-coverage retained subset, with its shifted class mix and checksum flags; never as full Capture-3 accuracy. Test predates training. |
| 4 | 34+9 development with whole-group two-fold validation / 3 final test | Combined development pool 6,374,308 (17,411 B / 6,356,897 M). Alternate 9-fit/34-validation and 34-fit/9-validation, then refit combined development before testing 3. | Valid alternative if separately predeclared, with a per-fold sampling policy. Requires extra fits and leaves the weakest retained final population. Unnecessary for this minimum integration stage. |
| Rejected as incomplete | 34+9 training / **no validation** / 3 test | Same combined training pool; no independent validation capture remains. | Not a three-way design. Random rows from 34/9 cannot repair this. Whole-group validation as in rank 4 would be a different, explicit design. |

Capture-9 is selected for its **16,542 retained benign examples**, strong correspondence coverage and independent collection period, not because millions of rows imply diversity. Its repeated malicious patterns and extreme class ratio make unbounded fitting unattractive. Capture-34 is the strongest available final retained population, although it remains one laboratory scenario with only 37.86% native coverage.

**The final test is a prospectively locked, pre-fit holdout, not an untouched blind dataset.** Capture-34 has already been investigated extensively; its labels, overlaps and provenance informed this strategy. Capture-3/9 have also been audited. No new integration model outcomes informed the choice. Lock this policy before fitting; do not try different assignments after seeing results. Validation predates training, so the recommended design is **not fully chronological**. The final test does occur after training.

## Exact proposed row-selection policy

Policy identity: `peelsight-integration-rf-strategy-v1`; seed **42**. This section specifies future implementation, not an executed selector.

1. Verify the three immutable source releases and their pinned hashes. Assign the **entire Capture-9 group to training**, Capture-3 to validation and Capture-34 to test. Unselected Capture-9 rows stay in the training-only source pool; they never become an independent holdout.
2. Retain every Capture-9 row whose **original** label is exactly `Benign`: **16,542**. Eligible Malicious rows must have original label exactly `Malicious`: **6,355,282**. Unknown strings or broken membership/provenance fail the build rather than defaulting to benign.
3. For each eligible Malicious row, compute SHA-256 over canonical UTF-8 JSON with precisely these fields:

   ```json
   {"policy_version":"peelsight-integration-rf-strategy-v1","record_id":"<immutable subset row ID>","seed":42,"source_manifest_id":"subset:sha256:149aca17fa4af35a9f21a10d4fccdd8e84363cd7b9745034257111bca712e3d2"}
   ```

   Use existing `ml.pipeline.schema.encode`: sorted keys, separators `(',', ':')`, ASCII escaping, finite JSON, **no trailing newline in the hash input**. Rank ascending by `(lowercase_sha256_hex, native_flow_id, official_flow_id, record_id)` using ordinary string ordering. Select the first **83,458**, without replacement. Do not use Python's randomized `hash()`, input order, chunk order, timestamps, model outcomes or holdout feature values to select rows.
4. Proposed fit population is exactly **100,000 = 16,542 B + 83,458 M**. Exactly **6,271,824** eligible Malicious source rows are **not selected for this fit**, with reason `training_budget_not_selected`. No row is deleted from the release or relabelled. Do not refill from a holdout if any input check fails.
5. Validation keeps **all 4,125 = 2,898 B + 1,227 M**. Test keeps **all 2,484 = 869 B + 1,615 M**. Neither is balanced, downsampled, filtered for model performance, or substituted with a feature-disjoint subset.
6. A later preparation task must emit a **new versioned derived selection manifest**, recording selected and unselected Capture-9 identities/reasons, all holdout identities, parent manifest/record hashes, policy version/hash, seed, counts and group assignments. Preserve native IDs, official UID/source digest/data row, original label, packet/capture lineage and feature reference. Sort each emitted role/disposition stream by `(native_flow_id, official_flow_id, record_id)` and use `encode(row) + b'\n'`; no wall-clock/path-dependent content. Pin compression/runtime if compressed. Require byte-identical repeat generation and reject overwrite. No such manifest is created in this task.

The cap reuses the historical **100,000 total initial fitting-row budget** as a computational bound, not an empirically optimal sample size. Keeping all scarce Benign rows is a declared integration adaptation: naive proportional sampling would retain only about 260 Benign rows. It is not claimed to reproduce the historical row sampler. Hash selection preserves provenance and capture independence but does not remove repeated patterns or guarantee representative subtypes. Changing the cap/seed/policy later requires a versioned pre-fit amendment, not a favourable-result search.

## RF and class-balance policy

Inspected historical sources, **read without importing or executing them**:

- [`train_model.py`](../../ml/training/train_model.py): original standalone RF uses 100 trees, seed 42, `n_jobs=-1`, no class weighting; its random stratified row split is not reused as capture independence.
- [`adaptive_vs_fixed_safety.py`](../../ml/training/adaptive_vs_fixed_safety.py): later research uses 100 trees, seed 42, `n_jobs=-1`, `class_weight='balanced'`, and a 100,000-row initial fitting pool. Reuse these bounded choices for the separate integration model.
- [`old_attack_retention.py`](../../ml/training/old_attack_retention.py), [`sample_size_followup.py`](../../ml/training/sample_size_followup.py) and adaptive/grouped follow-ups remain historical experiments. Oracle-known attack update fractions are not general dataset-balancing rules.

Proposed future classifier: **`RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1, class_weight='balanced')`**, otherwise installed scikit-learn defaults pinned in the future model manifest. Weighting is computed **only from the selected training labels**: `n_samples / (2 * class_count)`, giving each class equal aggregate weight. No extra manual sample weighting, synthetic data, oversampling, new classifier, seed sweep or sampling/threshold sweep.

The original Capture-9 source is **99.740388% Malicious**; the selected fit is **83.458% Malicious**. Both downsampling and weighting alter the fitting prior. Retain original holdout prevalence and report class denominators. The RF attack score is **uncalibrated**, not a calibrated deployment probability.

Keep historical `model.predict` semantics: ordered binary classes `[0,1]`, largest score wins, ties resolve to `0=Benign`. For the unrounded RF positive-class output this means attack score **strictly greater than 0.5**; use `model.predict`, not a rounded display score comparison. No threshold optimization is planned. PSI `0.10`, confidence-drift `0.015` and exploratory retention-gate tolerances are not attack-score cutoffs. Capture-3 can reveal integration failures and limited class performance; it does not justify deployment-wide cost/threshold tuning. No numerical operational acceptance target is invented here.

## Leakage and collision policy

The [dataset requirements](dataset_requirements.md#6-leakage-controls) demand zero **unexplained duplicate-origin overlap**, with unresolved cross-partition predictor duplicates quarantined and genuine coincidental equality documented separately. Apply that distinction to the actual packet evidence; do not silently waive the requirement or equate every low-dimensional collision with a replay.

Saved full-source comparisons:

| Pair | Shared exact nine-feature vectors | Affected retained rows, in pair order | Counter/flag vectors with duration omitted | Actual identical original packet bytes |
|---|---:|---:|---:|---:|
| 9 / 34 | 6 | 6,355,601 / 830 | 9 (6,355,728 / 1,050 rows) | 0 |
| 3 / 34 | 2 | 779 / 559 | 6 (1,819 / 634 rows) | 0 |
| 3 / 9 | 1 | 11 / 51 | 5 (987 / 158 rows) | 0 |

Capture hashes differ and original capture epochs do not overlap for every pair. Capture-9/34 additionally have zero identical accepted whole-flow packet sequences ignoring time; that specific whole-flow/semantic replay analysis was **not performed** for Capture-3 pairs. Shared laboratory generators/templates remain a dependency despite zero exact packet identity. The nine-feature 9/34 overlap includes a **cross-label collision**; 3/34 and 3/9 exact-vector overlaps have same-label pairs. Vector counts are not counts of independent attack episodes. Full-source overlap counts above are **not** post-cap train/test overlap counts.

| Situation | Required treatment |
|---|---|
| Repeated record ID/native origin, copied capture/subset, re-exported flow, verified shared packet/session origin or replay | True duplicate-origin risk. Fail any cross-partition assignment; keep connected origins together. Duplicate identities within a materialized role fail rather than silently deduplicating. If grouping leaves fewer than three usable source groups, stop and obtain an independent group. Never move individual rows to manufacture independence. |
| Identical predictor values from evidenced distinct origins | Preserve original rows and labels in their capture roles, including within-training duplicates subject to the fixed sampler. Nine-feature equality is a representation collision, not proof of copied evidence. Report multiplicity, label pairs and overlap strata; do not blanket-delete nearly all Capture-9 or rebalance heldouts. |
| Equal predictors with different authoritative labels | Preserve both labels and provenance; explicitly report representational ambiguity. Never consensus-vote, infer a corrected label or silently exclude the harder class. |
| Unexplained origin overlap, integrity failure or specific unresolved replay evidence | Block preparation; investigate/quarantine affected derived references with explicit IDs/reasons and before/after counts. Frozen inputs remain untouched. Do not silently revise the promised fit/holdout counts or proceed by filling the gap. |
| Near duplicates, similar counters, repeated scan templates | Diagnose using existing duration-omitted counter/flag equality and provenance context. No arbitrary distance/rounding threshold, clustering or label-dependent removal. No exhaustive semantic-independence claim. |

Reuse [`compare_iot23_validated_groups.py`](../../ml/preprocessing/compare_iot23_validated_groups.py): exact ordered feature values, numeric duration normalized to float (`0` equals `0.0`), other features exact; no tolerance or rounding. Hashes may index candidates but actual values/bytes must confirm equality. Coarse equality omits duration only and is explicitly a diagnostic.

Historical [`duplicate_leakage_audit.py`](../../ml/training/duplicate_leakage_audit.py), [`group_split_check.py`](../../ml/training/group_split_check.py) and [`grouped_policy_validation.py`](../../ml/training/grouped_policy_validation.py) grouped exact **78-feature** fingerprints, not original capture identities. Saved old test/train overlap averaged **6.834%**; grouped sensitivity removed that overlap, with old recall **99.818% versus 99.854%** and introduced-attack recall still approximately **28.30%**. These are frozen sensitivity findings, not performance predictions for this nine-feature dataset or causal proof about duplicates. The saved seed-44 diagnostic also contains mixed source labels within an identical feature group; preserve them. No historical fitting scripts are executed for this design.

Before future fitting, recompute/report exact and coarse pattern overlap **against the actual selected training IDs**. Do not select rows based on holdout similarity. Primary validation/test metrics cover their complete retained populations. Additionally report train-seen versus train-unseen exact-vector strata, per-class denominators and cross-label collisions; flag final-test patterns already seen in validation separately. Empty or single-class strata have undefined class metrics, not fabricated zeros. Supplementary feature-disjoint metrics must never replace headline full-holdout metrics or be called an independent new capture test.

## Capture-3 and evaluation limits

Capture-3 is best used here as **bounded validation**. Its 4,125 strong links are defensible associations, not representative coverage: only **4.925020%** of native flows survive, retaining **63.8889% of official Benign** versus **0.80954% of official Malicious** records. Source annotation Malicious prevalence falls from **97.0942% to 29.7455%** in the retained rows. This is linkage-selection bias, not intentional balancing.

Exactly **11 strong windows** have invalid transport-checksum diagnostics (12 native windows overall). Cause remains unresolved; do not assert offload, repair checksums, silently exclude those rows or infer invalid labels. Existing exact packet/counter/timing correspondence remains the association criterion. Preserve/report the diagnostic; any later evidence invalidating a correspondence requires an explicit release/strategy review before fitting. Validation findings apply only to these retained observed windows.

The three groups exceed the preferred 200-retained-rows-per-class planning target and support a **bounded laboratory integration evaluation**. They are three distinct capture origins, not proof of IID/statistical independence, independent physical devices/sites, independent millions of attacks, representative real-network prevalence, calibration or broad attack-family generalization. Same-laboratory services, generators and feature shortcuts remain. There is one capture per role, so between-capture uncertainty cannot be estimated from row-level resampling. Do not publish IID confidence intervals or deployment-accuracy claims from these counts.

Predeclare confusion matrix, attack recall, benign false-positive rate, class precision/recall/F1 and denominators for each complete holdout; accuracy alone is misleading. Report retained/native coverage and subtype counts as context, plus exact-pattern overlap strata. RF scores remain uncalibrated. No classifier performance metric or attack score has been produced by this task.

After the configuration is locked and validation is complete, score Capture-34 once for the reported final evaluation. Do not tune on that result or reuse it as an adaptive update pool. If further development responds to final-test results, disclose it and obtain a new untouched holdout for a fresh final claim. Refit on validation/test or a new dataset release requires a new model lineage; it cannot inherit this heldout-performance claim. Historical retraining, sample-size, retention and acceptance-gate results remain frozen; no new retraining experiment is required by this stage.

## Immediate pre-training gates and next action

1. Verify source manifest identities and all consumed record/native/annotation/PCAP hashes against the pins, without repeating already verified expensive extraction/linkage. Retain permission/acquisition, timestamp and checksum limitations. Reuse existing strict validators and frozen-source proofs.
2. Materialize the exact **new derived** selection/partition manifests above, outside frozen directories. Verify unique native/source identities, original labels, complete provenance, disjoint capture-origin groups, exact 100,000 / 4,125 / 2,484 counts and byte-identical repeated selection. Implement focused selector tests in that preparation task, not an untested ad hoc fitting script.
3. Build matrices only from pinned native rows/references. Pin identical nine-feature order/units/semantics, extractor version/code hash and segmentation. Reject missing/reordered/extra/non-finite predictors; no silent zero-fill. Feature names/order are in JSON. IPs, ports, protocol, UIDs, capture/row IDs, timestamps, labels and provenance are **metadata, not predictors** for this contract. No normalization/scaler is needed for this RF; any future fitted transform must see training only.
4. Complete selected-training exact/coarse overlap and collision-label summaries; resolve specific duplicate-origin suspicions using actual evidence, preserving full holdouts. Publish expected selection bias, class-prior changes and unknown semantic-replay limitations. This is a distinct-origin laboratory scope, not a relaxation into an unqualified real-network claim.
5. Lock policy, feature/schema hash, runtime/scikit-learn version, model parameters, binary mapping, fixed prediction rule and evaluation plan before fitting. Reserve a separate integration artifact namespace (proposed `iot23-native-rf-integration-v1`); never overwrite `historical-rf-standalone-v1`. No hyperparameter, seed, split, cap or threshold search.
6. Confirm relevant regression tests and historical/frozen integrity checks pass. A subsequent explicit training task is required. A fitted integration RF will still need strict model/extractor acceptance and separately reviewed inference integration; this plan never removes `pcap_unvalidated`.

**Readiness: strategy selected; training cannot start from this documentation alone.** Minimum next action is deterministic materialization/verification of the prescribed training selection and complete holdout manifests, plus the checks above. No additional large capture acquisition, new algorithm or research sweep is required solely to implement this bounded plan. Source-data adequacy for general real-network claims remains unproven.

## Validation of this documentation change

**452 Python tests passed, no skips:** preprocessing **188**, inference/audit **47**, SOC integration **19**, incident/SOC **167**, pipeline **19**, FTP **12**. The preprocessing suite includes existing group/collision/frozen-subset regression tests. Existing Python 3.14 SQLite ResourceWarnings appeared in source-pinned freezer fixtures; no failure occurred and their implementation is unchanged. No new selector or training code was introduced, so no new unit tests were needed. Historical training scripts can fit at import; they were inspected as text and excluded from discovery. Application/browser checks were not rerun because this is documentation only.

**86 strategy consistency checks passed:** frozen content-derived manifest IDs and record digests match the before-task snapshot; exact counts, selection arithmetic, feature order, evidence pins and all three pairwise summaries match existing artifacts. Before/after SHA-256 comparison of **760 pre-existing files** confirms only the intentional status link changed; models, historical datasets/experiments/results, all three frozen releases and SOC source remain unchanged. `git diff --check` and explicit whitespace checks for the new/untracked documentation pass. Exact commands/results and preservation scope are in the JSON companion.
