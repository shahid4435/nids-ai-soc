# Bounded v2 integration RF data/feature plan

Plan: **`peelsight-integration-rf-v2-data-feature-plan-v1`**. **PLAN ONLY — training NOT authorized; pre-training gate BLOCKED.** No qualifying v2 groups, materialized split or accepted revised feature contract exist. The [JSON companion](v2_data_feature_plan.json) records the same requirements, evidence pins and gate checklist. MUST is blocking, SHOULD requires a recorded limitation if unmet, OPTIONAL is outside the minimum stage.

## Evidence and scope

This plan responds to the [completed diagnosis](integration_rf_generalization_diagnosis.md), not a new model experiment. Confirmed observations are:

| ID | Frozen v1 evidence | Requirement it motivates |
|---|---|---|
| E1 | 83,458 selected Malicious rows have two vectors; 99.99893% of full Capture-9 Malicious rows share one vector | Independent Malicious origins and meaningful pattern support, rather than more Capture-9 rows |
| E2 | 1,397 test misses are publisher-labelled C&C; 1,395 occupy a bidirectional payload region with 1,198 Benign / zero Malicious training rows | Authoritative C&C coverage and overlapping Benign controls |
| E3 | 216 detected DDoS/scan rows and 33 Benign false positives have identical nine-feature inputs | Preserve opposing labels, audit representation ambiguity, forbid collision-based metric improvement |
| E4 | Validation contains only three C&C rows, all missed; native retention is 4.925%, with 11 unresolved checksum-flagged strong windows | Independent validation with behavioral coverage and explicit linkage-selection/quality accounting |
| E5 | Native code hash/order/units agree across all three captures; packet/record-origin audits found no demonstrated copied-origin leakage | Reuse validated semantics, distinguish feature equality from shared evidence |
| E6 | Capture-34 has been scored and investigated; retained/native coverage is 37.86% | Diagnostic-only Capture-34 and a fresh sealed final holdout |

Narrow coverage, observed distribution shift and exact feature ambiguity are established. Their separate causal effects, the best extra feature and achievable v2 accuracy are **not established**. Numerical floors below are **new proposed engineering safeguards**, not paper-derived sample sizes, statistical power guarantees or thresholds selected to improve v1 metrics. Do not silently relax them to accept available data.

The frozen v1 final result remains **218/1,615 attack recall (13.4985%)** and **33/869 Benign false positives (3.7975%)**. Its model, final prediction ledger and diagnostic Capture-34 are preserved; this plan generates no new predictions or performance claim.

## 1. MUST: data, labels and behavioral coverage

Use original authorized captures plus independently established publisher flow/session annotations. Preserve bytes, source URLs/release/license information, SHA-256, acquisition verification, original primary/detailed labels and annotation method/limitations. A source without published checksums must distinguish locally verified acquired bytes from an independently published digest. Missing label authority or provenance blocks acceptance. Filenames, ports, IPs, malware descriptions, rules, model outputs and absent alerts are never labels.

Every accepted row MUST have exactly one validated annotation association, native flow identity, normalized tuple/protocol, source timing/direction, exclusive packet membership, and capture/annotation digests. Reuse strict one-to-one packet/counter/boundary checks; do not weaken tolerances, merge ambiguous publisher records or split a publisher session into differently labelled windows. Count unmatched, ambiguous, conflicting and unsupported records with reasons. Binary encoding remains explicit `Benign=0`, `Malicious=1`; publisher-documented equivalents require a source-specific mapping, preserving original strings. C&C membership comes from the publisher's documented detailed annotation, not from its port or an invented subtype.

Define the **coverage region R** using existing measurements only:

`protocol == 6 AND duration_seconds > 0 AND fwd_packets > 0 AND bwd_packets > 0 AND (fwd_payload_bytes + bwd_payload_bytes) > 0`

R is an audit predicate, **not a label or predictor**. The critical Malicious cohort is R intersected with original Malicious and publisher C&C; the critical Benign cohort is R intersected with original Benign.

### Proposed minimum acceptance floors

| Requirement, after strict linkage | Training T1+T2 total | Validation V total | New final H total |
|---|---:|---:|---:|
| Original Benign rows | 400 | 200 | 200 |
| Original Malicious rows | 400 | 200 | 200 |
| Critical C&C cohort | 200, at least 100 from each of two origins | 100 | 100 |
| Critical Benign controls | 200, at least 100 from each of two origins | 100 | 100 |
| Supported duration-omitted vectors in **each** critical cohort | 10 total, including at least 5 per qualifying origin | 5 | 5, auditor-only |

Training MUST contain **at least two independent C&C-bearing origin groups** and two independently collected Benign-bearing groups; the same mixed groups may satisfy both. Additional separate control origins are allowed within training without pooling their identities. Every vector counted toward a cohort floor needs at least **10 rows in that cohort**; the five per-origin training vectors need that support within the respective origin. Count exact vectors, duration-omitted vectors, their multiplicities, dominant-vector fractions and distinct collection episodes separately; rows/vectors are not independent attack episodes. These provisional policy floors screen out trivial concentration; they are not previously validated project methodology. No replay, duplicated row or timestamp jitter may satisfy them. They reject v1's two forward-only, payload-free Malicious patterns, but do not establish deployment adequacy.

Benign controls MUST overlap critical transport/flow characteristics, rather than consist only of UDP or one-packet traffic. On **training data only**, compute tertile cutpoints for duration, total packets and total payload from pooled R rows, ignoring labels. Collapse duplicate cutpoints without jitter. In the resulting joint cells, require at least **three cells with 10 critical C&C and 10 critical Benign rows each**. Save cutpoints/counts as audit metadata; they are not feature transforms. Failure blocks preparation instead of manufacturing controls or changing bins. Record capture contributions to each matched cell. Do not select final-test rows to match these cells.

SHOULD: use at least two independently documented C&C collection episodes with differing observed packet/payload profiles, mixed Benign/Malicious captures, multiple legitimate workloads and additional Benign capture origins. Prefer a different device/collection environment and chronological final holdout. Additional attack categories and at least 10,000 validated rows overall are desirable where available, not substitutes for critical coverage. OPTIONAL: further sites or additional final groups. No dataset or capture is claimed available/suitable by this plan.

## 2. Feature decision: retain nine first, revise only on evidence

Baseline order is **`duration_seconds, fwd_packets, bwd_packets, fwd_ip_bytes, bwd_ip_bytes, fwd_payload_bytes, bwd_payload_bytes, fwd_tcp_flag_or, bwd_tcp_flag_or`**. Reuse `native-integration-flows-v1` / `native-packet-features-v1`, source SHA-256 **`8ca4c438e5fda28488eac552fc206c652cf04516f78925ea301b01a5c16f8579`**. A new dataset/model version does not require falsely renaming an unchanged feature schema.

| Classification | Features / interpretation | Required action |
|---|---|---|
| Adequate measured primitives within declared scope | Forward/reverse packet, IP-byte and payload-byte totals | Retain formulas; adequacy here means measurement consistency, not attack discrimination |
| Semantics to revalidate on new sources | Duration and first-observed direction; TCP flag OR; IP/payload header lengths; all features at new source clock/link/transport boundaries | Packet-grounded witnesses for headers/options/padding, TCP vs UDP, retransmissions, zero duration, missing reverse packets, timestamps and 90 s active / 240 s idle windows; no session-completeness claim |
| Potential information revision | Aggregate totals omit how payload is distributed among packets; flag OR omits sequence, and a bare one-packet vector loses context | First audit development collisions; no new feature is accepted now |

The existing extractor **can support v2's unchanged nine-feature baseline without modification**. It cannot emit new packet-distribution statistics as-is. Protocol/ports remain provenance/audit metadata; IPs, ports, IDs, absolute epochs, labels, annotation fields and source identity MUST stay out of predictors. Derived ratios of identical inputs cannot resolve their label ambiguity and are not an automatic fix.

The only bounded candidate extension is **at most two fields**, `fwd_payload_packets` and `bwd_payload_packets`: integer counts of accepted original packets in each first-observed direction with decoded transport payload length greater than zero. Existing `decode` exposes payload length, but the current per-flow state does not retain these counts. This is a hypothesis to inspect **only if independent development evidence shows equal totals conceal differing payload-packet counts relevant to the critical cohorts**. It does not distinguish the known opposing one-packet/flag-2 labels, whose payload counts are both zero. If no such evidence exists, add nothing; do not progress through further feature experiments in this stage.

Before accepting either candidate, MUST record: witness flow/packet IDs and opposing labels; why baseline totals lose that information; exact formula, units, population, zero convention and bounds `0 <= payload_packets <= packets`; packet-oracle tests including payload-free SYN, singleton, options, retransmission, UDP and direction; two byte-identical extractions; unchanged baseline values/membership; source clock/checksum/truncation/exclusion effects; strict names/order/types/finite checks; offline/inference parity; new source/schema hashes and versioned derived outputs. Any segmentation change requires new linkage validation for every row. Do not edit native v1, frozen data or its contract; a needed extension is a separate implementation task/version. Freeze the smallest justified contract **before opening final-holdout features**.

## 3. Split policy and limits on influence

Minimum **four independent origin components**, provisionally **T1 + T2 → training; V → validation; H → final test**. These are slots, not selected local captures. A mixed capture may supply both classes. If separate control captures are necessary, add separate origin components to the same role; do not merge independent captures to pretend a single collection, nor split a connected episode to satisfy the count. The JSON records unfilled assignments as null.

An origin component connects copied captures, packet subsets/re-exports, overlapping sessions, known replays and repeated files from the same collection/attack episode. All related packets/sessions stay in one role. Different filenames, hashes or dates alone do not prove independence; audit actual membership and laboratory/template dependencies.

| Data | Permitted influence | Forbidden influence |
|---|---|---|
| T1/T2 | Label/quality validation, control matching, representation review and any justified feature decision; later fit only | Claiming repeated rows are independent behavior |
| V | After feature contract lock, bounded integration/model acceptance checks and diagnosis | Fitting, feature redesign or repeated search within this bounded plan; a later change requires an explicit development protocol amendment |
| Fresh H | Acquisition metadata and independent auditor's mechanical integrity/coverage/leakage checks; one final evaluation after model/configuration lock | Feature choice, matching/capping rows, parameter/threshold selection, model diagnosis before the final evaluation, refitting or acceptance-target changes |
| Capture-34 | Frozen v1 diagnostic/reference only | Any v2 fit, validation, tuning, acceptance floor measurement or final holdout role |
| Existing Capture-9/3 | Frozen historical/development reference only in this minimum v2 plan | Counting as the new C&C origins, replacing V/H, changing their frozen roles/artifacts |

Captures 8/20 have zero strong Malicious links and cannot satisfy the C&C gate. Existing annotations/metadata such as deferred Capture-48 may support future screening, not acceptance or an automatic download choice.

Reserve H by provenance and publisher metadata before model development. An auditor may report only mechanical pass/fail, declared class/cohort counts and integrity/exclusion summaries before scoring; withhold individual labelled vectors, distributions, collision witnesses and outcomes from feature/model decisions. Fix those checks in advance. Cross-role duplicate-origin concerns yield pass/fail or STOP, not feature changes using H. If the same operator cannot maintain this separation, defer H ingestion until the development contract is locked and record the exposure history. This is a workflow requirement; no access-control system is claimed implemented. A failed H check stops the release; it does not authorize shopping for a better-scoring test capture. Detailed H audits/seen-unseen strata become reportable only after the final assessment. One final capture remains a bounded laboratory test, not a multi-site estimate.

Use all accepted eligible rows from the declared core T groups if their union is **at most 100,000**, and all accepted V/H rows with original retained prevalence. No oversampling, synthetic examples or collision-based filtering. If core training exceeds that engineering budget, STOP before fitting and freeze an explicit versioned deterministic selection amendment, then recheck every coverage floor on the selected rows. The v1 Capture-9 ranking/cap is not automatically a v2 selection policy. Exact materialized counts/hashes and group assignments are mandatory before training; no within-capture random split or unlogged exclusions.

## 4. MUST: leakage, ambiguity and reproducible manifests

Require zero duplicate selected record identities, zero cross-role capture/session/packet origins and zero unexplained replay/duplicate-origin overlap. Reuse exact-byte and accepted-flow sequence audits where available; report remaining shared-lab/semantic-replay uncertainty. Compare ordered actual vectors, normalize duration zero consistently, and reuse duration-omitted diagnostics. Fingerprint matches must be confirmed with values/origin evidence.

Preserve distinct-origin equal vectors and opposing original labels. On development data, report cross-label vector groups, per-cohort denominators and `sum(min(B_g,M_g))/N` as an empirical minimum deterministic classification-error bound for those exact inputs. It is not an accuracy forecast on unseen data. All critical-cohort collisions need evidence review and a recorded feature/scope disposition; unresolved label/origin uncertainty blocks training. Irreducible representation ambiguity alone is not permission to relabel/drop rows. If it prevents the predeclared bounded capability, mark feature adequacy BLOCKED instead of asserting a fix. Freeze measurable class/C&C recall and Benign-control FPR acceptance targets **from the intended use and development data before training**, never from H. Targets are currently unset and therefore blocking; no detection threshold is tuned by this document.

Each future v2 release MUST pin original capture/annotation/provenance, label join and extraction versions, ordered schema/types/units, per-row source record/annotation/packet references, origin-component assignment/reasons, all eligible/selected/excluded counts, selection policy if needed, runtime/code hashes and parent manifests. Canonical JSONL, fixed compression metadata and stable ordering must regenerate byte-identically. No wall-clock-dependent identity. Binary labels, quality flags, detailed annotations and behavioral cohorts remain separate metadata.

## 5. Pre-training gate and acceptance checklist

This is a **specified gate, not an implemented validator**. Every MUST item needs a hash-pinned evidence file, observed value, PASS/FAIL, reviewer and exposure/scope notes. Missing/unknown evidence means **BLOCKED**, not PASS. No qualifying v2 data are accepted yet.

- [ ] **G01:** Authorized originals, independent label authority, acquisition integrity and source limitations verified.
- [ ] **G02:** Every retained row has one packet-backed annotation association and complete lineage; rejections/conflicts counted.
- [ ] **G03:** At least two qualifying training origins plus separate V/H components; Capture-34 diagnostic-only; connected origins disjoint.
- [ ] **G04:** Per-class/C&C/B-control row floors, supported exact/coarse diversity and training-only matched-cell controls pass on actual selected rows.
- [ ] **G05:** Capture quality, extraction exclusions and class-dependent linkage selection documented; uncertainties do not invalidate accepted features/labels.
- [ ] **G06:** Smallest justified feature contract locked; packet semantic tests, deterministic extraction and strict future-inference parity pass. No feature extension without its acceptance evidence.
- [ ] **G07:** Duplicate-origin/replay checks pass; development collisions retained, quantified and given an explicit feature-adequacy/scope disposition.
- [ ] **G08:** All rows accounted for, fit budget honored, exact group-separated manifests/counts/hashes and byte-identical regeneration verified.
- [ ] **G09:** H identity/exposure history sealed; auditor checks pass without leaking its feature distributions into decisions.
- [ ] **G10:** Intended-use performance targets, evaluation metrics and full fixed RF/runtime/score policy recorded before fit. Retain 100 trees, seed 42, balanced weighting, `n_jobs=-1`, other pinned defaults; `model.predict`, ties Benign; no sweeps or threshold tuning, scores uncalibrated.
- [ ] **G11:** Separate v2 paths reserved; v1, frozen sources and historical/SOC artifacts preserved; relevant tests pass.
- [ ] **G12:** Subsequent explicit training authorization recorded after G01–G11 PASS. A data-gate pass never enables operational inference.

MUST under G10's later evaluation protocol: full per-capture/per-class/C&C/control metrics, train-seen/unseen exact-vector strata, undefined denominators, natural retained prevalence and source coverage. SHOULD: multiple independent validation/final origins if practical. OPTIONAL: more sites/protocols after this bounded scope; they are not a reason for new classifiers or research sweeps.

## 6. Reuse, gaps and exact next stage

Reuse native extraction, the lossless annotation adapter, bounded linkage validators, frozen-subset/hash utilities, `_vector` collision semantics, strict `FeatureBatch` patterns, metric/diagnostic helpers and SOC regressions. `materialize_iot23_partitions.py`, `train_integration_rf.py` and `IntegrationInferenceEngine` contain v1-specific policy/count/parameter pins: **do not retarget or bypass them**. A later v2 preparation entry point must consume its own verified sources/policy and contract, reusing small helpers where safe. No such adapter or gate runner is added here.

Current local Capture-9/3/34 do not meet this plan's new-group/C&C-development requirements. No external candidate is asserted suitable. Reserve future namespaces `iot23-native-rf-dataset-v2` and `iot23-native-rf-integration-v2` only when data selection is justified; these paths/releases do not yet exist.

**Next engineering task:** metadata-first screening and small original-PCAP/annotation sample validation against G01–G05 to identify T1/T2/V and reserve fresh H; produce a row/cohort/origin inventory without training. Then audit development feature collisions, freeze the minimal contract and performance protocol, materialize v2 manifests, and run the full gate. Acquire/process large captures only in a separately scoped task after candidate feasibility is established. Do not download, extract, revise features, split data or fit models in this planning task. V1 stays **WITHHELD**; SOC PCAP ML stays **`pcap_unvalidated`**.

## Planning-stage validation

**143 existing focused tests passed:** diagnostic **9**, inference/audit **72**, native extraction/group comparison/partition materialization **62**. The diagnostic guard verifies saved results without model fitting or new predictions. Some existing inference fixtures fit tiny temporary toy forests; no project RF is trained/retrained. **115 inline JSON/source/evidence/feature/gate consistency checks passed**; no new test framework, gate runner or runtime code was introduced.

Before/after preservation checks found **zero changes to 799 pre-existing files**: **785 SHA-256 comparisons**, including v1/historical models and SOC/research sources, plus **14 frozen-source/partition/checkpoint size-and-modification-time comparisons**. Only these two new planning documents were created. No data downloads, extraction, training, threshold tuning or frozen-data modification occurred. `git diff --check` and explicit whitespace checks for both untracked documents pass. This validates the plan's consistency, not acceptance of any future dataset or revised feature.
