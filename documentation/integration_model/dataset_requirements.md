# Integration-model dataset acquisition and acceptance specification

Version: `nids-integration-dataset-requirements-v1` (2026-10-17).
Status: **acquisition specification only; training authorised: NO**. This is not a validated feature contract, dataset acceptance, model version or performance claim.

Based on [the local dataset audit](dataset_audit.md), its [machine-readable inventory](dataset_audit.json), and inspected preprocessing/inference/pipeline code. No external dataset suitability is asserted. **Must-have** means a training prerequisite; **strongly preferred** means desirable coverage whose absence limits claims; **optional** means future work, not a training dependency.

## 1. Required dataset properties

**Must-have:** authorised, locally retained original PCAP or PCAPNG files; immutable capture IDs derived from SHA-256; acquisition source, licence/permission, dataset release and checksums; independently annotated benign and attack traffic; enough independent capture/scenario groups for all three partitions. Record capture format, link type, snap length/truncation, packet loss where known, timestamp resolution/time basis and capture clock uncertainty. Unknown quality properties must remain explicitly unknown; exclude captures if those uncertainties invalidate selected features or labels. Validate PCAPNG support before choosing it; existing PCAP fixtures do not demonstrate arbitrary PCAPNG/link-type support.

**Strongly preferred:** varied non-loopback hosts, services, traffic volumes and capture periods; normal failures, retries, administration and authorised security tests distinguishable in annotations; multiple attack families; representative background traffic and deployment-like class prevalence. Clearly delimit laboratory versus real operational traffic. A laboratory dataset can support a bounded integration demonstration, not a claim of general real-network accuracy.

**Optional:** additional sites, IPv6, encrypted traffic/application coverage beyond the selected contract, and independently labelled chronological streams for future retraining validation. These are not reasons to rerun historical experiments.

## 2. Required label and provenance properties

**Must-have:** preserve original class strings and annotation files byte-for-byte, their hashes, annotation authority/method/version and scope. Map explicitly documented source labels to binary `0=benign`, `1=attack`; retain attack subtype in metadata. Unknown, ambiguous, mixed or conflicting labels are excluded from supervised fitting/evaluation and counted with reasons, never silently mapped to benign. Normal protocol failures and authorised tests need authoritative context, not automatic class assignments.

Each accepted row must link:

`feature_row_id → flow/session_id → capture_sha256 + packet membership → annotation_id + label source digest`

A row manifest must contain capture/group IDs, protocol, endpoint tuple, flow direction, start/end timestamps and time basis, packet indexes/ranges or an equivalent reproducible membership manifest, extractor-run ID, schema ID/hash, original/binary labels and label-join method/version. A tuple alone is insufficient because it can recur. Publisher flow IDs must be reconciled with the chosen segmentation. Time-window labels require explicit clock alignment, endpoint/direction and boundary rules; every accepted flow must have one defensible annotation match. Reject mixed/partial/ambiguous matches; publish join coverage and rejection counts. No filenames, ports, FTP alerts, model predictions or absence of alerts constitute independent supervision.

**Strongly preferred:** publisher packet/flow annotations plus independent activity/server logs; documented annotation limitations and manual adjudication for conflicts. Cryptographic hashes establish integrity, not truth of labels or authenticity without a trusted source.

## 3. Required PCAP → flow extraction contract

**Must-have:** select one extractor only after inspecting available labelled captures. Pin its release, source/patch hashes, dependencies, configuration and exact offline invocation. Use the same implementation/configuration for training and eventual inference. Define supported packet formats/protocols, bidirectional key/orientation, timeouts and termination, retransmission/duplicate treatment, fragmentation, truncation, packet ordering, zero-duration flows and missing reverse direction. Log rejected/unsupported packets and flows; never invent rows.

Deterministic re-extraction of a small labelled sample must reproduce feature values, membership and IDs (excluding run metadata), with declared numerical tolerances where justified. Packet-grounded tests must verify every selected feature's semantics and edge cases, including length layer, headers/options, timing units, flags, rates and statistics. Freeze the contract before dataset-wide extraction and split acceptance. If a selected feature is unreliable, exclude it explicitly in the new schema or validate a separately versioned targeted extractor correction; do not cosmetically rename or zero-fill it.

Python CICFlowMeter 0.5.0 is available but has documented first-packet duplication, CWR/URG aliasing and other semantic defects. It is **not accepted as-is** for an unspecified new schema. A smaller correctly validated native feature subset is permissible; no requirement exists to reproduce all historical 78 columns. This specification selects no extractor and repairs no historical path.

## 4. Required feature schema

**Must-have:** a separate versioned ordered feature list with unique names, count, numeric types, units, exact formula/population, direction and layer semantics, valid range, empty/singleton conventions, and missing/unsupported-value policy. Record schema and extractor hashes per row/run. Separate labels, endpoints, timestamps, capture IDs, packet references and annotation provenance from the predictor matrix. Exclude raw credentials, labels and direct label surrogates; document any service/port-derived predictor and shortcut risk. Identity metadata must not accidentally become predictors.

Validation must reject wrong names/order/count, duplicate fields, missing features, NaN/infinity, invalid types and numeric overflow. No silent zero-filling, coercion, reordering or rescaling. A documented true zero is valid; unavailable is not zero. Any later learned transformation is fit on training only and versioned. Future RF artifact must reference this new contract/dataset/split and use an explicitly separate artifact ID/path; `historical-rf-standalone-v1` and its contract remain frozen. RF scores remain uncalibrated unless separately established; this task establishes no score threshold.

## 5. Train/validation/test split policy

**Must-have:** assign whole independent capture/scenario groups before fitting. A connected grouping must keep together all files that share the same capture, re-export, packet subset, session, repeated replay or duplicated collection scenario; file boundaries alone do not establish independence. No capture/session crosses partitions. Preserve one immutable split manifest with row/capture/group hashes, assignment algorithm/version, predeclared seed, counts and original/binary class coverage. Reserve final test before model development; validation supports future model/threshold choices; test is not used to tune, select labels/features or retraining updates.

Target approximately **60/20/20 by groups**, adjusting once for documented group/class feasibility before fitting; ratios are not permission to split a capture. Both binary classes must exist in every partition. Preserve natural validation/test prevalence; any training-only sampling must be logged. If no group assignment meets prerequisites, obtain additional data rather than repeatedly searching favourable splits. Chronological separation is strongly preferred when independent groups permit it. Host/site separation is strongly preferred; document any shared infrastructure and resulting limitation.

## 6. Leakage controls

**Must-have:** hash original captures and archives; detect byte-identical copies, replays, overlapping packet/session sets and re-exported rows before splitting. Compare canonical feature fingerprints across partitions, confirm equality rather than trusting hash collisions, and inspect conflicting labels. Keep attributable duplicate-origin groups together. Quarantine cross-partition identical predictor rows that cannot be safely assigned to one group, document genuine coincidental feature equality separately, and require zero unexplained duplicate overlap. Check near duplicates/repeated scripts and capture-specific shortcuts; feature fingerprints alone cannot prove independence. Publish before/after counts, group intersections and all exclusions without editing raw inputs. Keep holdouts out of later fit/update pools.

**Strongly preferred:** review correlations with capture day, addresses, services and generator identities; hold out independently collected scenarios. No new algorithm or experimental sweep is required.

## 7. Minimum size and class coverage

No scientifically universal row count establishes adequacy. The following are **proposed engineering acquisition gates**, not paper-derived requirements or statistical guarantees:

- **Must-have:** at least three genuinely independent groups with benign coverage and three with attack coverage, allocated so each partition contains both classes (groups may contain both). All retained rows must meet provenance/semantic checks. Each evaluated subtype must have enough independent support; rare subtypes without coverage are explicitly out of scope, never duplicated to fill a partition.
- **Strongly preferred acquisition target:** at least 10,000 valid, non-duplicated flows overall and 200 of each binary class per partition, across multiple independent groups. Aim for two or more attack families and multiple benign workloads. These are planning targets, not demonstrated dataset properties or permission to claim generalisation. Report actual counts/prevalence and uncertainty; do not downsample validation/test to meet an artificial balance.
- **Optional:** larger representative collections and additional independent test sites. If practical targets cannot be met, record a narrower demonstration scope and review adequacy before any later training approval; never generate synthetic labels or duplicate minority rows to pass a gate.

## 8. Acceptance checklist before any future training

All must-have checks require recorded evidence, not documentation assertions:

1. Acquisition permission/source/release manifest and original capture/annotation hashes verified.
2. Independent label authority, binary mapping, uncertain exclusions and packet/flow joins reviewed; every retained row has complete lineage.
3. Separate extractor/feature contract pinned; packet-level semantic tests and deterministic extraction pass for all selected features.
4. Finite numeric/schema validation and capture quality checks pass; rejection counts are explicit.
5. Immutable group-separated train/validation/test manifests pass class coverage and leakage checks; final test reserved.
6. Dataset size, representativeness and unsupported classes documented; scope/limitations accepted before fitting.
7. New dataset/model namespace and output location reserved separately from historical research; baseline hashes captured. Existing SOC/inference/integration regressions pass and the historical PCAP gate remains blocked.
8. A subsequent explicit training task is authorised. Passing data checks does not itself enable operational inference; later model acceptance and a separately reviewed integration contract are required.

**Current result: NOT ACCEPTED; training NO.** No local candidate meets the combined label/extraction prerequisites. The operational status stays `pcap_unvalidated`; no new executable model contract exists.

## 9. Existing tooling to reuse

| Existing component | Reusable capability | Boundary / missing piece |
|---|---|---|
| `dataset_audit.json` / `.md` | Local inventory, counts, hashes, source-label and leakage findings | Audit snapshot, not an ingestion/acceptance validator |
| `ml/preprocessing/pcap_to_cic.py` | Existing offline extractor invocation example | Hard-coded fixture paths; no label join or reproducible dataset manifest; unsafe to treat as accepted contract |
| `audit_extractor_semantics.py`, `audit_historical_compatibility.py`, `resolve_feature_semantics.py`, `reference/` | Packet-grounded probes, pinned historical incompatibility evidence, small reference cases | Diagnostic patterns reusable; tests do not certify a future feature subset automatically |
| `convert_features_checked.py` | Explicit mapping/unit checks, invalid-row reports and source-row bookkeeping | Historical exploratory adapter only; does not restore semantics or labels; legacy `convert_features.py` zero-fill must not be reused |
| `ml/preprocessing/zeek_to_csv.py` | Existing typed-log export context | Copies fields; lacks pinned original generation/label manifests; no validated integration extractor |
| `ml/inference/predict.py`, `compatibility.py`, tests | Strict validation patterns, structured score/provenance and fail-closed PCAP gate | Engine is pinned to historical model/data; not a generic new-model loader or permission to bypass gate |
| `ml/pipeline/schema.py`, `store.py`, `offline.py` | Stable capture/packet/session references, SHA-256, immutable raw copy and checked reload | FTP evidence scope; rule facts are not ML labels; storage hashes are not source authentication |
| `ml/incidents/`, `ml/integration/` and tests | Evidence-chain verification and SOC regression protection | No dataset label authority; keep working functionality unchanged |
| Historical grouped/leakage/acceptance scripts | Inspectable grouping/holdout design examples | Exact-feature groups are weaker than capture isolation; do not import/run training scripts or change frozen research |

Still missing: new dataset-specific acquisition manifest validation, label-to-flow join, selected extractor contract/semantic fixtures, row lineage export and group split/leakage acceptance checks. Specify and implement these narrowly **after acquisition metadata is known**, before fitting; this task adds none of that runtime tooling.

## 10. External acquisition required

Obtain authorised independently labelled original captures, publisher annotation methodology/mapping files, acquisition hashes/release metadata, sufficient independent benign/attack collection groups and packet quality/clock documentation. A matching original benchmark packet/label chain could be evaluated as a new versioned dataset, but is absent locally and does not establish the historical extractor's identity. Obtain/pin any required extractor source/dependencies only after selecting and testing the new native contract. No downloads or external suitability claims are made here.

## 11. Recommended candidate characteristics and next action

Prioritise a modest, documented collection with accessible original packets, explicit per-flow/session ground truth, normal background plus attack activity, multiple independent capture groups and a licence permitting local academic processing. Prefer reliable label joins and reproducible native features over a very large CSV-only benchmark or an attack-only PCAP. Public/laboratory traffic may be useful within a declared scope; neither its name nor publication guarantees suitability.

Next action: obtain a candidate's capture/annotation manifests and a small authorised labelled sample; review its label joins, group independence and packet quality against this checklist. Then define and validate the smallest native feature contract and dataset acceptance tooling. **Do not train, enable PCAP ML, start live detection, or revise historical research in this task.**

## Verification of this documentation-only stage

Existing regressions passed: inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12** (total **264**, no skips reported); synthetic session controls **17/17** and existing capture replay **7/7**. Before/after SHA-256 checks verified all **685 pre-existing project files unchanged**, including historical model, datasets, contracts, experiments, results and the prior audit. Only this specification was added. `git diff --check` passed. No model was trained, no labels were created, and no PCAP ML or live detection was enabled.
