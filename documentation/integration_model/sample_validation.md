# Small capture sample validation

Version: `nids-integration-sample-validation-v1`, 2026-10-17.

**Decision: FAIL — no independently labelled PCAP/annotation sample is present. Integration-model training cannot begin.** This is a failure of dataset readiness, not of the existing FTP evidence pipeline. No newly supplied capture was found relative to the [dataset audit](dataset_audit.md). The [requirements](dataset_requirements.md) remain unmet; no external acquisition or model training was performed.

## Scope and inventory

Inspected current repository capture files, annotation/label/manifest candidates, dataset audit JSON, control generation code and summaries, existing packet/evidence schema and storage, extraction/compatibility diagnostics, strict inference and SOC integration tests. Excluded `.git`, `venv`, caches and external temporary demonstrations. All existing captures were read again rather than relying on prior packet counts. Detailed per-file hashes, timestamps, metadata, control-manifest matches and session references are in [sample_validation.json](sample_validation.json).

| Available set | Captures / packets | Actual annotations and assessment |
|---|---:|---|
| `data/pcap/bruteforce.pcap` | 1 / 606 | FTP packet/session observations; no independent malicious/benign annotations. FAIL for supervised preparation. |
| `ml/results/localhost_ftp/` | 13 / 1,792 | Four collection runs, seven scripted authentication scenario types; expected rule/application outcomes, not attack ground truth. FAIL for supervised preparation; retain as engineering controls. |
| `ml/results/reference_core_comparison/20260923T193347_289814Z/` | 6 / 15 | Constructed packet/feature counterexamples, no attack labels. FAIL for supervised preparation; retain as semantic fixtures. |
| Eight raw CICIDS2017-derived CSVs | No corresponding original captures | Dataset-supplied flow labels exist, but no local original-packet/annotation join. Not a supplied labelled capture sample. |

No PCAPNG sample is present. The ZIP repeats benchmark CSVs, not additional labelled captures. The `missed_group_labels.csv` research diagnostic and model/rule outputs are not independent annotations.

## Capture integrity and timing

All **20 PCAPs / 2,413 packets** are readable through Scapy's raw PCAP reader; all capture hashes equal the prior audit. There are **20 unique capture hashes**, so no byte-identical capture copies were found. This does not establish independence or authenticity.

Capture identity is `capture:sha256:<digest>`. The original FTP fixture digest is `d06135c0405803a0a6fbf0b595ba6e2b9264a9cbea4f012b6fbb9b6ee596e402`. Its Ethernet link type is 1 and snap length 65,535. The six reference PCAPs use those same header settings. Localhost PCAPs use link type 0 (loopback) and snap length 524,288. Full per-file timestamp resolution, first/last epoch times, sizes and SHA-256 values are recorded in JSON. Epoch values were reconstructed using decimal arithmetic and each file's timestamp resolution; original timezone and capture-clock accuracy remain unknown.

No captured-length/wire-length truncation or backwards timestamp steps were observed. Packet loss is unknown; these checks do not prove lossless capture or validate every protocol field. All **13** localhost SHA-256 values match their entries in the four local `summary.json` files. Those manifests are project-generated control records, not independently authenticated dataset releases. Two earliest-run controls are marked failed; later passing runs do not retroactively fix them.

## Label provenance and joining

No manifest assigns independently established binary attack/benign classes to any local capture's packets, sessions or flows. Control generation records intended sessions, authentication replies, scenario expectations, package versions and rule hashes. They substantiate controlled application behavior only. An unsuccessful login, repeated rejection, port 21, scenario name or alert must not be converted to an attack label. Source-label definitions and authority for a new integration sample are absent.

The existing pipeline successfully reconstructed **106 FTP sessions** across the original fixture (30) and localhost captures (76). Each session has a stable event ID, capture identity, endpoints, protocol, observed bounds and original packet references. These support:

`observed session → capture ID + packet ordinal references → original PCAP digest`

They do **not** supply the missing independent annotation side of a label join.

A defensible future join must verify the annotation capture digest and explicit packet/session membership. If annotations instead use a 5-tuple and time interval, first reconcile direction, segmentation/timeouts, timestamp units/timezone/clock alignment and boundary/mixed-flow policy. Require exactly one independent label match per accepted flow; quarantine missing, ambiguous and conflicting matches. Existing source CSVs lack the original capture identifiers/row membership required to perform this procedure locally. No feature-value lookup or filename association can replace it.

**Current join results:** zero accepted independently labelled rows; all 106 observed FTP sessions lack such annotations. Unmatched annotation records, ambiguous matches, duplicate annotations and conflicting labels are **not assessable**, represented as `null` in JSON, because there is no independent annotation set to join. These are not claims of zero defects. Existing historical diagnostic label conflicts are documented in the audit, not reinterpreted as packet labels.

## Group structure and leakage risks

The collection comprises one FTP fixture, thirteen loopback captures from four runs and six constructed reference fixtures. Distinct hashes are storage identities, not certified independent benign/attack groups. The localhost controls repeat generator scripts, endpoint `127.0.0.1:21`, credentials and scenarios. Reference fixtures share constructed patterns. Their files must not be randomly distributed across model partitions as though independently collected operational traffic.

A fresh comparison found three full-packet byte fingerprints shared between capture files (timestamps excluded). Equality of bytes alone may represent repeated simple control packets; it neither proves a replay nor establishes a common attack instance. Among the 106 FTP sessions, no cross-capture identical oriented endpoint/protocol tuple pairs were found, and consequently no same-tuple overlapping recorded intervals. This bounded check does not rule out near-duplicate scripts/traffic, changed-port replays, shared attack instances or clock uncertainty. No accepted numeric integration feature matrix exists for a feature-duplicate audit, and no independent attack-instance annotations exist for that grouping check.

**Certified independent labelled groups: zero.** No split was created. Keep complete captures and linked/repeated collection scenarios together; never split sessions from one capture across train/test. A future candidate needs source-supported collection/attack-instance grouping and overlap checks before freezing train/validation/test assignments.

## Extraction readiness and feature-contract observations

The current `process_capture` handled all **14 FTP captures** with schema/provenance validation. Saving and reloading the original FTP bundle through `DirectoryStore` preserved exact records, raw-capture digest and packet/session references. ML remained unavailable, `inference_attempted=false`, prediction/score null and `pcap_unvalidated`.

Reusable metadata includes capture hashes, packet ordinals, endpoint tuples, TCP flags/sequence, captured times, session bounds and authentication observations. These are evidence fields, **not a selected numeric RF feature contract**. The FTP-only parser is bounded (16 MiB capture, 100,000 packets, 4 MiB FTP payload) and is not a general full-dataset extractor. The raw-reader check covers the six semantic reference files; it does not certify generic PCAPNG processing.

Python CICFlowMeter 0.5.0 and packet-grounded probes are available, but known count/flag/timing/length defects require reviewing every proposed native feature. All 78 historical pairings remain unresolved and the historical gate stays blocked. The hard-coded extraction script and historical checked adapter do not provide label provenance or a valid new-model contract. Do not rerun legacy zero-filling conversion as a remedy.

Before selecting native features, pin extractor source/configuration/dependencies and define exact units, order, dimensionality, direction, packet populations, missingness and edge cases. Validate deterministic packet membership and feature output on the independently labelled sample. Keep identity/annotation metadata separate from predictors. No extractor patch, new executable schema, new model namespace artifact or live-network path was created here.

## Exact prerequisites for proceeding

1. Supply a small authorised original capture set **with independent annotation files**: source/release, permission, digest, label authority/method, benign/attack definitions and uncertainty policy.
2. Supply capture-linked packet/session/flow membership or sufficient authoritative tuple/time keys and alignment rules for an unambiguous join. Include normal failures/authorised tests explicitly rather than deriving their labels from behavior.
3. Provide collection/scenario/attack-instance group metadata; review repeated/replayed captures before considering split feasibility. A small pilot need not itself provide a final training dataset, but must establish a credible acquisition/grouping path.
4. Select and packet-validate the smallest reproducible **native integration** feature contract. Preserve `historical-rf-standalone-v1`, all historical artifacts/results and the existing blocked PCAP boundary.
5. Revalidate that sample before full acquisition. Only a later accepted dataset, fixed independent splits and explicit training task can authorise separate RF training.

Stop at validation: no local substitute supplies both trustworthy supervision and the required reproducible capture-to-feature chain.

## Regression and preservation verification

All existing relevant suites passed: inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12** — **264 tests total**, no skips reported. Synthetic session controls passed **17/17** and existing capture replay passed **7/7**. Before/after SHA-256 checks confirm all **686 pre-existing project files unchanged**, including captures, historical datasets/model/contracts, research scripts/results and SOC code. Only this report and its JSON companion were added. `git diff --check` passed. No labels were created, no model was trained, and PCAP ML remains blocked.
