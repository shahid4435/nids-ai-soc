# v2 dataset screening and bounded validation

2026-10-20 · `peelsight-v2-dataset-screening-v1` · **PRE-TRAINING GATE BLOCKED**

**No available candidate has passed the v2 gate.** This task screened existing data, audited complete local annotations, and attempted one small original-PCAP validation. No model was trained, labels transferred, partitions assigned, features changed, or thresholds tuned. The [approved plan](v2_data_feature_plan.md), v1 model, frozen subsets and SOC pipeline remain unchanged. PCAP inference remains `pcap_unvalidated`; v1 remains withheld.

The [JSON results](v2_dataset_screening.json) contain source hashes, cohort counts, representative original annotation references, all twelve gate decisions and validation evidence. Detailed read-only audit outputs are under `data/external/iot23/v2_screening_20261020/`; raw/derived dataset files remain excluded by the existing Git policy.

## Access basis and label authority

The user has **not** obtained separate Stratosphere permission. Archived scenario READMEs request authorization, but the publisher's current [dataset FAQ](https://www.stratosphereips.org/datasets-faq) permits dataset use with the specified citation without requesting individual permission. Both notices are preserved; the current published policy is the access basis for this bounded validation, not a claim of private authorization. A hash-pinned FAQ snapshot is stored with Capture-42 provenance.

Citation: Parmisano, Garcia and Erquiaga, Stratosphere Laboratory, *A labeled dataset with malicious and benign IoT network traffic*, January 2020, [IoT-23 publisher page](https://www.stratosphereips.org/datasets-iot23). Primary/detailed labels are publisher assessments, not ground-truth guarantees about intent or generalization. No filename, IP, malware description or project alert supplies a label.

The [Zenodo release API](https://zenodo.org/api/records/4743746) additionally identifies the archived IoT-23 release as open, CC-BY-4.0. This does **not** establish byte identity between individual current files and entries in that 21.5 GB archive, which was not downloaded. [CTU-13's publisher index](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/) links CC BY 2.0; attribution and source-specific scope still need to accompany any acquisition.

## Existing data actually available

| Source | Local evidence | v2 disposition |
|---|---|---|
| IoT-23 Capture-9 | Original PCAP 494,553,863 bytes; frozen 6,371,824 strong rows | Historical/development reference. Its narrow Malicious support does not supply new C&C origins. |
| Capture-3 | Original PCAP 57,919,772 bytes; frozen 4,125 strong rows | Existing reference only; cannot replace fresh validation/holdout. |
| Capture-34 | Original PCAP 126,317,980 bytes; frozen 2,484 strong rows | **Diagnostic-only**, excluded from v2 coverage/selection. |
| Captures 20 / 8 | Complete original PCAPs, annotations and saved packet-backed validations | Census below establishes **zero critical Benign controls**, in addition to zero strong Malicious rows. |
| Captures 21 / 42 | Complete local annotations and scenario metadata | 14 / 6 total official Malicious rows, respectively: below any required core C&C role floor even before linkage. Capture-42 PCAP acquired here fails strict reading. |
| Capture-48 | Complete 531,738,215-byte annotation file, cached complete audit; original PCAP absent | Metadata screening only; no strong/native cohort counts established. |
| Remaining IoT-23 scenarios | Publisher directory/README snapshots; some excerpts | Availability/public counts support screening, not source acceptance. Acquisition copies of an existing capture are not independent origins. |
| UNSW-NB15 | One 2,000,000,048-byte PCAP; 2,540,047 official CSV rows | Existing [actual-linkage report](unsw_nb15_actual_label_linkage.md) establishes **zero trusted transferred labels**. Do not rerun the large graph or promote empirical matches. |
| Historical CICIDS2017 | 2,830,743 flow CSV records | Historical research only; no verified compatible native-PCAP linkage. Preserve the historical 78-feature path. |
| FTP/session fixtures | Existing SOC evidence captures | No independent ML attack-label provenance; not training sources. |

## Screening comparison

“R proxy” below means publisher TCP, known positive duration, both directional packet counts positive and application-byte sum positive. It is **not** the native R predicate until original packet replay establishes decoded transport-payload semantics. In particular, zero Zeek application bytes must not be interpreted as proven zero native payload. Short means known duration at most 90 seconds; native active windows remain unchanged. These are source-screening counts, not label assignments or strict bounds on native cohort counts.

| Candidate | Label/coverage evidence | Packets, cost and linkage concerns | Decision |
|---|---|---|---|
| **IoT-23 Capture-42** | Complete 4,426 annotations: 4,420 Benign / 6 Malicious; 3 publisher C&C. 1,053 Benign R proxies, 1,051 short; 3 short C&C proxies. | **2,908,160-byte original acquired; final packet incomplete.** README name/date inconsistencies; one C&C annotation reports missed bytes. | Rejected current file. Potential small Benign/semantic witness after a complete authoritative source is supplied; never sufficient core C&C volume. |
| Capture-21 | Complete 3,286 annotations: 3,272 Benign / 14 Malicious (`C&C-Torii`). Three C&C R proxies, all longer than 90 seconds. | About 3.9M PCAP; not acquired. Boundary and retention uncertainty. | Core coverage floor impossible with only 14 original Malicious records; low priority. |
| Capture-48 | Complete source audit: 3,734 Benign / 3,390,604 Malicious; 1,733 publisher C&C. **12 C&C R proxies, 11 short; one Benign R proxy, zero short.** | Original PCAP 1,222,967,296 bytes, not acquired. Long connections versus native windows and application/native payload semantics unresolved. | Lower acquisition priority; no qualifying native coverage established. Do not spend 1.22 GB based on C&C totals alone. |
| **CTU-13 scenario 5 / directory 46** | Official historical table lists 206 C&C / 4,679 Normal; current full annotation/native counts untested. | Original full botnet PCAP about 30M plus 17M bidirectional Argus labels. Existing Zeek adapter does not parse Argus. Full mixed normal/background PCAP is header-truncated. | **Strongest next bounded metadata/annotation probe**, not an accepted binary group. |
| CTU-13 scenario 6 / directory 47 | Historical table: 199 C&C / 7,494 Normal; no current row audit. | Smallest botnet PCAP about 5M, but 73M labels; larger combined acquisition than scenario 5. Same source/flow-semantic blockers. | Reserve development alternative if scenario-5 label/config audit supports this path. |
| IoT-23 Capture-7 | Publisher aggregate 75,955 Benign / 5,778 C&C; native R and linkage unknown. | Directory snapshot: 897M PCAP plus 1.5G labels. Existing annotation infrastructure potentially reusable. | Plausible core source, but expensive and not yet validated; no bulk download. |
| IoT-23 Capture-49 | Publisher aggregate labels/availability only; no individual annotation inspection. | About 1.3G PCAP / 814M labels; same laboratory and date proximity to Capture-48 require origin review. | **HOLDOUT candidate reserved**, ingestion deferred. Not a development fallback. |

CTU-13 figures are historical [publisher table](https://images.squarespace-cdn.com/content/v1/5a01100f692ebe0459a1859f/1510069535476-AO1EJKKV3EAZLRDOV8ZC/Table4.jpg) counts, not newly parsed annotations or native one-to-one links. CTU-13 uses publisher Argus labels, including direction distinctions; **Background is unknown**, and incoming-to-botnet context does not automatically establish a Malicious label. Its public full-payload botnet files do not represent the entire Normal population. The publisher's [truncation description](https://www.stratosphereips.org/blog/2015/7/17/new-dataset-ctu-13-extended-now-includes-pcap-files-of-normal-traffic) specifies header-only mixed captures. The native extractor rejects truncated packets; bypassing this would invalidate payload semantics. Scenario 50 also lists a small normal capture, but its README mentions external attacks during that interval: blanket Benign labelling is unjustified.

Other screened options do not close the gate: Honeypot-4 may be a small Benign witness after authoritative row linkage, not by its name. [CICAPT-IIoT2024](https://www.unb.ca/cic/datasets/iiot-dataset-2024.html) documents packets and attack-event metadata, but event/PID annotations do not yet establish native flow membership; its simulated collection also requires a source-domain review. No files from these options were acquired.

## Bounded validation actually performed

### Capture-42: fail closed on the original source

Reused `deterministic_flows.extract_capture` unchanged, with the existing lossless annotation adapter available for the subsequent linkage stage. The authenticated HTTPS response was HTTP 200 with `Content-Length: 2908160`, matching the preserved original and local copy.

- PCAP SHA-256: `7573797f17aae96e3804a3cfb22d531b74c17bbae740de1e14048f89130fba37`.
- Original annotation SHA-256: `269fa1b22d9a37e159cf41b81a213a0032d21306f5d39b4c20cb0d211b04e8aa`.
- The reader completes **24,484 records**. Record **24,485**, starting at byte **2,908,099**, declares **91 payload bytes**, but only **45 remain**: **46 missing bytes**.
- A separate HTTP 206 request for bytes `2907136–2908159/2908160` returns a byte-identical final 1,024 bytes. This supports that the observed source response itself is incomplete, not that an independently published PCAP checksum was verified.
- The unchanged reader raises `ValueError: Incomplete PCAP record payload`. No final extraction manifest exists. Partial flow/CSV files are retained for failure diagnosis and **are invalid dataset outputs**.
- Complete native-flow count, strong/ambiguous/unmatched/conflicting links and native class/R coverage are **unknown/null**, not zero. No labels were joined. Repeat extraction/linkage was not attempted after this deterministic input failure; two successful extraction runs cannot be claimed.

Sources and evidence: `data/external/iot23/CTU-IoT-Malware-Capture-42-1/{pcap,labels,metadata,validation}/`, especially `metadata/provenance.json`, HTTP headers/tail and `validation/container_failure.json`. No tail repair, partial-capture relabelling or tolerance change was made. A corrected publisher file would need a new fingerprint and complete extraction/linkage validation.

### Reused Capture-8/20 validations: actual native controls

Saved native JSONL/manifest, PCAP, original labels and link-file digests were verified; flow identities/strict native contracts and original strong-label references were checked while counting the plan's exact R predicate. No PCAP was re-extracted or relinked.

| Saved evidence | Capture-20 | Capture-8 |
|---|---:|---:|
| Native flows / official records | 3,232 / 3,209 | 3,578 / 10,403 |
| Strong Benign / Malicious | 1,432 / 0 | 863 / 0 |
| **Strong Benign in native R** | **0** | **0** |
| Strong C&C in native R | 0 | 0 |
| Ambiguous / other non-strong | 886 / 914 | 2,715 / 0 |
| Unmatched / conflicting | 0 / 0 | 0 / 0 |

These sources do not provide the overlapping Benign controls needed by v2. A provenance limitation also surfaced: their saved adapter source hash is `2ad6f0f…cf20b1c6`, while the current adapter is `b6a188d2…9259968`. The current strict group-loading helper correctly rejects claiming those old runs as validation by today's adapter. This read-only census verifies the saved rows and records that difference; it neither changes historical reports nor silently refreshes their authority. Current adapter regression tests pass, but any future source reuse must explicitly resolve the version pin.

### Capture-48: avoid an unsupported large acquisition

A complete raw-byte pass reproduced source hash/record count; all **5,467 Benign/C&C rows** were parsed through the existing lossless adapter and typed parser, with zero malformed selected rows. Original data-row/line/byte-offset/record-hash references were retained. Full class/detail totals reuse the already completed full-file annotation audit; no expensive linkage graph was rebuilt.

The 11 short C&C R proxies are publisher `C&C-HeartBeat-FileDownload` records, each with a different original counter pattern and support **one**. The remaining proxy lasts 22,673.812724 seconds; the sole Benign proxy lasts 1,128.839797 seconds. These facts suggest poor yield for the required supported cohorts under unchanged boundaries. They **do not** demonstrate native vector diversity, zero native Benign payload, strong links, or definitive native R upper bounds. Original publisher application-byte and native physical transport-byte counters may differ. No Capture-48 PCAP was downloaded and no labels were transferred.

## Feature, independence and holdout decision

Retain the native ordered nine-feature contract and 90-second active / 240-second idle policy unchanged. No packet-grounded independent critical-cohort collision witnesses were obtained to justify the two optional payload-packet-count fields; **no additions are accepted**. Successful old semantic tests are reusable infrastructure, not new-source compatibility evidence.

Distinct scenario metadata suggests possible origins, but actual packet/session replay and related-episode checks remain required. Copies/re-exports do not create groups; shared laboratory/device/template dependencies remain limitations. No fresh independent T1/T2/V collection is accepted. Capture-34 contributes no v2 coverage, feature decisions or holdout evidence.

[Holdout reservation](v2_holdout_reservation.json): Capture-49 is marked `HOLDOUT_CANDIDATE_INGESTION_DEFERRED`, reserved before the bounded development extraction attempt. Directory/README hashes are pinned. PCAP/annotation hashes are **null with reasons**, because neither original has been acquired. Individual labelled rows, vectors, distributions and model outcomes were not inspected. No independent auditor is designated; defer ingestion until contract lock and auditor-only mechanical validation. This is a provisional reservation, not a sealed or qualified final test, and grants no permission to tune on it.

## Twelve-item pre-training gate

| Item | Status | Evidence / remaining prerequisite |
|---|---|---|
| G01 authorization, authority, integrity | **PARTIAL** | Current publisher citation policy recorded; no private permission claimed. Capture-42 fails integrity; no accepted complete v2 collection. |
| G02 unique packet-backed linkage | **BLOCKED** | Capture-42 cannot complete extraction. No new qualifying C&C links; saved 8/20 cohorts do not fill the gap. |
| G03 independent origins / roles | **BLOCKED** | T1/T2/V unfilled; H candidate unverified. Keep Capture-34 diagnostic-only. |
| G04 classes, R cohorts, vectors, matched controls | **BLOCKED** | Zero R Benign controls in saved 8/20; insufficient 21/42 populations; other candidates lack native evidence. No supported-vector/matched-cell clearance. |
| G05 quality and selection bias | **PARTIAL** | Failure/rejection accounting retained; source truncation, semantic differences and label-dependent retention unresolved. |
| G06 minimal contract / deterministic parity | **PARTIAL** | Native contract unchanged, focused tests pass; candidate-specific complete extraction/parity and historical adapter pin review outstanding. |
| G07 replay, origins, development collisions | **NOT YET TESTED** | No accepted new source collection for a complete v2 audit; v1 results cannot clear v2. |
| G08 manifests, budget and reproducibility | **NOT YET TESTED** | No eligible v2 partitions exist. Do not reuse v1 assignments or selection policy automatically. |
| G09 fresh holdout and exposure seal | **PARTIAL** | H49 metadata reserved; originals/hashes, independence and independent-auditor checks outstanding. |
| G10 evaluation policy / intended-use targets | **BLOCKED** | Plan's performance targets remain unset; no tuning performed. |
| G11 namespace, preservation and regressions | **PASS** | Separate screening/reservation artifacts, preservation and regression checks below; no runtime/model release created. |
| G12 subsequent training authorization | **BLOCKED** | This task explicitly prohibits training; requires G01–G11 clearance and subsequent authorization. |

Traceability: missing new critical Malicious origins addresses diagnosis **E1/E2**; absent comparable controls and unresolved representation ambiguity address **E2/E3**; retention/source-quality and adapter semantics address **E4/E5**; fresh holdout reservation addresses **E6**. Proxy counts and candidate rankings are screening evidence/hypotheses, not new model-performance or causal findings.

## Exact next step before any training

**Inspect CTU-13 scenario-5 official labels and small configuration files first**, without its PCAP: [bidirectional labels](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/detailed-bidirectional-flow-labels/capture20110815-2.binetflow), [Argus/export configuration directory](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/detailed-bidirectional-flow-labels/), [README/label configuration](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/). Confirm detailed C&C authority, columns, timestamps, counters, direction and potential membership compatibility. Only then consider its [30M original botnet PCAP](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/botnet-capture-20110815-fast-flux.pcap) and a minimal source-specific adapter reusing native extraction/provenance/strict correspondence infrastructure. Never pass Argus text to the Zeek adapter or equate Background with Benign.

In parallel, seek a complete authoritative Capture-42 file if a small Benign-control witness is useful; its six Malicious annotations cannot satisfy the core C&C floor. Training still requires **two qualifying independent C&C training origins, independent validation and protected final holdout, comparable R Benign controls, supported patterns, origin/collision/semantic clearance and frozen manifests/targets**. No available evidence justifies relaxing the approved floors or merely increasing the Capture-9 cap.

## Validation and preservation

Before the new PCAP validation, **67 existing adapter/native/linkage tests passed**. The final suite passed **406 tests in 180.510 seconds**, including those 67: annotation/native/linkage, forensics/group comparison, UNSW linkage, saved diagnostics, inference/audit, pipeline and every incident/SOC integration stage. Do not add the overlapping runs as distinct tests. Existing inference fixtures may fit tiny temporary toy forests; no project RF was trained/retrained and no candidate was model-scored.

Additional checks passed: **12 FTP unit tests**, **17/17 session controls** and **7/7 saved-capture replay checks**. The distinct unit/regression total is **418**. The initial package-style FTP test invocation failed on its existing sibling import; invoking the legacy test as a script passed all 12 tests, without changing code. Controls/replay assess expected rule behavior, not authoritative ML maliciousness labels.

**101 JSON/source/count/plan/holdout/preservation checks passed.** The before/after inventory covers **1,022 existing files**, with no differences: SHA-256 for hash-pinned files, size/mtime for remaining external data. Additionally, the complete frozen Capture-9/3/34 record files were hashed against their release manifests, including the 2,989,714,576-byte Capture-9 subset. Both v1 and historical RF hashes match their pinned values. `git diff --check` passed; new documentation is also checked independently because it is untracked in this workspace. Full preservation results and the exact regression command are in the JSON companion.

No new runtime logic or test framework was introduced; existing strict-reader and linkage tests exercise the reused paths. The incomplete original is a reported **failed data check**, not a passing extraction test. Documentation JSON consistency and source-pin checks are separate from model readiness. Only this report, its JSON companion, the holdout reservation, new ignored Capture-42 evidence and ignored screening audit artifacts were added; existing source files, reports, models and frozen data were not edited.
