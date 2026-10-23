# IoT-23 frozen subset and independent capture groups

**P0 #4 current status:** [Verified capture-separated partitions](iot23_partition_materialization.md) are **READY FOR RF TRAINING**: Capture-9 training **100,000 (16,542 Benign / 83,458 Malicious)**, Capture-3 validation **4,125**, Capture-34 test **2,484**. All three frozen sources remain unchanged; no RF was trained. Earlier status statements below remain historical snapshots.

**Strategy update (2026-10-19):** [The proposed integration RF strategy](train_validation_test_strategy.md) selects **Capture-9 training / Capture-3 validation / Capture-34 final test**, with a deterministic 100,000-row training budget and complete holdouts. This is a documented design, not a materialized split or training run. Capture-34 is a prospectively locked pre-fit holdout, not an untouched blind dataset. Source counts, limitations, collision policy and pre-training gates are in the linked strategy; earlier status statements below are historical snapshots.

**P0 #2 update:** [Capture-3 is now accepted/frozen with limitations](iot23_capture3_validation.md) as `iot23-capture3-strong-v1`: **4,125 strong links (2,898 Benign / 1,227 Malicious)**. Capture-34 and Capture-9 remain unchanged. Three attack-bearing capture sources now support strategy planning; no train/validation/test assignment or RF training has occurred. Earlier group-count blockers/proposals below are historical context.

**Current release status:** Capture-9 is now frozen as `iot23-capture9-strong-v1` with **6,371,824 strong links: 16,542 Benign / 6,355,282 Malicious**; see the [release report](iot23_capture9_frozen_subset.md). Capture-34 remains unchanged. Capture-20/8 have zero strong Malicious links, so only two attack-bearing groups are validated; no three-way split or training is accepted. Earlier candidate proposals below remain historical context.

2026-10-18. **Subset frozen; independent train/validation/test groups are not yet validated. No training performed.**

## Frozen release

Release **`iot23-capture34-strong-v1`**, schema `nids-labelled-flow-subset-v1`:

- [Manifest](../../data/external/iot23/subsets/iot23-capture34-strong-v1/manifest.json)
- [2,484 provenance records](../../data/external/iot23/subsets/iot23-capture34-strong-v1/records.jsonl)
- [Machine-readable group assessment and release digest](iot23_independent_groups.json)

Exactly **869 Benign + 1,615 Malicious** publisher associations are retained. The **3,162 ambiguous and 915 non-strong native windows** are excluded; unmatched/conflicting counts remain zero. No label is inferred, renamed, numerically mapped or accepted using a relaxed check. `label` and `det_label` remain their original strings, including `-`.

`ml.preprocessing.freeze_iot23_subset` rebuilds the complete linkage result using the existing validator, including actual packet replay. Both regenerated validation files must match the saved files byte-for-byte before selection. It selects only existing `strong_one_to_one_publisher_link=true` rows, verifies unique native IDs and publisher UIDs, checks the expected class counts, sorts records by native flow ID and writes canonical JSON. Outputs refuse overwrite; the completion manifest is written last. No wall-clock generation date or absolute checkout path enters release identity.

Each record preserves scenario/capture ID, native flow ID, publisher UID, source SHA/data-row/physical line, original publisher fields and labels, exact native/official timing, oriented endpoints/ports/protocol, direction, supporting original PCAP packet ranges, linkage checks, extractor/schema versions and the hashed native-flow-file reference. Unset official duration remains unknown. Every partition is null.

The manifest pins the original PCAP, original annotations, acquisition provenance, native JSONL/CSV/manifest and saved linkage files by SHA-256 and size. It also pins the native feature order/units/semantics, segmentation policy, source-code hashes, exclusions and record-file digest. It identifies **one capture group**; random row splitting is explicitly prohibited. This release belongs to the separate integration dataset namespace and references no historical RF model as an inference contract.

Record-file SHA-256:

`16afd2f8f7158a9f71ee7641fd96e0213c2a90e69c341159a7932e5ec0b3b678`

Content-derived manifest ID:

`subset:sha256:df2d7a93840adcbdac1c9deefea21a421d03fb19d413e98b64fe4e1b44bb3af2`

Provenance chain: **subset record → official file SHA/UID/data-row + native flow ID → native packet ranges → publisher-verified original PCAP SHA**. The frozen record file is an index of verified associations, not an independently partitioned training dataset. Selection bias and exclusion of unsupported/fragmented traffic remain explicit.

Reproduce into a new directory:

```bash
venv/bin/python -B -m ml.preprocessing.freeze_iot23_subset \
  --scenario data/external/iot23/CTU-IoT-Malware-Capture-34-1 \
  --output /tmp/new-iot23-capture34-subset \
  --release-version iot23-capture34-strong-v1 \
  --expected-benign 869 --expected-malicious 1615
```

`verify_subset(scenario, release)` reloads and reconstructs the entire release against the original evidence; editing labels and merely recomputing output hashes cannot bypass that comparison. Future changes require a new release version/directory.

## Available and candidate groups

Repository/external-data and Downloads inspection found only Capture-34's original IoT-23 capture. Download copies share the same hashes and do not create new groups. UNSW's `1.pcap` is a different dataset with unresolved linkage and cannot substitute for an accepted IoT-23 group.

The [publisher's scenario index](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/) lists original captures. Four small candidate collections were inspected using their actual README, directory listing and complete official `bro/conn.log.labeled` files. Only metadata was fetched; **no additional PCAP was downloaded**. Exact source URLs, local snapshot hashes/sizes, source class counts, time ranges and independence limitations are in the JSON assessment. Raw metadata snapshots are preserved under `data/external/iot23/candidate_metadata_20261018/`.

| Group | Original PCAP listed by publisher | Explicit official label counts: Benign / Malicious | Defensibly linked native flows | Assessment |
|---|---|---:|---:|---|
| Capture-34-1 | Local, publisher-verified; 126,317,980 bytes | 1,923 / 21,222 | **2,484**: 869 / 1,615 | Only locally validated group; frozen subset available |
| [Capture-8-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-8-1/) | `2018-07-31-15-15-09-192.168.100.113.pcap`, listing approximately 2.0 MB | **2,181 / 8,222** (10,403 total) | **Not measured** | Best small candidate for a prospective final-test group |
| [Capture-20-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-20-1/) | `2018-10-02-13-12-30-192.168.100.103.pcap`, approximately 3.9 MB | **3,193 / 16** (3,209 total) | **Not measured** | Small validation candidate; very sparse attack-labelled coverage |
| [Capture-21-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-21-1/) | `2018-10-03-15-22-32-192.168.100.113.pcap`, approximately 3.9 MB | **3,272 / 14** (3,286 total) | **Not measured** | Alternative; one ICMP record outside current native TCP/UDP scope |
| [Capture-42-1](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-42-1/) | `2019-01-10-14-34-38-192.168.1.197.pcap`, approximately 2.8 MB | **4,420 / 6** (4,426 total) | **Not measured** | Lower priority: sparse malicious coverage and README identity/date inconsistencies |

These counts come from each downloaded file's **explicit original label field**, not scenario names, probable malware context or detailed attack categories. They are source-record counts, not accepted native-flow counts; null/not-measured linkage counts are not reported as zero. Source annotation availability is confirmed by successful HTTPS retrieval, whereas PCAP availability is currently confirmed only by the official listings. No PCAP content/size/digest is independently verified for these four candidates.

### Concrete schema blocker

**Update, 2026-10-18:** the [lossless annotation adapter](iot23_annotation_adapter.md) now parses all four candidate files and delegates typed/linkage checks to the unchanged validator through a provenance-preserving bridge. This resolves the annotation-parsing prerequisite below; no candidate capture group has been accepted. The rejection described here remains the behavior of the standalone legacy parser.

All four candidate files declare 21 tab columns; the last header is literally `tunnel_parents   label   detailed-label`, with an analogous composite type field. Data appends the three values using **three spaces**, for example `-   Benign   -`. Capture-34 instead provides 23 separate tab columns with `label` and `det_label`.

The unchanged linkage parser rejects the candidate layout with `Missing Zeek connection/label identity`. The new **metadata-only** `audit_iot23_annotations` helper recognizes this exact declared tail, checks widths/delimiters and counts the explicit label strings. It does not normalize files, create accepted linkage rows or enable label transfer. A reviewed lossless schema adapter is necessary before these candidate files can pass the existing linkage workflow. Native extraction may be reusable, but PCAP readability/link type, timestamp ordering, exclusions and determinism cannot be certified from label files alone.

### Independence evidence and uncertainty

Candidate annotation time ranges do not overlap Capture-34's recorded capture interval. Official READMEs describe different collection executions and malware-binary hashes. Those hashes identify binaries, **not captures**. These observations support distinct collection candidates; they do not prove statistical independence, absence of replays or absence of repeated sessions/scripts. The same laboratory, infrastructure, devices and traffic patterns can recur.

Capture-20 and Capture-21 describe different execution dates, binaries and origin devices (RPi-01 / RPi-05); both have publisher Torii context. Neither their different names nor different binaries alone establish independent attack instances. Keep any discovered duplicate/replayed/overlapping origins together. Capture-42's README identifies generic capture **41** despite folder **42**, and contains contradictory year text; clarify that before choosing it. Capture-8 and Capture-21 reuse a private address in different periods; that is neither proof of shared physical hardware nor proof of independence.

No cross-capture PCAP digest, packet/session overlap, feature-duplicate or near-duplicate checks can yet be performed. Independence remains **provisional**, not validated. Publisher README usage/authorization notices are preserved for acquisition/provenance review.

## Conditional arrangement and next action

**Subsequent validation, 2026-10-18:** [actual Capture-20/Capture-8 PCAP validation](iot23_capture20_capture8_validation.md) rejects the proposal below. Their strict subsets contain **1,432 / 863 Benign links and zero Malicious links** respectively. Both can supply limited Benign evidence, but neither is accepted as the proposed binary validation/test partition. The table and prerequisites below describe the earlier acquisition proposal; the linked report records the current decision.

The smallest sensible **acquisition proposal**, not an accepted split, is:

| Future role | Candidate | Condition |
|---|---|---|
| Training pool | Capture-34 frozen subset | Retain all rows in this one group; no model fitting now |
| Validation | Capture-20 | Validate original PCAP and labels; confirm both classes survive strict linkage |
| Final test | Capture-8 | Validate linkage and independence, then reserve the whole group before model development |

Capture-34 has already been heavily investigated, so it is not proposed as an untouched final test. Capture-8 has substantially more source malicious-labelled coverage than the other small candidates. Capture-20 has at most 16 malicious source records before linkage; it falls below the existing **preferred** 200-per-class planning target and may need replacement/supplementation with another independently collected validation group. Do not duplicate rare flows or lower acceptance checks. This minimum reuse plan is not chronological; document that limitation. A larger group plan should improve temporal separation and class coverage without searching for favourable model results.

**Enough validated groups now? NO.** Single-group dataset preparation can use the frozen subset; a group-separated training/validation/final-test dataset cannot yet be accepted. Exact next prerequisites:

1. **Parsing prerequisite resolved:** use the validated [lossless annotation adapter](iot23_annotation_adapter.md) for the demonstrated composite-label layout, preserving original bytes/labels and source references. The remaining acquisition/linkage/independence checks below are still required.
2. Obtain Capture-20 and Capture-8 originals from the exact JSON URLs, with acquisition provenance and capture integrity verification. Do not substitute README malware hashes or invent publisher PCAP hashes. The current digest gate needs trustworthy expected capture/annotation fingerprints; if no publisher capture digest is available, document that provenance gap and explicitly review an authenticated-acquisition verification method rather than silently satisfying it with an unexplained self-computed value.
3. Run the existing native extractor twice and linkage/packet verification; measure unique/ambiguous/non-strong/conflicting outcomes and retained source-class coverage.
4. Verify distinct capture hashes and original packet/session origins; audit duplicate and near-duplicate predictors across prospective groups. Resolve any shared-origin groups together before freezing split manifests. Each final partition must contain verified coverage of both source classes; no random flow split from one capture is allowed.

No new captures, labels, model, historical contract, thresholds or SOC behavior were changed to make the proposal pass. PCAP ML remains **`pcap_unvalidated`**.

## Verification and changed files

Two full release builds are byte-identical; evidence-backed reload verification passes. Exactly 2,484 unique native IDs and 2,484 unique publisher UIDs are emitted. All 4,077 failed links remain excluded.

Baseline preprocessing **89/89** passed. Final regressions: preprocessing **101/101**, inference/audit **47/47**, SOC integration **19/19**, incident/SOC **167/167**, pipeline **19/19**, FTP **12/12**: **365 tests passed**, no skips. Session controls **17/17**, capture replay **7/7** passed. The 12 new tests cover exact membership/provenance, ambiguous and non-strong exclusion, expected-count guards, deterministic/no-overwrite release creation, tampered acceptance/labels/provenance, strict mixed-tail metadata parsing and no category-derived labels. `git diff --check` and whitespace checks for new source/report files pass.

All **738 pre-existing project files** match their before-task SHA-256 values, including historical datasets/models/results, original annotations, extractors, linkage/forensic outputs and SOC code. No training, staging or commits occurred.

Added source/tests: `freeze_iot23_subset.py`, `test_freeze_iot23_subset.py`, `audit_iot23_annotations.py`, `test_audit_iot23_annotations.py` under `ml/preprocessing/`. Added documentation: this report and `iot23_independent_groups.json`. Added ignored data: the two release files plus four candidates' README/directory/label snapshots and the acquisition inventory. Existing files were not modified. Large raw dataset files remain excluded by the existing `data/` Git policy.
