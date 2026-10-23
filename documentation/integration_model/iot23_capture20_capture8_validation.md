# IoT-23 Capture-20 and Capture-8: PCAP/group validation

2026-10-18 · `nids-iot23-capture-group-validation-v1`

**Decision: reject the proposed Capture-34 training / Capture-20 validation / Capture-8 testing split.** Both new captures have defensible, source-labelled **Benign-only** subsets, but **zero strong Malicious links** under the unchanged native contract. They are **suitable only with limitations** as separate capture groups for benign evidence; they are **unsuitable as standalone binary validation/test partitions**. No split or training release was created, and no model was trained.

Detailed counts, source-file hashes, original annotations, representative failure cases, acquisition provenance and pairwise overlap results are in [iot23_capture20_capture8_validation.json](iot23_capture20_capture8_validation.json).

## Acquisition and integrity

No Capture-20/8 PCAP was present in the project or Downloads. Originals were acquired from the publisher's [Capture-20](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-20-1/) and [Capture-8](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-8-1/) directories. The two exact filenames are:

| Capture | File under `data/external/iot23/<scenario>/pcap/` | Bytes | Packets |
|---|---|---:|---:|
| 20 | `2018-10-02-13-12-30-192.168.100.103.pcap` | 4,057,401 | 50,156 |
| 8 | `2018-07-31-15-15-09-192.168.100.113.pcap` | 2,098,362 | 23,623 |

Capture-20 SHA-256:

`4d0a00c33a4bf11228158baddd47c38f702731ea8d75ef1201061fc8bbd878b9`

Capture-8 SHA-256:

`80dcc2602519479ddcde889fa902fee19a76696630811452f8df38888af894f2`

Each original was fetched twice over certificate-validated HTTPS using separate no-cache requests. Both responses were byte-identical, HTTP 200, with matching `Content-Length`, ETag and SHA-256. ETags are recorded as server metadata, not treated as cryptographic checksums. Full strict PCAP reads and both complete extraction runs reached EOF without container, timestamp-order or truncation errors. Both are Ethernet classic PCAPs with microsecond timestamps and snaplen 262,144.

**Integrity qualification:** no separately published original-PCAP SHA-256 was found in the inspected listings; the direct `.capinfos` URLs returned 404. These are verified authenticated-origin/repeat-download/local-copy fingerprints, **not independently publisher-published checksum verification**. The legacy `publisher_pcap_sha256` provenance field pins that authenticated publisher-origin fingerprint; its exact meaning and `independent_publisher_pcap_checksum_verified=false` are recorded explicitly. The unchanged linkage engine's digest-match flag must be interpreted at that stated evidence level. No README malware-binary hash was substituted for a PCAP hash.

Preserved first-download originals and acquisition response records are under `data/external/iot23/acquisition_20261018/<scenario>/`. Working copies are byte-identical; neither acquisition copy is deleted. Original annotation files were re-fetched from the official `bro/conn.log.labeled` URLs and agree byte-for-byte with the previously audited snapshots. Scenario `metadata/provenance.json` records URLs, response sizes/headers, hash basis, copy checks and checksum lookup limitations. Raw/derived data remains ignored by the existing Git policy.

## Deterministic extraction and linkage

Reused `deterministic_flows`, the lossless annotation adapter and `validate_with_annotations` unchanged. Each capture underwent **two complete extractions and two complete adapted linkage validations**. Native JSONL, feature CSV, manifests, links and validation reports are byte-identical across repeats. Per-file checks are preserved in each scenario's `validation/reproducibility.json`.

| Metric | Capture-20 | Capture-8 |
|---|---:|---:|
| Native accepted packets | 41,207 | 16,677 |
| Non-IPv4/unsupported-encapsulation packets excluded | 8,949 | 6,946 |
| Native flow windows | **3,232** | **3,578** |
| Official labelled records | **3,209** | **10,403** |
| Official Benign / Malicious records | 3,193 / 16 | 2,181 / 8,222 |
| Strong one-to-one links | **1,432** | **863** |
| Strong original Benign / Malicious labels | **1,432 / 0** | **863 / 0** |
| Ambiguous native windows | **886** | **2,715** |
| Other non-strong unique-candidate windows | **914** | **0** |
| Unmatched native windows | **0** | **0** |
| Conflicting source binary labels | **0** | **0** |
| Publisher records without any native candidate | 0 | 0 |
| Publisher records overlapping multiple native windows | 4 | 0 |

Zero unmatched means every native window has at least one tuple/time candidate, not that every window can receive a label. All original publisher labels remain unchanged. Unaccepted windows retain null linked labels; numeric training labels remain null throughout. The adapter retains original file SHA/data-row/UID/line/byte references and original field names separately from normalized fields. No timing tolerance, checksum filter, connection-boundary change, classifier, threshold or historical feature adapter was introduced.

Every retained association is traceable through **original annotation SHA/UID/data-row → native flow ID → original packet ranges → original PCAP SHA**. Exact tuple/protocol, direction-adjusted counters, epoch boundaries or the existing verified single-packet exception, source degree and UID uniqueness are checked. Replay validates all nine native features against actual PCAP packets. The new group auditor also checks stored candidate labels/checks against original typed annotations and compares actual bytes rather than relying only on fingerprint equality.

## Why attack-labelled source records do not survive

**Capture-20:** two publisher Malicious connections, `CyLMgu8PRDfN5yuLj` and `CGLDvm3X8xOnv1Rfwf`, last **41,420.482745 s** and **44,325.615625 s** and overlap **441 / 472 native windows** respectively. These **913** windows fail one-to-one membership and boundary/counter checks. The other **14 Malicious source UIDs** occur in five ambiguous windows: four contain more than two source records, one contains two known intervals. All 16 Malicious source records therefore have candidates, but none has a strong link.

Representative window `flow:0e23f1e7cadb2c3a4b2bfdda7cc9ca4f127b891fe532291bd82c0a20b14ff87f` contains five SYN packets over 15.713805 s. Publisher UID `CNgUZj2l83jIcPrLi2` describes three packets over 3.154212 s, followed by two separate single-packet/unknown-duration UIDs. Summed counters do not authorize merging their publisher identities or assigning their common class to the native window.

The other unique non-strong window is a **directional counter disagreement with exact timing**, not a timing failure. UID `Cs2uux2Y3UfNwPD9Yd` has history `D^d`, reverse orientation and publisher counters of one originator/two responder packets. Original PCAP packets **1861–1863** all travel `192.168.100.103:5355 → 169.254.77.178:5355`, so native counts are three forward/zero reverse. The discrepancy is preserved rather than repaired. Capture-20 has three windows containing invalid transport checksums, none in the strong subset.

Other Capture-20 ambiguity consists of 738 two-known-interval windows, 114 two-unknown-duration windows, 26 known/unknown pairs and four many-to-many cases, in addition to the four multi-record cases above. Two Benign publisher records also overlap multiple native windows. Full source records/checks are retained in the JSON examples and canonical links.

**Capture-8:** all **8,222 Malicious source UIDs** occur in **2,056 ambiguous native windows**: 2,055 windows each have four candidates, and one has a known-interval/unknown-duration pair. No Malicious UID is missing from the candidate graph. The remaining 659 ambiguous windows pair Benign records; all 863 strong links are Benign. No invalid transport checksum was found in the native windows.

Representative window `flow:61b592cd7d5ea48d118b283b6a3ac0ca25800f31b0fdfa2020cebf33f4bddd57` contains six SYN packets over **32.431525 s**. UID `C3eDKm2wnG96wuJNmc` describes the first three packets over **3.151458 s**, followed by three individual publisher records with unknown durations. Native capture-time windows coalesce those publisher attempt records. Matching source class strings do not resolve packet-to-UID membership; no consensus label or merge was applied.

**Sparse coverage verdict:** Capture-20 already had only 16 Malicious source records before linkage; it now has **zero trusted Malicious native rows**. It cannot measure attack recall or serve as a binary validation set. Even a future boundary-compatible version could not treat the current 913 windows as 913 independent publisher attack connections. Source row counts, native window counts and independent attack instances must remain distinct.

## Independence and predictor collisions

Actual recorded UTC intervals are disjoint:

- Capture-8: 2018-07-31 13:15:11.474174 – 2018-08-01 13:15:06.734905.
- Capture-20: 2018-10-02 11:12:49.600293 – 2018-10-03 11:12:27.243622.
- Capture-34: 2018-12-21 14:50:16.870900 – 2018-12-22 14:50:13.942227.

All three PCAP hashes differ. Across each pair, exhaustive byte-equality comparisons find **zero identical link-type/packet byte sequences**, zero exact timestamp-plus-packet matches and zero identical accepted-flow packet sequences when timestamps are ignored. This supports separate capture origins under these bounded replay checks. It does not prove unrestricted statistical independence: the same laboratory, infrastructure, devices, services and scripted workloads can recur, and semantic replays with rewritten headers are not exhaustively excluded.

The fixed nine-feature representation has repeated predictor vectors despite different underlying packets:

| Pair | Shared exact nine-feature vectors | Matching flows, left / right |
|---|---:|---:|
| Capture-34 / Capture-20 | 19 | 599 / 637 |
| Capture-34 / Capture-8 | 12 | 571 / 67 |
| Capture-20 / Capture-8 | 50 | 635 / 164 |

All shared-vector source-label pairs are Benign/Benign. A coarse screen omitting duration also finds repeated packet/byte/flag patterns. These are low-dimensional predictor collisions/pattern repetition, not observed copied packet episodes. They must be documented and reviewed before accepting split/leakage claims; no flows were quarantined, relabelled or removed in this task. Frozen Capture-34 records remain intact.

## Dataset readiness and exact next stage

Both new captures are **suitable only with limitations for verified Benign-only evidence** and provisional capture-separated benign evaluation. They are **not accepted binary train/validation/test partitions**. There is evidence of distinct capture collections, but only Capture-34 supplies strong Malicious associations. No permutation of these three indivisible groups provides both classes in all three partitions.

**Enough groups for a defensible three-way binary split? NO.** The proposed split is rejected, and no replacement split is silently assigned. Keep Capture-34's frozen subset as the current baseline and keep Capture-20/8 as documented Benign-only candidates.

The minimum remaining requirement is **at least two additional independent attack-bearing groups with trustworthy packet-level links and adequate class coverage**. They may be obtained from other small, independently collected captures whose strict subsets retain Malicious source labels. Alternatively, a separately versioned, packet-verified publisher-connection-boundary extraction contract could be investigated for these existing captures, preserving native-v1 and all original labels; that requires a separate validation stage, not merging ambiguous records or inheriting labels here. Capture-20's tiny source attack coverage would remain a limitation even then. No new ML algorithm, training run or threshold sweep is necessary for this decision.

Recommended next stage: targeted acquisition/provenance review for two independent attack-bearing capture samples, checking whether their strict linkage retains attack coverage **before** further dataset acquisition or any model fitting. Continue to review predictor collisions and collection-origin dependencies before freezing partitions. Historical PCAP RF inference remains **`pcap_unvalidated`**.

## Reproduction, tests and preservation

Canonical extraction and adapted-linkage artifacts are under each new scenario's `validation/`. Use the unchanged `extract_capture(pcap, new_dir)` twice, then `validate_with_annotations(...)` twice with the original annotation/provenance paths. Full checks are recorded in `reproducibility.json`. Reproduce the aggregate audit with:

```bash
venv/bin/python -B -m ml.preprocessing.audit_iot23_capture_groups \
  --scenarios data/external/iot23/CTU-IoT-Malware-Capture-34-1 \
    data/external/iot23/CTU-IoT-Malware-Capture-20-1 \
    data/external/iot23/CTU-IoT-Malware-Capture-8-1 \
  --output /tmp/new-iot23-group-audit.json
```

Two complete aggregate audits are byte-identical. The original Capture-34 frozen subset passes its unchanged evidence-backed verifier with manifest ID `subset:sha256:df2d7a93840adcbdac1c9deefea21a421d03fb19d413e98b64fe4e1b44bb3af2` and all 2,484 records.

Baseline preprocessing **120/120** passed. Final tests: preprocessing **129/129**, inference/audit **47/47**, SOC integration **19/19**, incident/SOC **167/167**, pipeline **19/19**, FTP **12/12**: **393 tests passed**, no skips. Session controls **17/17**, capture replay **7/7** passed. Nine new group-audit tests cover absent attack coverage, no automatic split acceptance, exact packet/feature distinctions, coarse counter screens, deterministic summaries, original label/check provenance, tampering and counter-only mismatch classification. `git diff --check` and new-file whitespace checks pass.

All **774 pre-existing project files** were hashed before/after; only the deliberate status note in `iot23_subset_and_groups.md` changed. Historical ML datasets, artifacts, results, original annotation snapshots, existing extractor/adapter/validator code, frozen subset and SOC functionality remain unchanged. No training, staging or commits occurred.

Added: `audit_iot23_capture_groups.py`, focused tests, this report/JSON, preserved acquisition copies/provenance, working scenario PCAP/annotation copies, canonical extraction/linkage files and repeatability records. Existing data were not overwritten or deleted.
