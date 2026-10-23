# IoT-23 Capture-9: full acquisition and strict linkage validation

**Release update:** The already validated strong subset is now frozen as `iot23-capture9-strong-v1`: **6,371,824 records (16,542 Benign / 6,355,282 Malicious)**. See the [frozen release and reproduction report](iot23_capture9_frozen_subset.md). This updates release status only; the original validation results and suitability limitations below are unchanged. Training and splitting remain unapproved.

2026-10-18 · `nids-iot23-capture9-validation-v1`

**Decision: SUITABLE WITH LIMITATIONS**, limited to the packet-verified, one-to-one publisher-labelled subset. **No train/validation/test partition is accepted and training remains NO.** Capture-48 was not acquired. Historical RF inference for PCAP remains `pcap_unvalidated`.

[Machine-readable results](iot23_capture9_validation.json) preserve acquisition responses, source fingerprints, complete linkage counts, representative original records, repeatability hashes and the Capture-34 comparison. This follows the [candidate screening](iot23_candidate_screening.md), without replacing its historical findings.

## Resumption

The linkage processes survived the usage interruption. On resumption their logs had reached at least 4.8 million and 4.1 million graph windows. Reused both complete extraction runs and the complete annotation audit, then let both live linkage executions finish. **No files were re-downloaded and no completed extraction or parsing stage was restarted.** The separate earlier incomplete preliminary repeat remains excluded. All five completed artifact pairs now match byte for byte.

## Acquisition and integrity

Downloaded only the full original Capture-9 PCAP, complete official annotation log, README and small directory metadata from the URLs in the screening report. Preserved originals under `data/external/iot23/acquisition_20261018/CTU-IoT-Malware-Capture-9-1/`; byte-identical working copies are under `data/external/iot23/CTU-IoT-Malware-Capture-9-1/`.

| Artifact | Working location relative to scenario | Complete bytes | SHA-256 |
|---|---|---:|---|
| Original PCAP | `pcap/2018-07-25-10-53-16-192.168.100.111.pcap` | 494,553,863 | `cee9d9474122b8093a741f6f1ba69a7a3a69c18d1b69c29b414472ecd6889386` |
| Official annotations | `labels/conn.log.labeled` | 993,459,767 | `b2749ab394d6a8f96dab5f9aa0e848c9c5b85ad4a6fa3034040d718de56c918b` |

Official [PCAP](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-9-1/2018-07-25-10-53-16-192.168.100.111.pcap), [annotations](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-9-1/bro/conn.log.labeled), and [README](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-9-1/README.md).

Verified complete HTTP lengths, preserved-original/working-copy SHA equality and post-acquisition official final URLs/ETags. Annotations were assembled from complete, non-overlapping HTTP 206 ranges guarded by the same ETag; their total length and every Content-Range were checked. **No independently publisher-published PCAP checksum was established**; the direct capinfos lookup returned 404. The legacy provenance field `publisher_pcap_sha256` pins authenticated publisher-origin bytes, not a separately published checksum. README malware hashes were never substituted for capture hashes. Raw/derived data remains Git-ignored.

## Complete annotation audit and method

All **6,378,293** original records passed the existing lossless mixed-delimiter adapter and typed parser: **22,548 Benign / 6,355,745 Malicious**. The detailed values present are `-` and `PartOfAHorizontalPortScan`; classification uses the explicit **primary label**, never that detailed category. Original protocols: **6,360,276 TCP / 15,357 UDP / 2,660 ICMP**. All 23 logical fields, original values, record bytes, source UID/row/line/offset and original-file SHA remain traceable. No malformed record was silently skipped or repaired.

Reused unchanged `deterministic_flows` (`native-integration-flows-v1`, `native-packet-features-v1`) and all nine primitive feature semantics. Two independent complete extractions produced identical JSONL, CSV and manifest bytes. One interrupted preliminary repeat has no completed manifest and is excluded; all copies/repeats remain **one capture group**.

The previous annotation/linkage execution retains complete files in RAM. For this corpus, added an **opt-in disk execution** to the existing `validate_with_annotations(..., execution='disk')` interface. Its streaming adapter delegates bounded batches to the same lossless/typed parsers; SQLite stores the global candidate graph, UID counts and source degrees. It uses the original `compare`, `_manifest`, `_check_flow`, packet decoder, failure taxonomy and group-comparison semantics. Legacy/default execution, native segmentation and the frozen historical validator are unchanged. Only standard-library dependencies were added.

Candidates require exact normalized 5-tuples/protocol, forward/reverse orientation and recorded-epoch interval overlap. Strong acceptance additionally requires exactly one candidate, source degree one, globally unique publisher UID, original Benign/Malicious label, verified original file fingerprints, and exact packet/IP-byte counters plus exact known bounds. An unset duration is accepted only for an independently replay-verified **single packet** whose start/end coincide with its exact official start. No tolerance, imputed duration, merged UID, consensus label or zero-fill was introduced.

Every accepted native packet has exclusive original ordinal ownership. Full raw-PCAP replay checks endpoint/protocol, observed start/end and **all nine features**, including payload bytes and TCP flag OR. Two independent full linkage executions produce byte-identical deterministic gzip JSONL and JSON reports. Canonical revalidation began while the independent extraction finished; final acceptance waited for both complete extraction hashes and both complete linkage results. No group or label release was accepted from partial outputs.

## Results

| Metric | Count |
|---|---:|
| Original PCAP packets | 6,437,837 |
| Native accepted packets | 6,427,831 |
| Native flow windows | **6,376,882** |
| Official labelled records | 6,378,293 |
| Strong one-to-one links | **6,371,824** |
| Strong original Benign | **16,542** |
| Strong original Malicious | **6,355,282** |
| Ambiguous native flows | 1,062 |
| Other non-strong unique-candidate flows | 3,925 |
| Unmatched native flows | 0 |
| Conflicting source-label candidates | 71 |
| Official records without any native candidate | 2,660 |
| Official records spanning multiple native windows | 2,071 |
| Duplicate official UID extras | 0 |

The strict subset is highly imbalanced: **99.7404% Malicious** by original primary label, with repeated scanning patterns. This is not balanced evaluation coverage or an independent attack-instance count. No balancing, filtering or relabelling was performed.

Strong native coverage: **99.920682%**. Strong counts are disjoint from ambiguous/other non-strong/unmatched/conflicting counts; together they equal the native flow count. Every non-accepted association retains null linked labels. **Numeric training labels remain null even for strong associations.** Candidate presence is not strong acceptance, and unmatched traffic is never assumed Benign.

Native exclusions: `{"fragmented_ipv4_no_reassembly": 96, "non_ipv4_or_unsupported_encapsulation": 7186, "unsupported_transport": 2724}`. Native UTC span: **2018-07-25T08:53:47.741319000+00:00 – 2018-07-26T08:53:15.007148000+00:00**; timestamp resolution **microseconds**. Epochs are compared exactly as integer nanoseconds, retaining original recorded precision; external clock accuracy is unknown. The README contains inconsistent calendar/start text; packet epochs and original annotation epochs, not that prose or filenames, determine correspondence.

### Linkage failures and supporting examples

| Disjoint failure signature | Native windows |
|---|---:|
| ambiguous_interval_and_unknown | 100 |
| ambiguous_many_to_many | 692 |
| ambiguous_multiple_connections | 119 |
| ambiguous_two_known_intervals | 82 |
| ambiguous_two_unknown_durations | 69 |
| conflicting | 71 |
| unique_publisher_connection_spans_native_windows | 3,764 |
| unique_timing_only_disagreement | 161 |

These signatures describe observed correspondence failures, not invented causal/attack relationships. Long publisher intervals versus fixed 90-second native windows, multiple publisher connection attempts within one native window, unknown durations and directional counter/timestamp disagreements are distinguished where supported. They are not repaired or merged. The JSON retains actual original fields and comparison flags for each representative case.

- **unique_publisher_connection_spans_native_windows** — `flow:a291c09f7d34f53c67da8c5d55fd01c0a730697dae88a02a033d097eedc89c5d`; native interval `2018-07-25T09:30:03.118878000+00:00`–`2018-07-25T09:30:03.120374000+00:00`, packet counters `2/0`, 1 candidate(s). UID `CcfURS3zgEMzX0RqTc`: duration `108.421563` s, original packet counters `5/2`, start delta `0` ns, end delta `-108420067000` ns, source degree `2`.
- **ambiguous_many_to_many** — `flow:b5656a703f913b05be13342f9753afcc33bf8b0097af830c5b2afbac13ce0d90`; native interval `2018-07-25T12:54:15.357303000+00:00`–`2018-07-25T12:55:23.211530000+00:00`, packet counters `2/0`, 2 candidate(s). UID `C7nmBs418zZChzD5Z3`: duration `-` s, original packet counters `1/0`, start delta `0` ns, end delta `None` ns, source degree `1`; UID `C23zesOebo2tNsM26`: duration `34.820869` s, original packet counters `2/0`, start delta `-67854227000` ns, end delta `-34820869000` ns, source degree `2`.
- **unique_timing_only_disagreement** — `flow:e0f115f97ba3e802898ed091bc55d6d0eb80abf03b8566388c019c27bb8c6e9b`; native interval `2018-07-25T13:40:19.146163000+00:00`–`2018-07-25T13:40:25.578502000+00:00`, packet counters `7/3`, 1 candidate(s). UID `CDAR9v21AIxhow7Ib2`: duration `6.369631` s, original packet counters `7/3`, start delta `0` ns, end delta `62708000` ns, source degree `1`.
- **ambiguous_multiple_connections** — `flow:ab9d8cdc2cadefcceecd8db5b096ac965da923a7c0e620956f7c1af7ca178db1`; native interval `2018-07-25T13:35:10.009335000+00:00`–`2018-07-25T13:35:25.448817000+00:00`, packet counters `5/0`, 3 candidate(s). UID `CpACuB1Y1dWGBJf9ua`: duration `3.119477` s, original packet counters `3/0`, start delta `0` ns, end delta `12320005000` ns, source degree `1`; UID `CSU2NM3ahMBvznLGG1`: duration `-` s, original packet counters `1/0`, start delta `-7199670000` ns, end delta `None` ns, source degree `1`.

Candidate discrepancies: `{"candidate_count_byte_disagreement": 6077, "candidate_known_end_disagreement": 3368, "candidate_start_disagreement": 3835}`. Native windows with invalid transport checksums: **1**; strong windows among them: **0**. Checksum observations are reported, not silently used as a new acceptance filter or label.

## Evidence chain and reproducibility

`original annotation SHA + UID/data-row/line/byte-offset/raw-record digest → exact correspondence checks → native flow ID + original packet ranges → original PCAP SHA`.

Canonical artifacts are `validation/native-integration-flows-v1/` and `validation/label-linkage-disk-v1/`; corresponding `-repeat` directories are independent repetitions, not independent captures. Association storage is `flow_label_links.jsonl.gz` (gzip timestamp fixed to zero), with source values and complete original record references retained. `validation/reproducibility.json` records all five canonical/repeat file hash pairs. A completed `validation.json` and matching association digest are mandatory; incomplete directories have no acceptance status.

Reusable command: `python -m ml.preprocessing.validate_iot23_disk --pcap <original> --labels <original-labels> --first <native-run-1> --repeat <native-run-2> --provenance <provenance.json> --output <new-dir> --reference <Capture-34-root>`.

## Independence from Capture-34 and suitability boundary

Capture hashes equal: **False**; observed time intervals overlap: **False**. The sources have separate scenario URLs, July versus December 2018 epochs and different README-declared executed binaries. IPs/malware names are context, not labels or proof of physical device identity.

- Exact timestamp/link-type/packet matches: **0**.
- Exact packet byte sequences ignoring time: **0** unique sequences; occurrences left/right **0/0**.
- Exact accepted-flow packet sequences ignoring time: **0** shared sequences.
- Exact nine-feature overlap among strong rows: **6** vectors, Capture-34/Capture-9 flows **830/6,355,601**; source-label-pair vector counts `{"Benign|Benign": 5, "Benign|Malicious": 1, "Malicious|Malicious": 1}`.
- Counter/flag overlap with duration omitted: **9** vectors, Capture-34/Capture-9 flows **1,050/6,355,728**.

Packet identity, capture separation and feature equality are distinct checks. Shared vectors in a small feature space are pattern/collision evidence, not automatically copied capture episodes. Cross-label equal vectors limit discriminative information; preserve original labels and review any collisions before later dataset preparation. No rows were quarantined, relabelled or randomly split here. Shared laboratory/devices/services, templates, unspecified original Zeek build and the lack of exhaustive semantic replay detection remain limitations. Separate capture provenance does **not** establish IID independence or real-network generalisation. Millions of source rows also do not constitute millions of independent attack instances.

**SUITABLE WITH LIMITATIONS** applies only to the verified subset, with these limitations. No automatic train/validation/test role is assigned. Capture-9 now supplies both classes, but Capture-34 plus Capture-9 yields only two attack-bearing groups; Capture-20/8 still have zero strong Malicious links. A three-way binary group-separated split remains blocked. Next: review the strong subset and its overlap limitations, then decide explicitly on a separately versioned subset release and a third independently validated attack-bearing group. No Capture-48 acquisition or model training is authorised by this report.

## Tests and preservation

**410 tests passed**, no failures/skips: preprocessing **146** (including **17 new focused tests**), inference/audit **47**, SOC integration **19**, incidents **167**, pipeline **19**, FTP **12**. Session controls **17/17**, capture replay **7/7**. Focused tests compare decompressed associations byte-for-byte against the existing adapted validator and cover batching, original offsets/values, mixed delimiters, malformed/schema-changing inputs, exact/reverse/unknown-duration joins, ambiguous/conflicting/unmatched records, global duplicate UIDs, unknown labels, rehashed false features rejected by raw replay, repeat gzip determinism and existing group-comparison equivalence.

Full Capture-34 regression preserved all **6,561** saved associations and its **869 Benign / 1,615 Malicious** strong links. The frozen `iot23-capture34-strong-v1` verifier reproduced all **2,484** release records and the original manifest ID. Before/after SHA checks covered **889 pre-existing files**: **888 unchanged**; the sole intentional existing-file edit is the backwards-compatible annotation adapter extension. Historical RF models, datasets, experiments, thresholds, reported results, native extractor, historical validator and frozen subset are unchanged. No model was trained. `git diff --check` and new-file whitespace checks passed.

Files changed: `ml/preprocessing/iot23_annotations.py`, `ml/preprocessing/validate_iot23_disk.py`, `ml/preprocessing/test_validate_iot23_disk.py`, and this Markdown/JSON report pair. Acquired and derived evidence resides under the ignored Capture-9 paths above; no raw data is staged or committed.
