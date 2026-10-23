# UNSW-NB15 original CSV ingestion and linkage validation

Version: `nids-unsw-csv-linkage-audit-v1`, 2026-10-17.

**Decision: schema and diagnostic matching are feasible; authoritative PCAP-to-label assignment is not yet established.** All four supplied CSVs are readable, contain explicit benign/attack labels and expose the necessary endpoint/protocol/time fields. A reproducible comparison found candidate correspondences to `1.pcap`, but leaves every native flow unlabelled. No model was trained and no source data was cleaned or rewritten.

## Ingestion, completeness and provenance

Located **`/Users/shahidfarooqmalik/Downloads/OneDrive_2_17-10-2026.zip`**, containing exactly the four requested CSVs. Extracted with exclusive file creation into **`data/external/unsw_nb15/csv/`**. Original ZIP preserved; no existing metadata, captures, extraction artifacts or historical ML files were overwritten. Every member was read to EOF with ZIP CRC verification; extracted size and SHA-256 match the corresponding decompressed ZIP member. This verifies local completeness/integrity, not an independently authenticated publisher release.

| CSV | Bytes | Physical data records | Source Label=0 | Source Label=1 |
|---|---:|---:|---:|---:|
| `UNSW-NB15_1.csv` | 168,979,718 | **700,001** | 677,786 | 22,215 |
| `UNSW-NB15_2.csv` | 165,221,021 | **700,001** | 647,252 | 52,749 |
| `UNSW-NB15_3.csv` | 154,588,103 | **700,001** | 542,576 | 157,425 |
| `UNSW-NB15_4.csv` | 97,588,754 | **440,044** | 351,150 | 88,894 |
| Total | 586,377,596 | **2,540,047** | **2,218,764** | **321,283** |

All records have **49 fields and no header**. Each first row is data and was retained. Column names come from the ordered local feature dictionary; using a default header-inference reader would silently lose real records.

The last row of each of files 1, 2 and 3 is an **exact 49-field duplicate** of the first row of the next file. Those three benign-labelled boundary repetitions explain the difference from the description/LIST_EVENTS total: excluding only these observed repetitions gives **2,540,044 records / 2,218,761 source Label=0 / 321,283 source Label=1**. No rows were deleted. This boundary check is not an exhaustive global duplicate/leakage audit.

Full hashes, raw category/protocol distributions, blank-field counts and anomaly counts are in [unsw_nb15_csv_validation.json](unsw_nb15_csv_validation.json). Category whitespace and `Backdoor`/`Backdoors` variants are preserved. Labels were read exclusively from the supplied `Label` field, never inferred from categories or filenames. No unsupported binary Label values or Label/category blankness contradictions were observed.

## Relevant schema and matching keys

| One-based columns | Source fields | Native counterpart / limitation |
|---|---|---|
| 1–4 | `srcip`, `sport`, `dstip`, `dsport` | First-observed native endpoints; publisher direction unverified |
| 5 | `proto` | Explicit `tcp→6`, `udp→17` comparison only |
| 7 | `dur` | Source duration; not substituted for native packet timing |
| 17–18 | `Spkts`, `Dpkts` | Direction-aware count corroboration, not automatic semantic equivalence |
| 29–30 | `Stime`, `Ltime` | Integer recorded times versus precise native epoch nanoseconds |
| 48–49 | `attack_cat`, `Label` | Source annotations; never copied into native assigned labels |

No CSV field identifies a PCAP filename/hash, capture group, native flow ID or packet membership. The dictionary's original `ct_src_ ltm` spelling is retained. Other protocols occur, including ICMP and ARP; some non-transport port-like fields use hexadecimal strings. They are not coerced into TCP/UDP. Decimal or explicit `0x` port forms are parsed only within the supported TCP/UDP comparison scope, while retaining raw values.

These 49 published fields include two labels and broader Argus/Bro/custom-processing outputs. The deterministic extractor's **nine native numeric features** are a separate contract, not a 49-field reproduction. Native IP bytes, packet populations and 90-second capture-time windows must not be silently equated to publisher transaction bytes, loss statistics or rolling-connection features.

## Time and segmentation differences

The CSVs record integer `Stime/Ltime`; the native extractor retains microsecond capture precision as nanoseconds and explicit UTC. Source clock alignment, rounding and interval inclusion remain undocumented locally. The comparison uses disclosed uncertain intervals **`[Stime, Ltime+1)` seconds**, with no clock offsets or tolerance tuning.

Do not reconstruct fractional times from `dur`. For example, `UNSW-NB15_2.csv` data-row **6427** records TCP `dur=58.224754` while `Stime=Ltime=1421956155`. The scan found **4,265** rows where duration differs by more than one from the integer span if interpreted in seconds; these are diagnostic discrepancies, not silently corrected rows. Same-second positive durations alone are normal precision limitations.

Native orientation is first-observed; publisher transaction direction/termination is not proven. Native windows may split or combine source transaction records, and shard boundaries may cut sessions. CSV file boundaries are not independent capture groups: exact boundary repetitions already demonstrate overlap, and file 2 spans both collection periods.

## Reproduced PCAP→CSV candidate comparison

The new **`ml.preprocessing.audit_unsw_csv`** utility reuses existing native manifest/schema/integrity checks. It verifies `1.pcap`'s actual SHA-256, reads all four CSVs and compares all **43,372 persisted native flow windows**, without changing the extractor or re-extracting packets. Matching requires explicit IPv4 TCP/UDP endpoint/protocol equality and recorded interval overlap; forward/reverse candidates are kept distinct. Every candidate preserves file SHA-256 + one-based CSV data-row, raw matching fields, source Label/category and supporting diagnostics.

| Native-flow result | Count |
|---|---:|
| No source candidate (`unmatched`) | **32,912** |
| One source candidate (`unique_candidate`) | **10,304** |
| Multiple candidates with same source Label | **156** |
| Candidates with differing source Labels | **0** |

All **10,460** flows with candidates link diagnostically to records in **`UNSW-NB15_2.csv`**; the other files supply no native-flow candidates under this policy. There are **10,687 distinct candidate source rows**. Source-label occurrences among candidate edges are **9,776 with source Label=0** and **911 with source Label=1**; these are not assigned flow labels.

Among one-candidate flows, **6,616** also have equal floored start/end seconds **and** direction-aware packet counts: **6,361** source Label=0 candidates and **255** source Label=1 candidates. This is useful corroboration and a more defensible starting point than GT-only overlap. It is still not proof of capture/packet membership. `floor_time_bounds_equal` is a bucket comparison, not exact timestamp equality; **zero** candidate records equal both native epoch endpoints numerically at full precision.

**Assigned labels: zero.** Every output explicitly has `assigned_label=null`, including unique and corroborated candidates. Nonmatches remain unknown, never benign. The absence of binary conflicts in this search does not certify label correctness or exhaustiveness.

## Feasibility, benign coverage and remaining blockers

The dataset now demonstrably contains **explicit per-record benign annotations**, and this PCAP has candidate correspondences to both source binary classes. That resolves the earlier absence of original labelled flow CSVs. It does **not** yet establish complete benign coverage of this capture or an accepted training join.

Remaining prerequisites:

1. Validate publisher release/capture provenance and row-to-packet membership, including direction, clock and transaction-boundary policy.
2. Investigate unmatched and ambiguous windows, partial source transactions and duration/time discrepancies. Do not force a best match or treat a nonmatch as normal.
3. Establish a strict, separately reviewed assignment policy with rejection/ambiguity rules before transferring any source Label; do not tune offsets or matching thresholds to manufacture coverage.
4. Audit duplicate/shared capture or attack-instance groups before isolated training/validation/test partitions. One PCAP and four CSV chunks do not establish independent groups.

**Training cannot start from this audit.** No binary labels, split, model or prediction was created; historical PCAP ML remains `pcap_unvalidated`.

## Reproduction and tests

The comparison was run twice over all source records and native flows; **`comparison.json` and `candidate_links.jsonl` are byte-identical**. Canonical artifacts are persisted under:

`data/external/unsw_nb15/validation/csv-linkage-audit-v1/1-pcap/`

The read-only comparison command, with a fresh output directory, is:

```bash
venv/bin/python -B -m ml.preprocessing.audit_unsw_csv \
  --csv data/external/unsw_nb15/csv/UNSW-NB15_1.csv data/external/unsw_nb15/csv/UNSW-NB15_2.csv data/external/unsw_nb15/csv/UNSW-NB15_3.csv data/external/unsw_nb15/csv/UNSW-NB15_4.csv \
  --dictionary data/external/unsw_nb15/metadata/UNSW-NB15_features.csv \
  --extraction data/external/unsw_nb15/validation/native-integration-flows-v1/1-pcap/extraction \
  --pcap data/external/unsw_nb15/pcap/1.pcap \
  --output /tmp/new-unsw-csv-comparison
```

**320 tests passed**: preprocessing **56** (including **9 new** CSV-audit tests), inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12**. Session controls passed **17/17**; capture replay passed **7/7**. No skips reported. New tests cover headerless first-row retention, raw labels/provenance, forward/reverse/protocol keys, unmatched/duplicate/conflicting candidates, time uncertainty, explicit hexadecimal ports, malformed rows and deterministic repeated output.

Before/after SHA-256 verification confirmed **all 705 pre-existing project files unchanged**, including metadata, `1.pcap`, historical ML datasets/models/results, the deterministic extractor and working SOC sources. Original ZIP hash was rechecked and remains unchanged. Only the four extracted CSVs, new read-only audit/test modules, this new document/JSON and versioned comparison artifacts were added. `git diff --check` passed. No labels were assigned, model trained or historical results modified.
