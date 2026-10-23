# IoT-23 Capture-3: third validated capture group

2026-10-19 · `nids-iot23-capture3-validation-v1`

**ACCEPTED / FROZEN WITH LIMITATIONS**, exclusively **4,125** packet-backed strong one-to-one publisher associations (**2,898 Benign / 1,227 Malicious**). This is a third distinct capture/scenario source alongside frozen Capture-34 and Capture-9, not a claim of statistical independence, representative full-capture labels or detection performance. **No model training or split creation occurred.** PCAP RF remains `pcap_unvalidated`.

[Machine-readable results](iot23_capture3_validation.json) contain complete provenance, methods, exact counts, immutable hashes, overlap results, manifests and regression results.

## Selection and acquisition

The existing shortlist placed Capture-48 after Capture-9. Complete Capture-48 annotations were acquired and losslessly parsed: **3,394,338 records**, **3,734 Benign / 3,390,604 Malicious**, including **1,546 supported TCP/UDP Benign** records; no malformed rows. Its original PCAP is **1,222,967,296 bytes** and was **not downloaded**. Capture-48 remains deferred, not accepted or rejected by PCAP evidence.

Before that large acquisition, the already-screened Capture-3's complete **156,103** annotations were audited. Although **144,395** source Malicious records have another same-tuple start within 90 s, the full file contains **7,157 Malicious / 2,279 supported Benign** global-singleton, boundary-possible candidates. This corrects the earlier head/tail excerpt's pessimistic yield expectation; these metadata diagnostics never transfer labels. They justify validating the much smaller original first. Two runs of the saved metadata-screen script reproduce all screening metrics.

Originals/response headers remain under `data/external/iot23/acquisition_20261019/CTU-IoT-Malware-Capture-3-1/`; byte-identical working copies are under `data/external/iot23/CTU-IoT-Malware-Capture-3-1/`. Reused README/directory snapshots preserve source URLs/hashes; README malware hashes are context, never capture hashes or flow labels. Downloads used official HTTPS, exact complete response lengths/ETags and original/copy SHA equality. **No independently published PCAP checksum was established.**

| Source | Bytes | SHA-256 |
|---|---:|---|
| [Original PCAP](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/2018-05-21_capture.pcap) |57,919,772|`c674dc0c8d584fa66e6f00c60df973c5fbacad551c850a76d75ec9952641d00b`|
| [Official conn.log.labeled](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/bro/conn.log.labeled) |24,383,537|`9851009bbca03e15089fa1a356dd4b5eee4a98161a51703626058a0b507f50d0`|

## Method and exact results

Reused unchanged `native-integration-flows-v1`, `native-packet-features-v1`, lossless annotation adapter and `nids-iot23-disk-linkage-v1`. All nine feature semantics, first-observed direction, 90 s active / 240 s idle segmentation and exclusion rules remain unchanged. Both independent extractions and both complete strict linkage executions match **byte-for-byte across all five artifact pairs**.

Candidates require exact normalized tuple/protocol, oriented endpoints and recorded-epoch overlap. Acceptance requires one candidate, source degree one, globally unique UID, unchanged explicit primary label, exact packet/IP-byte counters and exact known bounds. Missing duration remains unknown; only a raw-replay-verified single packet can qualify with an unset duration. No tolerance, merged UID, imputed label, numeric mapping or consensus label is added. Original packet replay verifies ordinal ownership, bounds and all nine native features.

| Metric | Count |
|---|---:|
| Original packets |496,959|
| Native flows |83,756|
| Official records |156,103|
| Official Benign / Malicious |4,536 / 151,567|
| Strong links |**4,125**|
| Strong Benign / Malicious |**2,898 / 1,227**|
| Ambiguous |72,275|
| Other non-strong unique-candidate windows |7,303|
| Unmatched |0|
| Conflicting candidates |53|
| Strong native coverage |**4.9250203%**|
| Duplicate official UID extras |0|
| Official records spanning multiple native windows |67|

All **79,631** rejected native windows remain excluded. Failure taxonomy: **72,166** interval-plus-unknown ambiguities, **46** multiple-connection ambiguities, **63** two-known-interval ambiguities, **1,364** unique publisher connections spanning native windows, **5,939** timing-only disagreements and **53** conflicts. Differences are preserved rather than repaired to improve coverage. Original retained detailed strings: **1,205 `PartOfAHorizontalPortScan`, 19 `Attack`, 3 `C&C`**, plus 2,898 Benign rows with `-`; they are publisher values, not project-inferred classifications.

Native packet exclusions: `{'non_ipv4_or_unsupported_encapsulation': 5658, 'unsupported_transport': 1734}`. **12** native windows, including **11 strong** windows, contain invalid transport checksums. This existing diagnostic is preserved; its cause is unresolved and no checksum repair/filter is silently introduced. Capture-byte integrity and packet-delivery/checksum validity are distinct.

## Independence and overlap

| Reference | Equal capture SHA | Overlapping epochs | Identical packet byte sequences | Shared nine-feature vectors (new/reference flows) | Original-label vector pairs |
|---|---|---|---:|---|---|
| Capture-34 | No | No | 0 | 2 (779 / 559 flows) | `{'Benign → Benign': 1, 'Malicious → Malicious': 1}` |
| Capture-9 | No | No | 0 | 1 (11 / 51 flows) | `{'Benign → Benign': 1}` |

Both comparisons inspect all original raw packets, require actual linktype/byte equality after digest lookup, and preserve original source labels for feature aggregates. Exact timestamped matches are zero, supported by verified disjoint original epoch ranges. Coarse counters/flags with duration omitted and representative vector collisions are in JSON. Whole-flow sequence/semantic replay comparison is explicitly **not performed**; no statistical independence is asserted.

Verified new recorded period: **1526756239958006000–1526886287960915000 epoch ns**, rendered from source packets as May 19–21, 2018, before Capture-9's July 2018 and Capture-34's December 2018 periods. Capture-3 README describes a different execution/binary and endpoint context (`192.168.2.5`); different names/IPs do not prove different physical hardware. Shared Stratosphere laboratory, RPi devices, services, traffic templates and repeated patterns remain dependencies. The filename date was not used as a label or timing join.

The completed Capture-34 comparison is preserved with its exact execution-source snapshot. An incomplete initial Capture-9 comparison had no safe completed checkpoint; only that new read-only audit was restarted after profiling found redundant per-row digest/UTC revalidation. Frozen-source byte pins already establish that validation. The optimized path retains actual source hashes before/after, original IDs/membership/counts and packet/feature equality; unfrozen candidates retain full record checks. **Capture-9 extraction/linkage was never rerun.**

## Frozen release and provenance

Version: **`iot23-capture3-strong-v1`**, at `data/external/iot23/subsets/iot23-capture3-strong-v1/`.

- `records.jsonl.gz`: exactly 4,125 records; two complete builds are byte-identical. SHA-256 `2afc7174be5d46e3e0a42383420a668b0ddb47c2c47c2625e9ca3278e12a7d8d`. Each row preserves native/official identities, original labels and annotation bytes/byte references, timestamps/tuples, original packet ranges and native features.
- `manifest.json`: source URLs and PCAP/annotation hashes, source-artifact pins, extractor/schema/linkage versions, code hashes, record-file digest/counts, exclusions, selection/checksum summaries and null partition policy. Per-record evidence fields are in the pinned record file. ID `subset:sha256:4ff25a399aa006a362ff0b2e2c8ab5808cf97f244639e7bee4386e3e54a2b76b`.

The thin `freeze_iot23_group_subset` wrapper reuses the unchanged original freezer, preserves record bytes/schema and updates only inherited capture-specific planning text plus a pinned per-source validation summary. Both wrapper/upstream provenance are recorded; existing Capture-34/9 sources and manifests remain unchanged. Completion is written last, outputs refuse overwrite, raw/derived evidence remains Git-ignored. A separate full release scan verifies all 4,125 unique native/publisher identities, original annotation bytes, labels/provenance, gzip CRC, record digest and manifest identity.

Trace: **subset row → official SHA/UID/data-row/line/byte offset + saved link ordinal → native flow ID/packet ranges → original PCAP SHA**.

Reproduce with the existing runtime into an unused directory:

```bash
venv/bin/python -B -m ml.preprocessing.freeze_iot23_group_subset \
  --scenario data/external/iot23/CTU-IoT-Malware-Capture-3-1 \
  --output /tmp/new-iot23-capture3-strong-v1 \
  --release-version iot23-capture3-strong-v1 \
  --expected-benign 2898 --expected-malicious 1227
```

## Scope, strategy readiness and remaining limits

**Yes: proceed to a documented final capture/group strategy**, using three frozen attack-bearing sources with both classes. **No partition roles/files or training are created here.** Each new class exceeds the existing preferred 200-per-class planning target; this does not prove independent attack-instance counts or sufficient deployment coverage.

Selection bias is large: retains **63.8889%** of official Benign and **0.80954%** of official Malicious records. Original annotation Malicious prevalence **97.0942%** becomes **29.7455%** in retained rows. This reflects strict linkage selection, not balancing. Do not claim representative Capture-3 prevalence, full-capture detection accuracy, calibration, IID independence or real-network generalisation.

Before any fitting, explicitly address exact/coarse feature collisions and semantic duplicate uncertainty, assign whole connected capture/scenario groups, keep all copies/repeats together, preserve chronology/context limits and reserve the final holdout. Use only the versioned native feature contract as predictors: IDs, UIDs, capture/label/source metadata, IPs and timestamps are provenance, not predictors. Do not random-row split or alter labels to remove collision concerns. No additional large download or ML experiment is needed solely to inflate this subset.

## Tests and preservation

**464 Python tests passed:** preprocessing 188 (including 28 new tests), inference/audit 47, integration 19, incidents 167, pipeline 19, FTP 12, application/API 8 and launcher 4. New tests cover source/frozen pins, actual byte equality despite forced digest collision, original-label feature aggregates, deterministic comparisons, fail-closed malformed/integrity inputs, frozen-only validation reuse, unchanged release bytes, metadata provenance and publication failures. Existing Python 3.14 SQLite ResourceWarnings from the source-pinned upstream freezer appeared in fixtures; tests pass and that historical release implementation is unchanged.

Browser/session/replay checks were not rerun because their components were not changed. Source-data/root snapshot checks confirm all **750 audited pre-existing files** unchanged before the explicit status notes. Existing models, historical datasets/results/experiments, both frozen subsets, native extractor/adapter/linkage algorithms and SOC implementation remain unchanged. `git diff --check` and whitespace checks for all added/updated source and documentation files pass.

Added code/tests: `compare_iot23_validated_groups.py`, `test_compare_iot23_validated_groups.py`, `freeze_iot23_group_subset.py`, `test_freeze_iot23_group_subset.py` under `ml/preprocessing/`. Added this Markdown/JSON report; only focused current-status notes update the group/screening/frozen-source documentation. Ignored data includes acquired raw evidence, screens, deterministic extraction/linkage/comparison outputs and the two release files. No training, splitting, staging or commits occurred.
