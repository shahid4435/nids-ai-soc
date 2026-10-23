# Capture-9 frozen strong-link subset

**Dataset-readiness update:** [Capture-3 is now a third accepted/frozen strong source](iot23_capture3_validation.md). Capture-9’s frozen bytes and original results below remain unchanged; the previous third-group blocker is resolved for strategy planning, not for training or implicit split acceptance.

Release: `iot23-capture9-strong-v1`. This is a labelled source for the **separate integration RF dataset**, not a trained model or an accepted train/validation/test partition. Historical PCAP RF inference remains `pcap_unvalidated`.

## Location and membership

`data/external/iot23/subsets/iot23-capture9-strong-v1/` contains:

- `manifest.json`: content-derived release identity, exact counts, source fingerprints, acquisition provenance/URLs, extraction/annotation/linkage contracts, source-code hashes, exclusions, runtime and record-file digest.
- `records.jsonl.gz`: canonical JSONL, original native-flow order, deterministic gzip (empty filename, zero modification time, level 1).

Only the completed [Capture-9 validation](iot23_capture9_validation.md)'s `strong_one_to_one_publisher_link=true` associations qualify: **6,371,824 records**, **16,542 Benign / 6,355,282 Malicious**. Exclude **1,062 ambiguous, 3,925 other non-strong, 71 conflicting and 0 unmatched** windows. No numeric label mapping, balancing, filtering for model performance, label reinterpretation or new acceptance tolerance is performed.

Each record retains its versioned record ID, scenario/capture ID, native flow ID and source ordinal, complete native flow (oriented endpoints/protocol, epoch bounds, original packet ranges, all nine features and schema/extractor versions), publisher UID, original primary/detailed labels, full original/normalized annotation fields, original annotation bytes/base64/digest/byte offset/line/data-row, correspondence checks/direction/source degree and saved-linkage reference. Partition is always null.

Traceability: **subset row → annotation SHA/UID/line/data-row/byte offset + saved association ordinal → native flow ID/original packet ranges → original PCAP SHA**. Unset official duration remains unknown; session completeness is not invented.

## Reuse and integrity gates

The new `ml.preprocessing.freeze_iot23_validated_subset` release path streams existing disk-validator artifacts. It does **not** call extraction, graph construction or packet replay. The existing Capture-34 freezer and its frozen release remain unchanged.

Before writing, it verifies actual SHA-256/size fingerprints against the completed validation, extraction, acquisition and independent-repeat evidence. All five canonical/repeat artifact pairs must still match. Original validated extractor, annotation adapter and validator code hashes must match. A missing completion report, changed source or unexpected class count rejects release creation.

During selection it checks native/association identity and schema in lockstep, verifies every included annotation's exact original bytes and record digest against its pinned source log, rejects inconsistent labels/checks, and uses a temporary disk-backed uniqueness index for native IDs and publisher UIDs. Final totals, source statuses and detailed-label counts must reproduce the saved report. Inputs are checked for concurrent mutation. The native stream is rehashed while read. A completion manifest is written **last**; a directory without it is incomplete and must not be used. Existing output directories are never overwritten.

No wall-clock creation time, temporary location or absolute checkout path enters output identity. Creation metadata records the content-derived generation method and original acquisition date. Source versions and Python/zlib runtime are pinned; compression-byte reproducibility across different runtimes is not claimed.

## Reproduce

Use the repository runtime and an unused output directory:

```bash
venv/bin/python -B -m ml.preprocessing.freeze_iot23_validated_subset \
  --scenario data/external/iot23/CTU-IoT-Malware-Capture-9-1 \
  --output /tmp/new-iot23-capture9-strong-v1 \
  --release-version iot23-capture9-strong-v1 \
  --expected-benign 16542 --expected-malicious 6355282
```

Compare both generated files byte-for-byte with the frozen release. A failed build intentionally has no completion manifest; use a fresh output directory after resolving the reported error. Derived data stays under the existing Git-ignored `data/` policy; no large evidence file is committed. The machine-readable [release verification](iot23_capture9_frozen_subset.json) records final digests and independent generation results.

## Limits and next stage

Capture-9 remains **suitable with limitations**: 99.7404% Malicious, repeated scan patterns, selected native IPv4 TCP/UDP scope, shared laboratory dependencies and previously reported cross-label feature collisions. The publisher-origin fingerprints are verified acquisition hashes, **not independently published checksums**. Millions of rows do not establish millions of independent attacks or deployment accuracy.

The frozen source can be used in later dataset preparation. Training remains **NO**: only Capture-34 and Capture-9 currently provide validated attack-bearing groups, and no three-way binary capture-separated partition has been accepted. No split or RF training is performed here. Next: resolve the third independent attack-bearing-group prerequisite and review the documented overlap constraints before explicitly approving capture-group dataset preparation.

## Completed release verification

Two complete independent streaming builds are byte-identical for both files.

- Manifest ID: `subset:sha256:149aca17fa4af35a9f21a10d4fccdd8e84363cd7b9745034257111bca712e3d2`
- Record-file SHA-256: `868200a39e30b05b1bd34d38d34438ad8bf37475c632f2031124f14c0461e01d`
- Compressed record-file bytes: **2,989,714,576**
- Exact records: **6,371,824**; original labels: **16,542 Benign / 6,355,282 Malicious**.

**436 Python tests passed**: preprocessing 160 (including 14 new focused tests), inference/audit 47, integration 19, incidents 167, pipeline 19, FTP 12, application/API 8 and launcher 4. **10 Node theme tests**, **17/17 session controls**, **7/7 capture replay checks** and the existing browser regression passed (two full workflows, 40 theme/page/viewport checks, zero application console errors).

Focused tests cover exact membership/counts, original labels and full provenance, two-build byte determinism without validator calls, no-overwrite behavior, missing completion/source/repeat corruption, wrong counts, non-strong/conflicting exclusion, raw annotation byte-range verification, inconsistent labels and duplicate identities without a completion manifest.

The original Capture-34 evidence-backed verifier reproduced its original manifest ID and all 2,484 records. Before/after fingerprints confirm all **744 audited pre-existing files** unchanged before the two intentional Markdown status notes. Historical datasets/models/results, native extractor, annotations, validation outputs, frozen Capture-34 subset and SOC implementation are preserved. No extraction/linkage rerun on Capture-9, no model training and no split creation occurred.

`git diff --check` and whitespace checks for all six added/updated source/documentation files passed.

Added: `ml/preprocessing/freeze_iot23_validated_subset.py`, `ml/preprocessing/test_freeze_iot23_validated_subset.py`, this Markdown report and its JSON companion. Updated only the release-status notes in `iot23_capture9_validation.md` and `iot23_subset_and_groups.md`. The two ignored release artifacts are `manifest.json` and `records.jsonl.gz` under the release directory above.
