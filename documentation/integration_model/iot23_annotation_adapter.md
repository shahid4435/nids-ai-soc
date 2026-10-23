# IoT-23 lossless annotation adapter

2026-10-18 · `iot23-lossless-annotations-v1`

**Annotation parsing is ready for Capture-8 and Capture-20. Neither capture is accepted as a dataset group, and no model was trained.** The original PCAPs, authoritative acquisition fingerprints, packet/flow linkage and group independence still require validation.

## Discovered formats

Inspected the complete local official annotation snapshots, not scenario filenames:

| Capture | Records parsed | Original Benign / Malicious | Structural / typed errors |
|---|---:|---:|---:|
| 8 | 10,403 | 2,181 / 8,222 | 0 / 0 |
| 20 | 3,209 | 3,193 / 16 | 0 / 0 |
| 21 | 3,286 | 3,272 / 14 | 0 / 0 |
| 42 | 4,426 | 4,420 / 6 | 0 / 0 |

All four snapshots declare `#separator \x09` and 21 tab columns: 20 ordinary fields followed by the literal composite header `tunnel_parents   label   detailed-label`. Its type declaration is `set[string]   string   string`. The final data column similarly appends three values separated by **exactly three spaces**. This represents 23 logical fields. Ordinary tabs alone cannot separate the two labels. All 21,324 records pass the existing typed parser after normalization.

Capture-34 instead has 23 separate tab columns, ending in `tunnel_parents`, `label`, `det_label`. The adapter supports both layouts without changing the frozen legacy parser. All four candidate snapshots contain **no literal quote characters, backslashes or empty scalar fields**; those cases are covered separately by focused tests rather than claimed as observed traffic.

The complete results, input hashes, field order and exported-file hashes are in [iot23_annotation_adapter_validation.json](iot23_annotation_adapter_validation.json). The earlier [group assessment](iot23_independent_groups.json) remains a historical snapshot: its annotation-parser blocker is superseded by this validation; its unaccepted group status remains applicable.

## Preservation and validation rules

Implementation: `ml/preprocessing/iot23_annotations.py`.

- Require explicit tab separator, consistent field/type counts and unique names. Reject duplicate declarations, schema changes after data, unsupported composite headers and alias collisions.
- Expand only the observed appended tail. Normalize the **field name** `detailed-label` to the existing parser's `det_label`, retaining the original name and alias mapping. Every value remains the same string; no decoding, stripping, numeric label mapping, category-derived label or missing-value replacement occurs.
- Preserve ordered declared tab values, ordered expanded source values, normalized values, original comments and headers, exact raw record bytes/base64, line endings, physical line numbers, data-row numbers, byte offsets/lengths and SHA-256 identities. `reconstruct()` recovers the original file byte-for-byte, including malformed records. Revalidate the normalized document against those original bytes before use.
- Keep literal empty strings, `(empty)` and `-` distinct. Adjacent three-space separators can represent an empty tail field; ordinary empty tab fields are retained. Empty required numeric/identity fields fail the unchanged typed parser rather than being filled.
- Preserve literal quotes and textual escapes such as `\x09`, `\x20` and backslashes. No CSV quoting convention is declared or observed. A quoted value containing an actual tail delimiter is explicitly rejected as ambiguous; CSV-style unquoting or guessed escape conventions are not applied. Encoded delimiter text remains text, not a separator.
- Reject extra/missing columns, non-multiple-of-three delimiter runs, undecodable UTF-8 and ambiguous quoted delimiters. Do not trim a four-space separator into a valid three-space separator. Every structurally rejected physical record remains in `issues` with its original bytes and location.
- Any structural issue blocks the entire file from linkage. Typed failures are diagnosed using the existing strict parser and report source line/data-row/reference. Failed exports retain an audit document but produce **no normalized TSV**. CLI failure exits with status 2. No bad record is silently skipped to salvage an accepted dataset.

`parse_annotations()` returns a lossless document with structural diagnostics. `read_for_linkage()` delegates timestamp, endpoint, port and counter handling to `validate_iot23.read_labels`, then attaches original record provenance. Its return shape is the existing `(rows, fields, types)` interface, with additional provenance on each row. Protocols outside the native extractor's scope remain visible; Capture-21's ICMP record is parsed, not reclassified or silently turned into TCP/UDP.

## Export and integration

```bash
venv/bin/python -B -m ml.preprocessing.iot23_annotations \
  --source data/external/iot23/candidate_metadata_20261018/CTU-IoT-Malware-Capture-20-1/conn.log.labeled \
  --output /tmp/new-capture20-annotations
```

Output refuses overwrite. `annotations.json` contains the lossless document and diagnostics; `normalized.tsv` is emitted only when structural and typed checks pass. Source originals are never written. Full exports for Capture-8 and Capture-20 are preserved under:

`data/external/iot23/annotation_adapters/iot23-lossless-annotations-v1/<scenario>/`

Both complete exports reproduce byte-for-byte in fresh directories, and every normalized value matches its ordered original value. Capture-21/42 were also fully parsed twice, without treating that as acquisition or acceptance of their PCAPs.

For future PCAP validation, use the callable bridge:

```python
from ml.preprocessing.iot23_annotations import validate_with_annotations

report = validate_with_annotations(
    pcap, original_annotations, first_extraction_dir, repeated_extraction_dir,
    original_provenance_json, new_output_dir,
)
```

The bridge first checks the **original annotation SHA** against the existing original provenance's `publisher_labels_sha256`. It then derives a temporary normalized TSV and passes its expected digest to the unchanged linkage engine. That temporary digest is explicitly recorded as **adapter-derived, not publisher-supplied**; no publisher fingerprint is invented for an unavailable original PCAP. The engine still checks original capture integrity, extraction determinism, exact tuple/time/counters, UID uniqueness, candidate degrees and raw packet evidence.

On output, the bridge restores original source-file SHA/data-row references, physical lines and original field names/values, while recording normalized fields and derivation hashes separately. It uses a new adapted-validation schema, so it does not overwrite or masquerade as the old Capture-34 results. `group_acceptance=not_assessed`, `training_ready=false` and PCAP ML `pcap_unvalidated` remain explicit. Original inputs are checked for changes during processing.

This composition keeps `validate_iot23.py`, the deterministic extractor and `freeze_iot23_subset.py` unchanged, preserving the source hashes pinned by `iot23-capture34-strong-v1`. The old freezer remains the frozen release's implementation; accepting and releasing new groups is a later task. Normalized TSVs are derived views, not independently authoritative annotation files: use the bridge with original provenance, not a copied normalized file presented as publisher evidence.

## Remaining limits and next step

Only the two demonstrated schema layouts are supported. Unknown quoting dialects, multiline records and alternate separators need explicit validation before support is added. Typed validation retains the old parser's semantics. No connection segmentation, timing tolerance, checksum policy, fragmentation behavior, matching gate or source label was changed.

Capture-8 and Capture-20 can now proceed to **PCAP linkage validation through the bridge** once their originals and trustworthy provenance are obtained. Parsing also succeeds for 21/42, but their documented class-coverage/provenance limitations remain. No candidate linked-flow counts are claimed; no candidate PCAP was processed in this task. Capture-20 still has only 16 source Malicious records before linkage. Cross-capture duplication, session origins, independence and class coverage must be established before any train/validation/test group is accepted.

## Regression and preservation

Baseline preprocessing **101/101** passed. Final results: preprocessing **120/120**, inference/audit **47/47**, SOC integration **19/19**, incident/SOC **167/167**, pipeline **19/19**, FTP **12/12**: **384 tests passed**, no skips. Controls **17/17** and capture replay **7/7** passed. The 19 new tests cover normal and mixed formats, empty values, literal quotes/escapes, ambiguous delimiters, malformed UTF-8/widths, CRLF/no-final-newline, schema/alias collisions, tampering, deterministic exports, semantic diagnostics, real publisher excerpts and bridge provenance/digest checks.

Full Capture-34 bridge regression retains **2,484 strong links: 869 Benign / 1,615 Malicious**. The original frozen subset passes its unchanged evidence-backed verifier with its original manifest ID and bytes. No historical ML artifacts/results, official annotations, existing extraction/linkage code, frozen manifests or SOC behavior changed. Before/after hashes check all pre-existing files; only the explicitly updated group documentation differs. `git diff --check` and new-file whitespace checks pass. No training, staging or commits.

Added: adapter, focused tests, two small verbatim publisher excerpts plus fixture provenance, this document, the machine-readable validation report and ignored derived exports. Updated: the parsing-status note and resolved prerequisite in `iot23_subset_and_groups.md`. Historical audit/results JSON files remain unchanged.
