# UNSW-NB15 `1.pcap`: deterministic extraction and label validation

Current stage: `nids-unsw-native-validation-v1`, 2026-10-17.

**Extraction reproducibility: PASS for the complete capture. Training readiness: NO.** The new native integration path fixes nondeterminism, protocol and timestamp handling. Authoritative flow-label membership and benign coverage remain unresolved; the local metadata cannot establish them. No binary labels or model predictions are assigned.

## What changed and why

The legacy `ml/preprocessing/pcap_to_cic.py` and installed CICFlowMeter are SHA-pinned by the historical compatibility assessment. Editing either would invalidate that historical evidence. They remain byte-for-byte unchanged. The corrected entry point is the separately versioned **`ml.preprocessing.deterministic_flows`**, with a narrow native schema; the historical RF and SOC pipeline are not redirected or enabled for PCAP inference.

The integration path avoids the defective asynchronous session manager and exports nine explicitly defined packet facts rather than copying 76 uncertified CICFlowMeter fields. This is a small standalone offline extractor, not a model, new classifier or recreation of UNSW's Argus/Bro/custom feature set. Historical schemas, datasets, results and thresholds remain frozen.

## Full-capture results

Source: `data/external/unsw_nb15/pcap/1.pcap`, 2,000,000,048 bytes, Linux cooked v1 / linktype 113, microsecond PCAP resolution. Capture SHA-256:

`dd31911957f744eaa96da6c3b10237d622c3d2e3f33c8f8a1f12c894b31309ac`

| Result | Both complete runs |
|---|---:|
| Packets read | 3,526,992 |
| Packets accepted | 3,525,482 |
| Flow windows emitted | **43,372** |
| TCP flow windows (`protocol=6`) | 31,964 |
| UDP flow windows (`protocol=17`) | 11,408 |
| Fragmented IPv4 packets excluded | 18 |
| Invalid/short IPv4 packets excluded | 3 |
| Non-IPv4/unsupported encapsulation packets excluded | 645 |
| Unsupported transport packets excluded | 844 |

Accepted packets plus **1,510 exclusions** exactly equal packets read. Every accepted original packet ordinal belongs to exactly one flow window; emitted directional packet totals equal accepted packets. Flow JSONL, numeric CSV **and manifests are byte-identical across both full runs**. The flow JSONL SHA-256 is `4963e8f3735b868dcd13bdacdedb3168fbdfb58b47960f29ddc6d24212d5b279`; numeric CSV is `d378f61768db7b4dfc15fc9ae78d7cf80ad5a3120767c239cbdbc290c608fbf4`.

The previous stage's first-10,000-packet legacy runs produced 887 versus 986 rows; those observations are preserved in the JSON's `previous_validation`. They are not comparable flow populations to this full-file native extraction and have not been relabelled as historical model results.

## Protocol, timing and flow contract

- Read IPv4 protocol **from the IP header**; include it in the bidirectional endpoint key. TCP and UDP with identical addresses/ports remain separate. SLL EtherType 2048 is never exported as transport protocol.
- Preserve original integer epoch nanoseconds (microsecond PCAP values scale exactly by 1,000) and render UTC with nine fractional digits and an explicit offset. No host timezone, float epoch conversion or rounding is used for packet timing. Recorded range is **2015-02-18 00:23:27.658518–01:06:29.716605 UTC**; capture-clock accuracy and publisher clock alignment remain unknown.
- Process packets in original order, with no wall-clock thread. Fail closed on backwards timestamps or malformed/truncated containers. Count packet-level exclusions; do not zero-fill unsupported packets.
- First-observed direction defines forward/reverse. Expire before a packet at a capture-time active boundary of **90 seconds** or idle boundary of **240 seconds**; the shorter active bound governs this version. Equal deadlines use stable creation order; EOF flushes by creation order. These are declared integration windows, **not proven TCP sessions** or publisher flow boundaries. FIN/RST remain flag observations; EOF/shard boundaries may cut sessions.
- Preserve `capture_id`, stable content-derived `flow_id`, endpoints, protocol, start/end epoch/UTC and inclusive original `packet_ranges`. Each range resolves to `<capture_id>#packet=<1-based original ordinal>`.

Schema `native-packet-features-v1` has this exact ordered predictor list:

`duration_seconds`, `fwd_packets`, `bwd_packets`, `fwd_ip_bytes`, `bwd_ip_bytes`, `fwd_payload_bytes`, `bwd_payload_bytes`, `fwd_tcp_flag_or`, `bwd_tcp_flag_or`.

Duration is last-minus-first recorded time in seconds. Counts are packets; IP bytes use IPv4 total length including IP/transport headers, excluding link headers/padding. Payload uses TCP header length or UDP declared length. Flag values are ORs of low eight TCP flag bits; UDP is explicitly zero. These definitions are tested against known packets, including IP options and link padding. They are not silently substituted for unavailable legacy fields. CSV contains `flow_id` plus these nine columns; identity/provenance and labels are not predictors. No RF artifact consumes this schema yet.

Supported: classic PCAP, Ethernet or Linux cooked v1, unfragmented IPv4 TCP/UDP. PCAPNG/other link types fail explicitly; IPv6/VLAN/other encapsulations and transports are outside this version. Fragments are not reassembled. No claim of universal packet support is made.

## Reproducible label search and its limits

`ml.preprocessing.unsw_labels.AnnotationIndex` reads and hashes the unchanged GT CSV, retaining original data-row references. `ml.preprocessing.validate_unsw_capture` checks both extraction manifests/hashes, CSV-to-JSONL feature consistency, IDs, UTC/epoch semantics, counts and packet lineage, then persists GT search results. Repeating this search produced identical `label_links.jsonl` bytes.

The local GT offers attack descriptions and TCP/UDP tuple/time keys. The search checks explicit oriented and reversed keys separately, interpreting integer GT times as uncertain **`[start second, last second + 1)`** bounds. This is a disclosed search convention; publisher clock alignment, rounding, direction and flow segmentation are **not authoritatively established**. Even complete containment is not accepted as a label. Flow-span overlap does not prove every member packet belongs to an annotated attack.

| Search status | Flow windows | Interpretation |
|---|---:|---|
| `unmatched` | **42,525** | No diagnostic candidate; remains unknown, never benign |
| `candidate` | **813** | One GT-row candidate; membership unverified |
| `ambiguous` | **9** | Multiple category/subcategory-consistent candidates |
| `conflicting` | **25** | Multiple candidates with differing categories/subcategories |

The conflicting status describes candidate annotations, not confirmed contradictory binary ground truth or malicious intent. **883 distinct GT row references** support the search results; these are not 883 independently labelled flows. All **43,372** result records have `binary_label=null` and `accepted_label=false`.

**Benign coverage: UNRESOLVED.** GT contains attack records; LIST_EVENTS gives aggregate normal counts, not individual benign flow annotations. Neither absence of a GT match, filename, service port nor rule output establishes normality. Original labelled flow rows and an authoritative capture/flow membership policy remain absent. The local files support a reproducible evidence-linked candidate search, **not a completed authoritative PCAP→flow→binary-label mapping**.

## Persisted artifacts and entry points

New artifacts live under:

`data/external/unsw_nb15/validation/native-integration-flows-v1/1-pcap/`

- `extraction/flows.jsonl`, `features.csv`, `manifest.json`: canonical complete extraction.
- `label_search/label_links.jsonl`, `validation.json`: all unmatched/candidate/ambiguous/conflicting records and provenance summary.

Each candidate retains GT SHA-256 + `#data-row=N`, flow ID and capture ID. The chain is `candidate → flow → packet ranges → original PCAP SHA-256`. Hashes detect changes; they do not authenticate the publisher or prove labels true. Native manifests and source hashes freeze the implementation used. The second full extraction remains in `/tmp/nids-unsw-deterministic-run2`; its exact hashes are recorded, without duplicating the large canonical files in the project.

From the repository root, use fresh output directories:

```bash
venv/bin/python -B -m ml.preprocessing.deterministic_flows --pcap data/external/unsw_nb15/pcap/1.pcap --output /tmp/new-unsw-run-a
venv/bin/python -B -m ml.preprocessing.deterministic_flows --pcap data/external/unsw_nb15/pcap/1.pcap --output /tmp/new-unsw-run-b
venv/bin/python -B -m ml.preprocessing.validate_unsw_capture --pcap data/external/unsw_nb15/pcap/1.pcap --ground-truth data/external/unsw_nb15/metadata/UNSW-NB15_GT.csv --first-run /tmp/new-unsw-run-a --repeat-run /tmp/new-unsw-run-b --output /tmp/new-unsw-label-search
```

No command trains a model, fills labels or enables inference; outputs refuse overwrite.

## Remaining blockers and suitability

`1.pcap` now supports reproducible native extraction and bounded evidence investigation. It remains **unsuitable for integration RF training** because authoritative benign labels, complete attack membership/join semantics, capture release authenticity and independent capture/scenario groups are missing. All windows from this one capture must remain together; no train/validation/test split was made.

Next required input is **authoritative per-flow/packet normal-and-attack annotations and their capture/clock/segmentation policy**. Validate those joins on this capture, then obtain independent groups before any separately authorised training. No amount of matching or extractor repair can recover benign truth absent from the supplied metadata. PCAP ML remains `pcap_unvalidated`; historical research and the 16 MiB FTP SOC boundary remain unchanged.

## Tests and preservation

**311 tests passed**: native extractor **18**, conservative label search **21**, validation/integrity **8**, historical inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12**. No skips reported. Session controls passed **17/17**; capture replay passed **7/7**. Tests cover packet facts, Linux cooked protocol, TCP/UDP separation, nanosecond/microsecond UTC precision, timezone-independent bytes, timeout boundaries, unsupported/damaged inputs, lineage, schema order, hashes, ambiguous/conflicting/missing annotations and CSV/JSONL consistency.

Both complete 2 GB runs and repeated label searches passed byte-equality checks. Before/after SHA-256 checks verified **692 protected pre-existing files unchanged**, including the raw capture, four metadata files, historical models/datasets/contracts, experiment results and SOC sources. Only this existing validation report and JSON were updated; six native extractor/search/validator source-and-test files plus versioned external validation artifacts were added. `git diff --check` passed. No model was trained/retrained and no historical threshold, experiment, result or PCAP inference gate was changed. The historical assessment remains integrity-verified and blocked.
