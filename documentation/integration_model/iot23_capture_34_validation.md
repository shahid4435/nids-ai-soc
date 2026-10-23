# IoT-23 CTU-IoT-Malware-Capture-34-1 validation

Stage: `nids-iot23-linkage-validation-v1`, 2026-10-17.

**Conclusion: REQUIRES FURTHER VALIDATION as a complete integration-RF training source.** The files are publisher-authenticated and **2,484 native flows have strict, one-to-one, packet-verified links to original publisher annotations**, covering both binary source classes. This is a defensible labelled subset for further dataset preparation, not approval to train on the full scenario. Other windows remain unlinked or ambiguous; no model or binary training labels were created.

Detailed counts, hashes, field schemas and source URLs are in [iot23_capture_34_validation.json](iot23_capture_34_validation.json).

## Import and publisher provenance

Copied without overwriting or deleting originals:

| Original location | Project destination under `data/external/iot23/CTU-IoT-Malware-Capture-34-1/` | Size |
|---|---|---:|
| `~/Downloads/2018-12-21-15-50-14-192.168.1.195.pcap` | `pcap/2018-12-21-15-50-14-192.168.1.195.pcap` | 126,317,980 bytes |
| Project-root `conn.log.labeled` | `labels/conn.log.labeled` | 2,926,718 bytes |

Local source/copy hashes agree. **The user-supplied `49fd1cb22e0325c1f9038160da534fc23672e5509e903a94ce5bcddc893eb2c0` is the malware-binary hash, not the PCAP hash.** The publisher's [scenario metadata](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/) places it in malware information; the [dataset description](https://www.stratosphereips.org/datasets-iot23) explains the README hash fields. The publisher's [capinfos](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/2018-12-21-15-50-14-192.168.1.195.capinfos) gives the actual PCAP SHA-256:

`92ec7e2f6658ee4b007d0b816986c46cc0338bc5e2bec6ceaaca566c695e4699`

It matches the downloaded capture exactly, as does the publisher's **233,865 packet count**. This is a resolved hash-role misunderstanding, not evidence of a corrupt PCAP.

The [official label file](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-34-1/bro/conn.log.labeled) was separately read to EOF over HTTPS and hashed in memory. Its digest matches both local copies:

`d69e49b2aae8c1bd33286936531658202dec47d989f0439bad3f8be180467a6e`

Scenario URLs, verification method, source/copy paths and both hash roles are recorded in `metadata/provenance.json`. No local IoT-23 README file was found; scenario fields were cross-checked against the publisher page and recorded without pretending to preserve an unavailable original README. Malware name/device IP are context only, never labels. Dataset usage terms remain those of the publisher; this task did not change them.

The existing `.gitignore` excludes `data/`; imported copies and derived data remain ignored. No files were staged or committed, and the original project-root label file remains untouched.

## Extraction, timing and official schema

Reused **unchanged** `ml.preprocessing.deterministic_flows` (`native-integration-flows-v1`). Both complete runs produced byte-identical `flows.jsonl`, `features.csv` and manifests.

| Metric | Result |
|---|---:|
| Original packets | **233,865** |
| Native accepted packets | **170,980** |
| Fragmented IPv4 packets excluded | **57,489** |
| Non-IPv4/unsupported encapsulation packets excluded | **5,396** |
| Native flow windows | **6,561** |
| Official Zeek labelled connections | **23,145** |

The PCAP is Ethernet, snaplen 262,144, microsecond precision. Recorded UTC bounds are **2018-12-21 14:50:16.870900–2018-12-22 14:50:13.942227**, duration 86,397.071327 seconds. Comparison uses exact epoch arithmetic, not filenames or local formatted times. PCAP packet ordering is monotonic. Native windows use first-observed direction and the existing 90-second active bound; they are not assumed to reproduce Zeek connection boundaries.

The label parser reads the declared `#separator`, `#fields` and `#types`. Actual data has **23 tab-separated fields**, including `ts`, `uid`, origin/responder IPs and ports, `proto`, `duration`, directional packet/IP-byte counters, `label` and `det_label`. Source UID plus file digest/data-row identifies the publisher record. All **23,145 UIDs are unique**. The `#open/#close` dates describe log generation, not packet capture time; matching uses `ts`.

Source annotations are **1,923 Benign / 21,222 Malicious**. Detailed values: `-` 1,923; `C&C` 6,706; `DDoS` 14,394; `PartOfAHorizontalPortScan` 122. Raw strings, including `-`, are preserved.

**17,824 durations are unset (`-`)** and **14,260 rows declare zero packets in both directions**. Neither value is filled from the PCAP or treated as proof of a benign/attack event.

## Matching and packet verification

The new `ml.preprocessing.validate_iot23` adapter reuses existing manifest, flow-ID/schema, raw-record, packet-decoder and hashing utilities. It introduces no alternate extractor or model path.

Candidate matching uses exact TCP/UDP 5-tuples, tests forward/reverse orientation explicitly, and compares exact epoch intervals. Undefined duration is retained as unknown: its timestamp is used only as a candidate anchor. There is no clock offset, tolerance search, majority vote or README/IP/rule-derived classification.

A strong link requires:

1. Matching publisher PCAP and label-file hashes, unique source UID and **one native flow ↔ one publisher record** in the candidate graph.
2. Exact tuple/protocol and start epoch, plus equal end epoch when duration is supplied.
3. Exact direction-adjusted packet and IP-byte counters.
4. Successful replay of the actual PCAP: original ordinal ownership, tuple/protocol, first/last times and all nine native features must agree.

For an unset duration, only a separately verified **single packet**, with exact source timestamp and all packet/IP-byte counters agreeing, can link strongly. The original duration remains `-`; it is not changed to zero or given fabricated interval precision.

## Quantitative linkage result

| Native-window result | Count |
|---|---:|
| Unique temporal/tuple candidate | **3,399** |
| Multiple same-label candidates / ambiguous | **3,162** |
| No candidate | **0** |
| Conflicting publisher binary labels | **0** |
| Conflicting publisher detailed labels | **0** |
| Strict strong one-to-one links | **2,484** |
| Unique candidates failing strong checks | **915** |
| Windows without a strong link | **4,077** |

Strong coverage is **37.8601% of native windows**, or **10.7323% of official source connections**. All native windows have some tuple/time candidate; this does **not** establish complete label coverage.

There are **23,953 candidate edges**, involving **23,143 official records**. Two official records have no native candidate; **nine official records span multiple native windows**. Long Zeek connections and repeatedly reused tuples cannot be forced into one-to-one native membership.

Of the 2,484 strong links, **1,655** have supplied duration and exact bounds/counters; **829** are verified single-packet links with unset duration. Publisher strings retained on these links are:

| Source label | Strong links | Source detailed values |
|---|---:|---|
| `Benign` | **869** | `-`: 869 |
| `Malicious` | **1,615** | `C&C`: 1,399; `DDoS`: 113; `PartOfAHorizontalPortScan`: 103 |

No class is inferred from a detailed string, and no numeric 0/1 labels are manufactured. Non-strong records retain null linked fields. These are publisher-annotation associations, not model predictions or independently established malicious intent.

## Discrepancies and unresolved semantics

Across **candidate edges** (counts overlap and are not distinct-flow counts): start epoch disagrees on **18,202**; known end epoch disagrees on **3,868**; packet/IP-byte counters disagree on **21,468**. There are **zero native windows with no publisher 5-tuple**, and **zero with a matching tuple but no temporal candidate**. Discrepancies are preserved rather than shifted or coerced.

Fragment exclusion and Zeek/native boundary differences explain why candidate counts greatly exceed strong links, but exact causation is not asserted per record. No fragment reassembly, Zeek regeneration or timeout redesign was undertaken. Publisher rows with zero counters remain zero. `missed_bytes` and protocol history are preserved as source context, not silently corrected.

This scenario is a **publisher-verified, promising source with a defensibly associated subset**, but its full labelled coverage and representativeness require further validation. Only 113 of 14,394 publisher DDoS records strongly link under the current narrow contract; extrapolating to the rest would be unjustified. Raw label authority does not remove selection bias or make the nine native features equivalent to all Zeek statistics. Original Zeek version/configuration is not independently reconstructed.

One scenario is one capture group; these windows cannot be randomly split to claim independent training/validation/test performance. Next: validate the unresolved connection/fragment boundaries and obtain independent capture groups before constructing an integration-model training release. **Training remains NO.** Historical PCAP RF inference remains `pcap_unvalidated`.

## Artifacts and reproduction

Under `data/external/iot23/CTU-IoT-Malware-Capture-34-1/`:

- `pcap/…pcap`, `labels/conn.log.labeled`: untouched imported evidence.
- `metadata/provenance.json`: source URLs, hashes and role correction.
- `validation/native-integration-flows-v1/`: canonical native JSONL, CSV and manifest.
- `validation/label-linkage-v1/`: `flow_label_links.jsonl` and `validation.json`.

Trace: **linked publisher string → label-file SHA/UID/data-row → native flow ID → original packet ranges → publisher-verified PCAP SHA**. Binary training labels remain null. Both full linkage validations are byte-identical.

Use the unchanged extractor twice with fresh output directories, then:

```bash
venv/bin/python -B -m ml.preprocessing.validate_iot23 \
  --pcap data/external/iot23/CTU-IoT-Malware-Capture-34-1/pcap/2018-12-21-15-50-14-192.168.1.195.pcap \
  --labels data/external/iot23/CTU-IoT-Malware-Capture-34-1/labels/conn.log.labeled \
  --first-run /tmp/new-iot23-native-a --repeat-run /tmp/new-iot23-native-b \
  --provenance data/external/iot23/CTU-IoT-Malware-Capture-34-1/metadata/provenance.json \
  --output /tmp/new-iot23-linkage
```

Outputs refuse overwrite. No validation command loads, trains or retrains a model.

## Tests, preservation and files added

Before changes: **332 tests passed**, controls **17/17**, replay **7/7**. After changes: **345 tests passed** — preprocessing **81**, historical inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12** — plus controls **17/17** and replay **7/7**. No skips reported. The **13 new tests** cover exact linking, raw-label preservation, no category/port inference, unset duration, zero counters, duplicate/conflicting rows, protocol/time differences, digest failure, malformed schema, output integrity and repeatability.

Before/after SHA-256 checks verified all **722 pre-existing project files unchanged**, including original root labels, historical datasets/models/results, both existing extractors and SOC sources. Original Downloads PCAP is preserved; source/copy digests agree. `git diff --check` passed. No training, staging or commits occurred.

Added source/test files: `ml/preprocessing/validate_iot23.py`, `ml/preprocessing/test_validate_iot23.py`. Added reports: this Markdown and `iot23_capture_34_validation.json`. Added data: the two imported evidence copies, `metadata/provenance.json`, three canonical native extraction files and two linkage files, all within the scenario directory listed above. No existing file was modified.
