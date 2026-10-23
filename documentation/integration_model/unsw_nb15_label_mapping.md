# UNSW-NB15 metadata: ground-truth and capture mapping assessment

Version: `nids-unsw-label-mapping-v1`, 2026-10-17.

**Mapping status: PARTIAL.** Metadata supports candidate attack-record-to-traffic matching keys, but does not establish `ground truth → unique event → flow/session → specific PCAP`. **No exact PCAP file/folder or trustworthy mixed benign/attack sample is identifiable from these four files.** Do not start model training or bulk acquisition on this evidence.

This assessment reads the supplied local files only; it makes no claim about current external download availability. All CSV records and the PDF text were inspected. Full schemas, hashes, distributions and diagnostic counts are in [unsw_nb15_label_mapping.json](unsw_nb15_label_mapping.json). No feature extraction, PCAP download or PCAP modification was performed by this assessment. Existing regression tests exercise their usual isolated fixtures.

## 1. Metadata inventory

All files are under `data/external/unsw_nb15/metadata/`; their bytes remain unchanged.

| File | Size / records | Actual purpose |
|---|---:|---|
| `UNSW-NB15_GT.csv` | 86,426,111 bytes; 174,347 rows, 12 columns | Attack records with endpoint/protocol/time keys and attack descriptions/references |
| `UNSW-NB15_LIST_EVENTS.csv` | 4,639 bytes; 208 rows, 3 columns | Category/subcategory counts, including normal and an explicit Total row |
| `UNSW-NB15_features.csv` | 4,044 bytes; 49 dictionary entries, 4 columns | Field definitions, not actual labelled flow rows |
| `The UNSW-NB15 description.pdf` | 189,112 bytes; 1 page | Dataset generation overview, record counts and author contact; no capture index |

The first two CSVs decode as UTF-8; the dictionary requires CP1252 in this inspection. Preserve its original bytes and field spellings. Two original ZIP member names began `NUSW-`; their local names were normalised during the earlier authorised extraction. Content hashes, not the renamed filenames, identify them. No official publisher signature or acquisition-release checksum has been independently verified locally.

## 2. Label schema

GT columns, in order:

`Start time`, `Last time`, `Attack category`, `Attack subcategory`, `Protocol`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Attack Name`, `Attack Reference`, `.`

GT has **no binary Label column, normal records, event ID, flow/session ID, capture ID, PCAP filename, digest, packet index or offset**. The final `.` column is not a documented identifier. Attack names/references describe generated attack scenarios/vulnerabilities; a CVE or URL identifies an attack description, not a unique packet occurrence or successful compromise.

After whitespace trimming for diagnostic counting only, GT categories are Exploits 68,217; Fuzzers 33,638; DoS 24,582; Reconnaissance 20,136; Generic 19,860; Backdoor 4,097; Analysis 1,881; Shellcode 1,511; Backdoors 256; Worms 169. `Backdoor` and `Backdoors` are retained separately because no authoritative reconciliation is supplied. There are 280 empty subcategories; reference values can be empty or `-`. No source labels were repaired or changed.

The dictionary explicitly defines `attack_cat` (entry 48) and `Label` (entry 49), with **0 normal / 1 attack**. Thus these 49 dictionary entries include two label fields; they are not 49 demonstrated RF predictors. The actual original feature-record CSVs and their row-level Label values are **not** among these four files. GT nonmatches must not be assigned Label=0: aggregate normal counts cannot identify individual benign flows or prove complete attack annotation coverage.

## 3. Event schema

`LIST_EVENTS` has only `Attack category`, `Attack subcategory`, `Number of events`. There are **no event identifiers, timestamps, endpoint fields or capture references**. It is an aggregate summary, despite its name.

Excluding its explicit Total row, counts sum to **2,540,044**: **2,218,761 normal**, **321,283 attack**. The Total row repeats 2,540,044 and must not be added again. There are 143 distinct trimmed/case-folded category/subcategory keys across the 207 non-total rows, with 64 repeated-key rows. Even after aggregating those repetitions, many counts differ from GT; for example Generic is 215,481 listed events versus 19,860 GT rows. This is an unresolved difference in populations/aggregation, not evidence of which file is wrong. Category/subcategory equality is a semantic association, not a one-to-one event join.

## 4. Candidate mapping keys

| GT field(s) | Corresponding dictionary field(s) | Supported / unresolved |
|---|---|---|
| Source IP / Source Port | `srcip` / `sport` | Candidate oriented source endpoint; packet-to-flow direction convention unverified |
| Destination IP / Destination Port | `dstip` / `dsport` | Candidate destination endpoint; no capture identity |
| Protocol | `proto` | Candidate protocol match; 129 distinct GT strings, not TCP/UDP only |
| Start time / Last time | `Stime` / `Ltime` | Candidate interval match; units/clock alignment, rounding and inclusive boundaries unspecified |
| Attack category | `attack_cat` | Conceptual class correspondence; raw spelling variants and per-flow application unresolved |
| Attack Name / Reference | No unique occurrence field | Attack description, not event/flow identity |

All GT start/end values parse as integers; there are no reversed intervals. Interpreting them as Unix seconds gives start dates **2015-01-22 (14,776 rows)** and **2015-02-18 (159,571 rows)**, spanning `1421927414` through maximum end `1424262069` (2015-01-22 11:50:14 through 2015-02-18 12:21:09 UTC). **This is an interpretation for analysis, not source-confirmed timezone/clock metadata.** These dates cannot be translated into PCAP filenames without a capture inventory. In particular, do not assume folders named after these UTC dates exist or that a publisher uses UTC calendar boundaries.

All port strings parse within 0–65,535, but that does not establish meaningful transport ports for every protocol. Values such as `any`, `unas` and many non-TCP/UDP protocol names require authoritative matching/normalisation rules; neither wildcard semantics nor a mapping to IP protocol numbers is established here.

## 5. Confirmed relationships

- The PDF explicitly names the GT and event tables as parts of UNSW-NB15. The dictionary describes flow-record endpoint/time fields and binary labels.
- GT records provide a possible **oriented tuple plus interval** search key into future original packets/flows. This is key availability, not a successful join.
- `LIST_EVENTS` associates category/subcategory descriptions with counts. Some aggregated counts agree with GT, others do not; it provides no occurrence-level linkage.
- **Confirmed ground-truth-to-specific-PCAP relationships: none.** No downloaded UNSW PCAP is available locally for a packet-level check. Existing FTP/reference PCAPs belong to other project evidence and must not be joined to UNSW labels.

## 6. Unresolved identities and ambiguity

Fresh full-table checks found **6 exact duplicate GT rows**. The candidate seven-field key `(Start time, Last time, Protocol, Source IP, Source Port, Destination IP, Destination Port)` repeats in **4,756 key groups**, with **92,656 extra rows** beyond one per key. **4,754** groups carry differing attack descriptions/category/subcategory combinations; **1,935** carry differing trimmed categories. These are annotation-key ambiguities, not automatically packet-label errors. All these records are attack descriptions, so a subtype disagreement alone is not a binary benign-versus-attack conflict. A safe binary merge still needs an authoritative packet-membership/mixed-flow policy.

**119,367 GT intervals have equal start and end seconds.** Treat these as limited recorded resolution, not proof of instantaneous activity or exact packet timing. Same-second tuples can represent multiple activities. No source-supported rounding tolerance, reversed-direction match rule, timeout/session definition, overlap resolution or boundary policy is supplied. Hashing a GT row would produce a local record reference, not recover a publisher event ID.

No captures have been joined, so matched/unmatched PCAP-flow counts are **not assessable**, rather than zero. The original feature rows needed to compare `Stime/Ltime`, attack_cat and Label to these GT keys are absent. Aggregate normal counts do not close that gap.

## 7. PDF and label provenance assessment

The local one-page PDF states that IXIA PerfectStorm created hybrid normal activities and synthetic attack behavior in the UNSW Canberra Cyber Range Lab, tcpdump captured approximately 100 GB, and Argus, Bro-IDS and twelve algorithms produced feature records. It describes nine attack families and a 2,540,044-record dataset, consistent with the event summary total. It names training/testing subsets with 175,341 and 82,332 records; those subsets are not these four metadata files and do not prove capture-separated partitions.

The PDF provides author contact for PCAP requests; it **does not list PCAP names, folders, timestamps, checksums, sizes or per-file class coverage**. Its four-CSV listing repeats `UNSW-NB15_1.csv` four times and misspells the feature filename; those documentation errors must not be silently repaired into an asserted capture index. These are CSV references, not PCAP filenames in any case.

Provenance is **dataset-supplied lab ground truth, independent of this project's FTP rules**, supported by internally consistent dataset descriptions. It is a stronger starting point than project-inferred labels. However, original download URL/release authenticity, complete annotation methodology and the specific packet/flow join are unverified. Synthetic attack generation is not a claim of successful exploitation, real attacker intent or universal real-network representativeness.

## 8. Minimum practical sample

A sensible next pilot would be **one small original capture shard** with publisher-confirmed time coverage, independently labelled benign and attack flow records, plus an adjacent shard **only if needed to complete sessions across the boundary**. Prefer a supported protocol subset with at least one clearly annotated attack family and ordinary background traffic. Do not seek all nine families or acquire the full ~100 GB collection for this validation step.

This is a selection criterion, **not an identified file**. A single shard could validate join/extraction engineering but cannot establish independent train/validation/test groups. Adjacent shards sharing sessions/attack instances belong to the same collection group. Capture-group independence requires additional evidence and eventually independent groups.

## 9. Exact folders/files to obtain next

**Exact PCAP filenames: not identifiable. Exact PCAP folder: not identifiable.** Neither GT nor LIST_EVENTS nor the PDF supplies them. Do not invent names, select a file solely by its name/date, or promise that a specific small downloadable shard exists.

Before selecting any PCAP download, obtain from the dataset publisher/distributor:

1. A capture inventory: original relative filenames/folders, release/version, sizes, hashes, packet time ranges and collection/attack-instance group identifiers.
2. Original labelled flow rows retaining source/destination IPs/ports, protocol, start/end and `attack_cat`/`Label`, **plus** documentation connecting those rows/GT to original captures. A CSV alone is insufficient.
3. Authoritative label-join semantics: time units/clock alignment, orientation, segmentation, wildcard/non-transport protocol treatment, duplicate/overlap policy and benign annotation coverage.

Use that inventory to request/select the smallest mixed-class shard and boundary neighbor if required. **Can we proceed to a justified specific small-sample download from these files alone? No.** Obtaining the inventory and join documentation is the next step. No new external availability or suitability claim is made here.

## 10. Risks and prerequisites before sample validation

Preserve raw metadata and captures with source provenance/hashes. Keep byte-identical/overlapping capture files and shared sessions/attack instances within one group. Reconcile GT duplicate/category variants explicitly; record all unmatched/ambiguous/mixed flows and exclude uncertain labels. Do not infer normal from absence of attack GT, or infer labels from addresses, ports or filenames.

After the exact small sample and independent flow annotations are identified, validate capture integrity and the label join before extracting model features. Native features will require a separately pinned implementation/configuration and semantic tests; Argus/Bro tool names alone do not reproduce the dataset's custom algorithms or rolling-100-connection features. The dictionary's `ct_src_ ltm` spelling and references to last-time field 26 (while `Ltime` is entry 30) also need documented interpretation, not silent correction.

No historical 78-feature compatibility is claimed, no integration model is created, and PCAP ML stays `pcap_unvalidated`. Preserve the historical RF, experiments and existing SOC pipeline unchanged.

## Verification

Existing regressions passed: inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12** (**264 total**, no skips reported); session controls **17/17** and capture replay **7/7**. Before/after SHA-256 checks verified all **689 pre-existing files unchanged**, including the four supplied metadata files and historical ML artifacts/results. Only this report and its JSON companion were added. `git diff --check` passed. No model was trained, no UNSW features were extracted, and no PCAP was downloaded or modified.
