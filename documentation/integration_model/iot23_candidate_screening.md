# IoT-23: next independent-capture candidates

**Follow-up:** Full annotation screening justified validating the much smaller Capture-3 before Capture-48’s 1.22 GB PCAP. [Capture-3 passed strict linkage and is frozen with limitations](iot23_capture3_validation.md). Capture-48’s full annotations were screened but its PCAP was not acquired. The original excerpt-based ranking below remains historical screening evidence.

2026-10-18 · `iot23-candidate-screening-v1` · **Screening only; no new group accepted.**

**Recommend Capture-9 first, then Capture-48.** They have explicit publisher Benign and Malicious annotation values and more promising sampled connection boundaries than the smaller alternatives. Neither has a demonstrated native strong-link subset yet. No PCAP was downloaded, extracted or labelled; no model was trained. Capture-34 remains frozen, and Capture-20/8 remain rejected as standalone binary holdouts.

## Evidence inspected

Reviewed the existing [Capture-20/8 results](iot23_capture20_capture8_validation.md), [frozen subset/group assessment](iot23_subset_and_groups.md), annotation adapter, native extractor and strict linkage validator. Enumerated all **23** directories in the [official individual-scenario index](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/), inspecting small directory listings and README files where available. The [publisher dataset page](https://www.stratosphereips.org/datasets-iot23) supplies scenario distributions and states that labelled Zeek logs originate from each original PCAP. This establishes publisher-level provenance, **not native-flow correspondence**.

Fetched only the first and last **32 KiB** of annotations for Captures 1, 3, 9 and 48: **262,144 bytes total**, all HTTP 206 with recorded Content-Range. Preserved raw ranges; removed partial edge lines and prepended the original header to tail excerpts. The unchanged lossless adapter and typed linkage reader successfully parsed all **1,714 complete records**, with byte reconstruction verified. All four use tabs with a three-space appended label tail. Re-reading produces identical normalized bytes. No duplicate UID occurs within any individual excerpt; this says nothing about full-file UID uniqueness.

Snapshots, URLs, byte-range positions and SHA-256 fingerprints are under `data/external/iot23/screening_metadata_20261018/`. [Machine-readable results](iot23_candidate_screening.json) include the 23-directory inventory, sample metrics, representative unaltered annotation records and exact downloads. Raw snapshots remain ignored by Git. Range/excerpt hashes are **not hashes of full annotation files**. Head/tail samples are deliberately bounded convenience samples, not population estimates.

## Ranked shortlist

Sizes are approximate Apache listing values (`M`/`G`), not verified complete-file sizes. Publisher distribution totals below describe detailed label categories; their non-Benign counts have **not** been silently converted into binary Malicious labels. Only explicit `label` values in the excerpts were counted.

| Rank / scenario | Original PCAP / official labels available | Class evidence and volume | Boundary/readiness evidence | Independence / binary RF disposition |
|---|---|---|---|---|
| **1 — CTU-IoT-Malware-Capture-9-1** | Both listed; PCAP **472M**, labels **947M** (993,459,767 bytes reported by Content-Range). Roughly 1.4 GiB combined. | Publisher: 22,548 Benign; 6,355,745 scan-category records. Excerpts: **239 Benign + 206 Malicious**, including TCP/UDP Benign. | All 206 sampled Malicious rows are single-packet TCP with unset duration and **206 distinct 5-tuples**; no other same-tuple start within 90 s in the excerpt. This is a promising shape for the existing verified single-packet exception, subject to actual packet evidence. Some sampled Benign connections exceed 90 s; ICMP also occurs. | Separate July 2018 scenario, distinct declared binary from 34/20/8. Best first **candidate**, not an accepted validation/test group. Full annotation file is substantially larger than PCAP. |
| **2 — CTU-IoT-Malware-Capture-48-1** | Both listed; PCAP **1.1G**, labels **507M** (531,738,215 bytes reported). Roughly 1.6 GiB combined. | Publisher: 3,734 Benign; scan 3,386,119; Attack 2,752; other detailed categories 1,733. Excerpts: **7 Benign + 409 Malicious**. | All 409 sampled Malicious directional tuples are distinct within their respective excerpts. Head has 201 six-packet, one-way rows plus five short bidirectional connections; tail includes 195 two-packet rows and four Malicious connections over 90 s. **Only one sampled Benign row is UDP; six are unsupported ICMP. Native Benign yield is a specific unresolved risk.** | Separate February/March 2019 scenario and declared binary from 34/20/8. Second **candidate**, conditional on sufficient supported Benign links and exact boundary/counter agreement. Greater disk cost, but more varied recorded connection shapes. |

These are the two strongest candidates **among the inspected practical alternatives**, not a claim of exhaustive annotation analysis. Full binary class counts, strong counts, capture integrity and packet linkage are unknown for both. A malware description was not used to label a row.

## Why the smaller alternatives are not first

| Scenario | Observed evidence | Screening consequence |
|---|---|---|
| Capture-1 | PCAP 139M, labels 141M. Publisher lists 469,275 Benign records. Excerpts explicitly contain 192 Benign / 247 Malicious; **232/247** Malicious rows have another same canonical tuple starting within 90 s in that excerpt. | Frequent repeated attempts resemble the demonstrated Capture-8 coalescing failure. Cheaper PCAP, but poor first choice under unchanged native-v1. The other 15 rows are not established matches. |
| Capture-3 | Original PCAP 55M, labels 23M. Publisher lists 4,536 Benign records. Excerpts contain 53 Benign / 361 Malicious; **356/361** have the same near-tuple warning. One sampled Malicious connection exceeds 90 s. | Smallest attractive original, but high observed boundary risk. Only five sampled rows lack the warning; edge truncation can hide neighbours. No attack yield claimed. |
| Capture-21 / 42 | Previously audited complete annotations contain only **14 / 6** explicit Malicious rows, respectively. PCAPs approximately 3.9M / 2.8M. | Sparse attack coverage; Capture-21 has long-connection/repeated-attempt concerns analogous to Capture-20. Tiny download is not sufficient reason to choose a binary holdout. No new linkage claim. |
| Capture-7 / 17 / 33 / 35 / 36 / 39 / 43 / 44 / 49 / 52 / 60 | Original PCAP listings range from 897M to 21G. Capture-7 labels alone are 1.5G; Capture-44's 1.7G PCAP has only 237 publisher records. Other large captures add substantial annotation/storage cost. | Lower acquisition priority than the shortlist; not declared unusable or exhaustively screened. Capture-43's `bro/` listing did not expose a `conn.log.labeled` entry in this check. |
| Three honeypot scenarios | Publisher describes benign-only collections. Honeypot-7 README and `bro/` requests returned 404 at the inspected paths. | Cannot supply both classes as individual binary holdouts. |

The near-tuple warning uses canonical endpoint pairs + protocol and absolute start differences below 90 seconds, **only within each excerpt**. It is a screening diagnostic motivated by the unchanged active window, not the full interval graph, a probability of acceptance, or permission to merge publisher UIDs. No labels were transferred.

## Exact next downloads — not performed

For each selected scenario obtain exactly the **full original PCAP**, **full official annotation file**, and **README metadata** at these publisher URLs. Retain directory snapshots; obtain matching capinfos/checksum metadata if actually available. A README's malware SHA-256 is **not** a PCAP SHA-256. No independent publisher PCAP checksum was established by this screening.

**Capture-9:**

- [2018-07-25-10-53-16-192.168.100.111.pcap](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-9-1/2018-07-25-10-53-16-192.168.100.111.pcap)
- [bro/conn.log.labeled](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-9-1/bro/conn.log.labeled)
- [README.md](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-9-1/README.md)

**Capture-48:**

- [2019-02-28-19-15-13-192.168.1.200.pcap](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-48-1/2019-02-28-19-15-13-192.168.1.200.pcap)
- [bro/conn.log.labeled](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-48-1/bro/conn.log.labeled)
- [README.md](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-48-1/README.md)

Do **not** substitute Capture-9's `*-only5000.pcap` or `telnet.pcap`, or Capture-3's `test.pcap`; the complete labelled log's relationship to those filtered files is unverified. Store future originals under existing `data/external/iot23/<scenario>/pcap/`, annotations and provenance alongside them; keep raw data ignored.

## Independence, uncertainty and next acceptance gate

READMEs identify different binaries: Capture-9 SHA-256 `af629ae5a79f715cdbcf9e1faf389a39bd96b887b019984e50798d013f38a466`; Capture-48 `34a912eab48408343a7a1d944756f67a4d9988981941fb55afa3ce9f30cfd706`. Their sampled epoch dates are separated from Capture-34 (December 2018), Capture-20 (October 2018) and Capture-8 (July 31–August 1, 2018). This supports distinct collection candidates, **not proven statistical or packet independence**. Shared lab, Raspberry Pi devices, services and traffic templates remain risks. Different malware families would also make an eventual holdout a cross-scenario test, not an IID estimate or proof of general real-network performance.

Calendar inconsistencies remain: Capture-9 README's start day/date conflicts with its filename/execution chronology; Capture-48 contains a generic 2018 date and a specific 2019 start. Resolve against actual packet epochs and annotation intervals, preserving the original metadata. A Capture-34 README fetch timed out; existing local validated provenance remains authoritative for that baseline.

Next stage, after acquisition authorization: validate **Capture-9 alone first**, then Capture-48 if still needed. Reuse two-run `deterministic_flows` extraction, `iot23_annotations.validate_with_annotations`, original-annotation digests/UID references, strict one-to-one tuple/time/counter gate and raw packet replay. Report both class yields, ambiguous/unmatched/conflicting records, excluded protocols and flow-boundary failures. Compare packet/flow sequences, exact predictor collisions, time overlap and collection provenance against **34/20/8 and the other candidate** before accepting groups. Preserve original labels and every rejected association; do not change the native contract to inflate yields.

**Training and a three-way split remain blocked.** At least two additional groups must actually retain adequate Benign **and** Malicious strong links. No train/validation/test roles are assigned here. Historical PCAP RF remains `pcap_unvalidated`.

## Verification

Documentation/metadata only; no reusable functionality introduced and no new tests required. Existing suites passed: preprocessing/annotation/linkage **129**, inference/audit **47**, SOC integration **19**, incident/SOC **167**, pipeline **19**, FTP **12** — **393 tests**, no failures or skips. All **1,714** excerpt records passed repeated parsing, normalized-byte equality, source reconstruction and recorded excerpt-hash checks. Before/after SHA-256 comparison confirmed **all 802 pre-existing files unchanged**. `git diff --check` and whitespace checks for both new report files passed. No historical experiment, threshold, dataset, model, frozen subset or SOC implementation was edited.
