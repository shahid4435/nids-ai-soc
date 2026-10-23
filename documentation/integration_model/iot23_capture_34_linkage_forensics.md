# IoT-23 Capture-34-1: unresolved-link forensics

2026-10-18 · `nids-iot23-linkage-forensics-v1`

**Decision:** the existing **2,484 strong links (869 Benign, 1,615 Malicious)** remain a defensible, selected publisher-labelled subset for dataset preparation. No new linkage or label is accepted. The complete scenario still requires further validation; **training remains NO**.

This analysis revalidated the original PCAP, native manifest/features, official annotations and complete saved candidate graph using the unchanged validator. Recomputed links are byte-identical to the saved links, including packet replay of all nine features. The [JSON results](iot23_capture_34_linkage_forensics.json) contain source hashes, disjoint counts, overlapping evidence tags, every failed flow ID, all nine shared publisher UID groups, and representative native records, original publisher fields, exact differences and packet witnesses.

## Causes and frequencies

These are mutually exclusive **failure signatures**, not newly reconstructed connections. Counts total **3,162 ambiguous + 915 other non-strong = 4,077**.

| Signature | Native windows | Observed explanation |
|---|---:|---|
| Ambiguous: one known interval and one unknown-duration record | 2,458 | Two publisher UIDs fall in one native window; all summed directional packet/IP-byte counters equal native counters. TCP 2,410; UDP 48. |
| Ambiguous: two known intervals | 573 | Two distinct publisher intervals fall in one window. TCP 241; UDP 332. Counters sum exactly in 570; three also contain bad-checksum packets. |
| Ambiguous: two unknown-duration records | 109 | Two UDP timestamp anchors in one window; counters sum exactly. Unknown durations remain unknown. |
| Ambiguous: more than two publisher connections | 17 | Four to ten candidates per window; counters sum exactly in 14. Three contain bad-checksum packets. Six show multiple distinct SYN sequence numbers. |
| Ambiguous: zero-counter publisher records | 2 | One window has 14,159 native packets / 14,159 candidate records; another has 14,179 packets / eight candidate records. All their packets have invalid TCP checksums. |
| Ambiguous: many-to-many graph | 3 | Each window overlaps multiple publisher records, including a connection also spanning other native windows. |
| Unique candidate: publisher connection spans multiple native windows | 816 | Nine long publisher connections touch 819 windows overall, including the three ambiguous windows above. The extractor's 90-second active expiration differs from publisher connection boundaries. |
| Unique candidate: unknown duration, zero counters | 93 | Each native window is one packet at the official timestamp, but the official record declares zero packets/bytes and unknown duration; the packet has an invalid TCP checksum. |
| Unique candidate: counter and end-time differences | 5 | Bad-checksum packet/IP-byte excess exactly accounts for counter differences; source end is at FIN/ACK, before trailing ACKs and, in one case, RST. |
| Unique candidate: end-time difference only | 1 | Identical counters and start; final ACK makes the native duration 15.742 ms longer. |

Ambiguous windows are **2,673 TCP / 489 UDP**; the other 915 are TCP. Exactly **3,151 ambiguous windows** have aggregate publisher counters equal to native counters. Equality does not establish a unique packet-to-UID partition and is **not** permission to merge records or transfer labels.

## Representative comparisons

Full flow IDs, packet ranges, source-file SHA/data-row references, raw annotations, endpoint/port/protocol fields and checksum witnesses are in JSON `examples`, separated by failure signature and protocol. Times below are original epoch seconds, not shifted local times. Counter order is origin packets, responder packets, origin IP bytes, responder IP bytes, adjusted for native direction.

* **TCP attempt boundary:** native `…8d126105e7f3` spans `1545404410.924437–1545404418.101866`, four SYN packets / 240 IP bytes. UID `C9PK3i4DqlOcw7lQ68` declares three packets / 180 bytes over 3.097488 s; UID `CGx9J93gyPXjG9lx6c` declares one packet / 60 bytes at the final timestamp with duration `-`. Packet witnesses retain SYN sequence numbers. This is a publisher/native attempt-segmentation difference, not proof of distinct attackers or even distinct TCP sequence spaces. Original timeout configuration is unavailable.
* **UDP known intervals:** native `…038545a89796` spans `1545403840.458700–1545403909.460102`, two packets each way / 152 IP bytes each way. UIDs `CkR8dc2LOAmAv9mxV4` and `CSrhkJ23yM3J7iD4A3` each describe a 1.495–1.496 ms exchange, separated by about 69 s. The native window groups both exchanges.
* **UDP unknown durations:** native `…6f2af6d4c1ed` contains two one-way 76-byte packets 65.961977 s apart. UIDs `CG6qfr3WB9xPWagN4k` and `CgUNNB4KlCulO7Od9` each report one packet and duration `-`. No intervals are invented from those anchors.
* **Multiple TCP records:** native `…e4439d817e34` spans 33.513143 s and four publisher records. `CrDn63WjJEmrWGjqf` starts the window as a three-SYN attempt; `CY9lJW3gh1Eje4usP6` and another UID identify later attempts; `CDrkrSobGYxHhYfth` describes HTTP activity at `1545403848.981338`. Native windows do not close on FIN/RST or recognize publisher attempt expiration. A bad-checksum responder packet also contributes to counter differences in this example.
* **Many-to-many:** native `…dbf38c3f8cb3` overlaps short attempt UID `CnkuiE1ejnVWSFRkzg` and long UID `CgWRxLnD9A4DVGPhj`. The latter lasts 48,976.819063 s and touches **482** native windows. These are candidate overlaps, not 482 independently labelled connections.
* **One publisher connection, multiple windows:** UID `CZVKY732XLLAUm01ci` lasts 502.919185 s and touches four native windows. First window `…0b9913a01c58` lasts 47.687554 s; its counters minus source counters are `[-82, -62, -5232, -9352]`. Its last packet is 455.231631 s before the official end. Remaining shared-UID degrees are **17, 100, 7, 82, 9, 19, 482, 99**, in addition to this degree four; JSON enumerates each group.
* **Large checksum-only records:** native `…141964cad978`, source port 65279, has 14,159 packets over 30.019855 s. All 14,159 matching publisher records have unknown duration, zero counters and history `C`. Native `…3f9214877fb7`, source port **0**, has 14,179 packets over 29.165582 s but only eight such publisher records. The difference is observed; no assumption about how publisher logging suppressed or retained these records is used to recover labels.
* **Single checksum-only record:** native `…f9034454a6e5`, packet **99534** at `1545466961.493314`, has one 1,064-byte TCP packet with invalid transport checksum and valid IPv4 checksum. UID `CftvSkZm07JyLFRSd` has that timestamp, history `C`, unknown duration and zero counters. Exact timestamp equality alone is insufficient.
* **Counter/end mismatch:** native `…62f0a9e9a119` versus UID `CWYyiA2sgRijwk2jEd` has excess counters `[0, 1, 0, 2948]`, exactly one captured bad-checksum responder packet. The source end coincides with FIN/ACK packet **692**; final ACK **699** is 25.986 ms later. `missed_bytes=2896` is preserved as a different source statistic, not treated as IP-byte excess or repaired.
  A second example, UID `C4rPSu1zriZZCtGwIb`, ends at FIN/ACK **2626**, followed by ACKs **2627–2628** and RST **2629**; its 28.228 ms tail is not reduced to a final-ACK-only explanation.
* **Timing-only mismatch:** UID `CQKpbv3kW9KotXD7B8`, native `…caebbe4a6679`: duration 4.711562 versus 4.727304 s; identical counters. Source end coincides with FIN/ACK packet **3091**; final ACK **3092** follows 15.742 ms later. This is a semantic difference, not timestamp rounding.

## Cross-cutting findings and limits

**Checksums:** recomputed one's-complement checksums over captured IPv4 headers and TCP/UDP pseudoheaders find **0 invalid IPv4 headers** and **28,448 invalid transport checksums** among 170,980 accepted packets. Those transport failures occur in **106 non-strong windows**: 95 zero-counter cases plus 11 other counter-mismatch cases. In all 106, summed publisher counter shortfalls exactly equal directional counts/IP bytes of the bad-checksum packets. Publisher history contains `C` or `c` in all 106. Source checksum-offloading, corruption or packet-generator causes are not established.

The [Zeek connection schema](https://docs.zeek.org/en/v4.0.9/scripts/base/protocols/conn/main.zeek.html) documents the bad-checksum history marker and exclusion of the final ACK from connection duration. These documented semantics support the packet findings; this documentation version is **not** claimed to be the publisher's original executable/configuration. No checksum filtering or duration tolerance was added to the extractor or acceptance gate.

**Fragmentation:** 57,489 IPv4 fragments remain excluded by the existing extractor. There are 19,163 first fragments exposing TCP/UDP ports, but **none has the same tuple and a timestamp inside any native flow window**, strong or non-strong. Fragmentation is therefore not demonstrated as a direct explanation for these 4,077 failures. Non-initial fragments cannot independently establish ports; this analysis neither reassembles them nor assigns them to flows. Fragmented traffic remains a full-scenario coverage limitation.

**Tuples, duplicates and overlap:** all native windows have exact forward/reverse 5-tuple/protocol candidates. There are **zero duplicate UIDs, zero otherwise identical source records after removing UID, zero same-tuple equal-start pairs, and zero overlapping known publisher-interval pairs**. Multiple UIDs inside a coarse native window do not mean the official log contains duplicate or overlapping connections. Unknown durations are not evidence of non-overlap. Nine official records spanning multiple native windows are separately enumerated. There are no conflicting source binary or detailed labels; matching labels still do not resolve membership.

**Precision and connection handling:** comparisons retain exact decimal-to-integer nanoseconds; both inputs expose microsecond precision. No nonzero known-end discrepancy is at most one microsecond. The observed final-ACK offsets are milliseconds; large negative offsets follow window splitting. TCP SYN/FIN/RST witnesses and UDP packet counts demonstrate boundary differences. The native extractor uses capture-time expiration, first-observed direction, and no TCP connection state machine. Original Zeek timeout/version details remain unresolved; no tolerance sweep or boundary rewrite was performed.

## Strong subset and minimum next validation

All **2,484** original strong links pass fresh packet replay, exact counters/start and the existing duration/single-packet rules. Their publisher records have graph degree one. The subset contains **1,650 TCP / 834 UDP** windows, with **no** detected invalid checksums, shared publisher records, zero-counter source records, first-fragment tuple/time witnesses, multiple SYN sequence numbers, SYN-after-FIN/RST witnesses or publisher `missed_bytes` issues. Known-duration links remain 1,655; verified one-packet unknown-duration links remain 829. This supports the original selected-subset association; it does not independently prove maliciousness.

There is **no newly identified linkage blocker for retaining that strict subset**. Minimum next step: freeze a separately versioned subset manifest referencing existing strong flow IDs, official SHA/UID/data-row and original PCAP packet ranges, with an explicit exclusion/selection-bias record. This task does not create that training release or assign numeric labels.

Before training, obtain independent, similarly validated capture/scenario groups with both class coverage and group-separated train/validation/test partitions. One capture cannot establish independent evaluation or representativeness. To expand beyond the strict subset, first validate publisher-compatible packet memberships, connection expiration, checksum handling and final-ACK timing on these witnesses; fragment reassembly needs separate validation only if fragmented traffic is included. Do not merge records or relax the gate merely to increase coverage.

## Reproduction and regression checks

```bash
venv/bin/python -B -m ml.preprocessing.forensic_iot23 \
  --scenario data/external/iot23/CTU-IoT-Malware-Capture-34-1 \
  --output /tmp/iot23-forensics-new.json
```

The output path must be new. The command reuses the existing validator, parser, raw packet reader/decoder and hashing utilities. It verifies saved links against a fresh full validation, then adds checksum/graph diagnostics. Two complete forensic runs produced byte-identical JSON. All inputs are hashed before/after. No model or training module is loaded.

Baseline preprocessing **81/81** passed. Final regression: preprocessing **89/89** (eight new forensic tests), inference/audit **47/47**, SOC integration **19/19**, incident/SOC **167/167**, pipeline **19/19**, FTP **12/12**: **353 tests passed**, no skips. Session controls **17/17**, capture replay **7/7** passed. New tests cover evidence-preserving revalidation, repeatability, duplicate/overlap handling without merging, unknown duration/zero counters, tampered saved checks, capture integrity, checksum corruption, first/non-initial fragments and graph precedence. `git diff --check` passed.

Only four new files were added: this report, its JSON companion, `ml/preprocessing/forensic_iot23.py` and `ml/preprocessing/test_forensic_iot23.py`. SHA-256 comparison confirms **all 734 pre-existing project files unchanged**, including historical ML datasets/artifacts/results, original labels, saved validation outputs, extractors and SOC sources. No training, relabelling, raw evidence changes, staging or commits. Historical PCAP RF status remains **`pcap_unvalidated`**.
