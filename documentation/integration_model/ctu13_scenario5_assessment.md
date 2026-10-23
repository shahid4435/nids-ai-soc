# CTU-13 Scenario 5: pre-acquisition assessment

2026-10-20 · **Decision: DEFER** · **C&C reconciliation: PARTIALLY RESOLVED** · **Packet linkage: PLAUSIBLE BUT UNVERIFIED**

The complete publisher **15-field CSV, binary Argus source and alternate 33-field export all contain 24 explicit C&C records**, below the approved **100 critical C&C rows per qualifying origin**. A pinned reader now verifies their annotation relationship and exposes directional measurements. The historical table's 206 remains unexplained; no additional current records qualify under the publisher's explicit C&C section. Full-payload Normal controls and packet/native compatibility remain unverified. **No PCAP was acquired, labels transferred, native features changed, or model trained.**

This assessment refines the metadata-only recommendation in [v2 screening](v2_dataset_screening.md); it does not change historical results or the [approved v2 gate](v2_data_feature_plan.md). [Machine-readable results](ctu13_scenario5_assessment.json) preserve source hashes, original label counts, representative row/byte/hash references, field mappings and gate decisions.

## 1. Evidence inspected

Official source: [CTU-Malware-Capture-Botnet-46 / Scenario 5](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/). The [publisher overview](https://www.stratosphereips.org/datasets-ctu13) recommends its bidirectional Argus annotations over the older unidirectional labels and describes manual scenario analysis.

Only annotations/configuration/schema metadata were obtained. Originals and HTTP range headers are preserved under `data/external/ctu13/CTU-Malware-Capture-Botnet-46/{labels,metadata}/`, ignored by the existing data policy.

| Official artifact | Inspected | Purpose |
|---|---:|---|
| `detailed-bidirectional-flow-labels/capture20110815-2.binetflow` | Complete **17,766,203 bytes** | Actual label/schema census, 129,832 records |
| `README.md` | 4,580 bytes | Scenario, capture scope, label caveats, attribution |
| `argus.conf` / `ra.conf` | 20,556 / 2,089 bytes | Posted flow generation/export settings |
| `ralabel-flowfilter.conf.generic` | 80,889 bytes | Publisher label definitions and uncertainty; includes templates for multiple experiments |
| `capture20110815-2.biargus.long.labeled` | Complete **28,222,440 bytes** | Original binary annotations decoded twice with pinned `ra`; original 4 KB sample still preserved |
| `capture20110815-2.binetflow.2format` | Complete **32,079,494 bytes** | Alternate official 33-field schema also has 129,832 records and the same original labels; no hidden 206-record CC set |
| `bro/conn.log` | First **2,048 bytes** only | Declared schema has UID/directional counters but **no label fields**; full log not acquired |

CSV SHA-256: `ef5c9ed6895d4ca5aec723449dae30054ccd1f6b091713a52ffcb681ff78a02c`. Binary SHA-256: `52e67efd91cec2b936791e6e02c7453c4e833b33c5e7a79fbc5113fd3345240e`; its first 4,096 bytes match the earlier source sample exactly. Authenticated-origin/local-copy hashes are recorded; no independently published annotation checksum was verified. The README's executable SHA-256 is **not a PCAP digest**. No PCAP hash is claimed.

CTU-13's [official index](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/) links CC BY 2.0; the scenario README permits attributed use. Cite Garcia, Grill, Stiborek and Zunino, *An empirical comparison of botnet detection methods*, Computers & Security 45 (2014), 100–123, DOI `10.1016/j.cose.2014.05.011`. No new access restriction was inferred from the older IoT-23 notices.

## 2. Annotation structure and actual composition

The complete UTF-8, headered, comma-separated file has this exact **15-field order**:

`StartTime, Dur, Proto, SrcAddr, Sport, Dir, DstAddr, Dport, State, sTos, dTos, TotPkts, TotBytes, SrcBytes, Label`

All **129,832 records** parsed successfully, with **zero malformed/invalid numeric records**. Empty ports/TOS values are retained, not filled: 797 empty `Sport`, 377 `Dport`, 858 `sTos`, 6,896 `dTos`. Unsupported protocol types remain explicitly represented in the census. There are **zero exact duplicate rows**, **zero duplicate oriented 5-tuple + StartTime keys**, and **zero different-label groups on that source key**. Source-key uniqueness is encouraging; it is not proof of unique native-flow membership.

| Original publisher label population | Actual rows | Interpretation |
|---|---:|---|
| `From-Botnet…` | **901** | Publisher malware-origin context, including the 24 explicit CC rows; not a new project binary label |
| `From-Normal…` | **4,660** | Publisher-designated Normal sources |
| `To-Normal…` | 11 | Separate original directional category; do not silently collapse it into From-Normal |
| `Normal-V46-HTTP-windowsupdate` | 8 | Separate publisher Normal designation |
| Background-labelled remainder | **124,252** | Unknown for binary detection; **never default Benign** |
| **Total** | **129,832** | No rows dropped or relabelled |

The publisher explicitly cautions that `To-Botnet` describes unknown incoming traffic, not inherent maliciousness. No such prefix occurs in this CSV. Preserve all source strings, including `flow=`. Publisher authority means these labels are independent of **project** rules; the documented process itself includes analyst/host/protocol filters and is not a guarantee of malicious intent for every packet. Do not rerun the publisher filters to manufacture new packet labels.

The README also qualifies some server-based Normal identifications as less reliable. They remain original publisher labels; this assessment neither strengthens their authority nor silently removes them.

**Current explicit C&C labels:**

| Unmodified label after its original `flow=` prefix | Rows |
|---|---:|
| `From-Botnet-V46-TCP-CC1-HTTP-Not-Encrypted` | 5 |
| `From-Botnet-V46-TCP-CC12-HTTP-Not-Encrypted` | 11 |
| `From-Botnet-V46-TCP-CC5-Plain-HTTP-Encrypted-Data` | 7 |
| `From-Botnet-V46-TCP-CC7-Custom-Encryption` | 1 |
| **Total** | **24** |

These labels occur in the publisher configuration's explicit C&C section. All 24 records are TCP, have positive durations **0.324835–71.379028 seconds**, complete endpoint/port keys, and positive source and destination **Argus transaction-byte** contributions. That is promising directional evidence, **not proof of native transport payload or R membership**. Their 17 distinct original counter/state patterns are not native nine-feature vectors. There are only 24 source records to link one-to-one, so they cannot provide 100 critical rows by splitting, duplication or relabelling.

**Reconciliation: PARTIALLY RESOLVED.** The historical table lists **206 C&C / 695 other Botnet / 4,679 Normal / 124,252 Background**. All three inspected complete source artifacts have 129,832 records and identical original label populations, including the same four explicit CC strings and **24 CC records**. Exact membership in the **55 publisher label definitions** within `# CC #` through `# END CC #` also returns exactly those 24, with no additional qualifying current labels. The alternate 33-field export matches the controlled binary decode's shared endpoints, counters, durations and labels in original record order. Different published schemas therefore do not reveal a hidden 206-record explicit C&C set, filtering, aggregation, renaming or reclassification among these current artifacts.

The binary is dated 2014-07-18, the 15-field CSV 2017-01-31 and the alternate export 2017-05-08 in the official directory. Differing publication dates do not establish different semantic versions. The generic filter places the 181 SMTP-proxy records **outside** its explicit C&C section (lines 175–544); promoting those or other Botnet records to C&C would be unsupported. The table's **206** remains an unreconciled historical category, not a transferred label count. Missing evidence is the **exact historical input snapshot and category-selection/counting method used for that table**. No inspected publisher source identifies an authoritative mapping for the additional 182 records.

The generic configuration also expresses uncertainty beside `CC12`; its 11 source labels remain unchanged. This is a label-quality caveat, not permission to discard or reinterpret them.

## 3. Scenario and Benign-control suitability

**Publisher-documented:** August 15, 2011, a Windows XP VM infected with probable Virut in a fast-flux experiment. The scenario timeline describes roughly 30 minutes of overall traffic and a shorter VM capture. **Measured from original labels:** HTTP C&C/custom or encrypted data, spam, attempts, DNS and web/download activity. The generic configuration's many other experiment templates are not evidence those behaviors occurred here.

This differs from v1's IoT-23 forward-only singleton-dominated training population and is a plausible behavioral/domain extension. Actual native-vector diversity and learned benefit are **not established** without packets. One VM/scenario remains **one origin**, regardless of how many destination addresses or Normal hosts occur; shared Stratosphere laboratory dependencies also remain.

The complete router annotations include **1,687 From-Normal TCP records** with positive duration and byte contributions in both directions, **1,354** of them at most 90 seconds. They might be useful controls **if matching full-payload packets were available**. However:

- The complete all-traffic router PCAP is private.
- The public full-payload botnet PCAP was captured at the infected VM interface; it is not the complete Normal population. No assumption is made about which Normal-labelled records it contains.
- The public mixed derivative is truncated to TCP 54 / UDP 42 / ICMP 66 bytes. The unchanged native extractor rejects truncated packets; its payload measurements cannot be validated by bypassing that exclusion.

Both Botnet and Normal labels exist in the router annotations. A usable mixed **packet-linked** binary group, comparable native R controls and independent capture groups have **not** been demonstrated.

## 4. Argus configuration and native-feature compatibility

### Pinned reader and complete decode

The isolated reader is **Argus `ra` 3.0.8.4**, official tag `v3.0.8.4`, commit **`04688538a0d0f5ecc466ba84b2882b98a46072d2`**. Source archive SHA-256: `0cf212e907a37511d52af02704a726c7929d0b67114710a5bf6fa1eccaaab128`; executable SHA-256: `56af416c3078965bc78d6024e20a3c2f93adfe5f391a732a59763df310bfa888`. Source, executable, generated configuration and build logs are retained under `metadata/argus_reader_validation_v1/tooling/`. No source patches or global installation were made. Compiler/dependency versions, compatibility-warning flags and exact build commands are pinned in `reader_build_manifest.json`; machine binaries are not claimed bit-identical across platforms.

Controlled options are `-X -n -u -p 6 -M TZ=UTC -c , -L 0 -Z b`: ignore ambient `.rarc`, numeric ports, epoch seconds/microseconds, explicit UTC and flag rendering, CSV output and explicit columns. `reader_command.json` and `directional_reader_command.json` record complete argument lists. No filters, aggregation, label changes or packet processing were used. Both complete primary exports contain **129,832 records**, are **byte-identical** (23,851,232 bytes each; SHA-256 `acd6b9d93b5cf95ea7d987cc6280733387aef0777023ed4575f39f618a684856`) and have empty stderr. The exact output headers were checked because unsupported requested fields can be silently omitted by this reader.

The reader exposes epoch start/end, directional timestamps, endpoints/ports/protocol, directional packet/transaction-byte/application-byte displays, labels, monitor ID, sequence and original record offset. Every record's directional packet and transaction-byte sums equal its totals. **Source SHA-256 + byte offset** gives a stable original-record reference; offsets are unique, but monitor-ID/sequence pairs have **35 duplicate extra records**, so sequence is not a unique flow/session ID.

All **129,832** binary records uniquely correspond to CSV records on formatted time/protocol/source/destination addresses, with **zero differences in original label, duration or shared packet/byte totals**. Formatting stored epochs in `Europe/Prague` reproduces the CSV calendar timestamps; this verifies a relationship between these artifacts, **not PCAP clock accuracy or a permitted assumed PCAP shift**. Full endpoint/time keys match **129,105** records. The other **727** have blank CSV versus zero reader port displays (657 ICMP, 11 IPv6-ICMP, 58 TCP, one IPX/SPX); both values remain preserved, and these are not accepted as exact 5-tuple/packet matches. All 24 CC records are in the exact-key group.

### Timing and missing-value qualifications

Global `LastTime - StartTime` differs from displayed `Dur` in **16,390** records, including **25** differences over one second; **170** global `LastTime` values differ from the maximum printed directional endpoint. Do not treat every small display difference as corruption or every endpoint as a complete session boundary. For all 25 larger cases, raw time-DSR flags and the [pinned reader implementation](https://github.com/openargus/clients/blob/04688538a0d0f5ecc466ba84b2882b98a46072d2/common/argus_client.c) verify a specific projection: the record has source start/end and destination start, **without a destination-end flag**; global LastTime selects source end, while duration includes the later destination start. The reader can display the missing destination end as its start. No raw timestamp corruption is thereby established and no timestamp was repaired. All 25 cases retain Background-family labels; **none of the 24 CC records has a duration/bounds discrepancy**.

For example, record offset `11625020` has source end `1313420083.579871`, a later start-only destination timestamp, and displayed duration `974.162598`; global LastTime is not its latest directional timestamp. Raw DSR bytes, original labels and source references for all 25 cases are recorded in `reader_semantic_checks.json`.

Application-byte displays need a separate presence qualification: the pinned reader initializes absent application metrics to zero for one meter subtype. A printed zero therefore **does not prove zero transport payload**. All 24 CC records have positive decoded packet counts in both directions and positive printed application bytes, but equality to native decoded payload measurements remains unverified. No reader defaults were passed into model features.

**Posted configuration facts:** bidirectional `CLASSIC_5_TUPLE`; status reporting interval **3,600 seconds**; application-byte metrics, directional timestamps and TCP-performance generation enabled. Protocol timeout assignments are commented. Reporting interval is not native active timeout, and commented values are not verified overrides. The exact original Argus/ra build, runtime defaults, invocation and command-line overrides are **not pinned** by these files. The [official manuals](https://openargus.org/oldsite/man/man1/ra.1.pdf) describe version 3.0.8, not proof that this scenario used that exact executable.

The original CSV contains calendar time with six fractional digits and **no timezone or epoch**; the binary now provides stored epochs for the demonstrated CSV comparison above. Exact packet timing, clock accuracy and capture-vantage alignment still require original packets. Posted `label:40` formatting also cannot establish the exact historical export command: actual CSV labels reach **61 characters**.

| Native feature(s) | Available Argus evidence | Current compatibility conclusion |
|---|---|---|
| `duration_seconds` | Stored epochs, directional endpoints and `Dur` | Exposed; reader projections/display precision do not establish native packet bounds or clock alignment |
| `fwd_packets`, `bwd_packets` | Binary `SrcPkts`, `DstPkts`, totals | Decoded and internally consistent; native first-observed direction and identical membership unverified |
| `fwd_ip_bytes`, `bwd_ip_bytes` | Binary directional transaction bytes | Layer/accounting equivalence to IPv4 `total_length` and native orientation unverified |
| `fwd_payload_bytes`, `bwd_payload_bytes` | Binary application-byte displays | Metric presence and application/transport semantics matter; no automatic equivalence or zero-fill |
| `fwd_tcp_flag_or`, `bwd_tcp_flag_or` | Explicit controlled `-Z b` output | Flag display mode pinned; native low-eight-bit OR and direction still need packet-oracle validation |

The native extractor's first-observed orientation, **90-second active / 240-second idle** windows and FIN/RST treatment remain unchanged. Same tuple does not imply same window. Tuple/protocol/time/label fields are linkage metadata, **not new predictors**. The standard CSV cannot reproduce or validate all nine native features by itself; those features must ultimately come from supported original packets.

The reader/configuration uncertainty is now substantially reduced; **the exact original generator build remains unknown**, and packet membership is still unverified. No hand-written replacement Argus decoder or parallel security pipeline was created. The sampled Bro schema has no publisher labels, so a Zeek UID alone does not remove the remaining Argus-to-packet linkage problem.

## 5. Linkage assessment and v2 gate

**PLAUSIBLE BUT UNVERIFIED for PCAP linkage:** the binary now exposes useful record keys/counters and preserves publisher labels, but no original packets establish membership across router/VM views. The current strict IoT-23 adapter still cannot consume Argus unchanged. A future minimal bridge must preserve missing/presence semantics and rejection accounting; it must not relax checks, merge records or manufacture labels.

| Component | Classification | Evidence boundary |
|---|---|---|
| Original binary → pinned reader rows/labels | VERIFIED | Complete source, hashes, count, schema and two identical decodes |
| Binary rows → publisher CSV labels/counters | VERIFIED | Unique time/protocol/address correspondence for all rows; exact full-key agreement for 129,105; 727 port-display differences retained |
| Epoch → published calendar display | VERIFIED | Complete artifact-to-artifact comparison in Europe/Prague; not capture-clock validation |
| Stable original annotation reference | VERIFIED | File digest + unique record byte offset; sequence alone is insufficient |
| Public PCAP → same Argus packet population | PLAUSIBLE | Publisher provenance connects scenario artifacts; router/VM vantage and actual membership untested |
| Argus record → native window/direction | UNVERIFIED | No packet extraction or native segmentation comparison |
| Counter/payload/flag → native nine features | UNVERIFIED | Stored displays do not prove layer, presence, direction or exact native formulas |
| Direct use of existing Zeek validator | BLOCKED | Source-specific schema/semantics bridge still required |

No native flows exist for this assessment: strong, ambiguous, unmatched, conflicting and native R counts are **null/NOT TESTED**, not zero.

| Gate | Status | Scenario-5 evidence / outstanding work |
|---|---|---|
| G01 authority/access/integrity | PARTIAL | Authoritative annotations, attribution basis and acquired hashes verified; original PCAP not acquired/hashed |
| G02 packet-backed one-to-one lineage | BLOCKED | Annotation correspondence verified; packet membership, native direction and capture-clock alignment untested |
| G03 independent groups | BLOCKED | One potential origin, no qualified T1/T2/V/H set; Capture-34 diagnostic-only |
| G04 classes/C&C/controls/diversity | BLOCKED | Both current sources confirm only 24 explicit CC labels; 100-per-origin floor unmet; actual native R/control/vector coverage untested |
| G05 quality/selection | PARTIAL | Missing/zero displays and reader timing projections documented; packet quality/retention and CC12 uncertainty unresolved |
| G06 feature contract/parity | PARTIAL | Native nine unchanged; pinned decode/counters available, but packet-grounded layer/presence/direction/parity unverified |
| G07 origin/replay/collisions | NOT TESTED | No original packet/vector audit |
| G08 frozen v2 release/accounting | NOT TESTED | Source metadata preserved; no v2 labelled subset or partitions |
| G09 protected holdout | NOT TESTED | Capture-49 reservation preserved; its labels/features not consumed |
| G10 evaluation targets | BLOCKED | Intended-use targets remain unset in v2 plan |
| G11 preservation/regressions | PASS | Separate assessment/evidence, checks below; existing code/data/models unchanged |
| G12 training authorization | BLOCKED | Training expressly outside this task |

## 6. Acquisition decision and exact next evidence

**DEFER.** Acquiring the approximately 30M botnet PCAP now would not resolve the publisher C&C taxonomy discrepancy or establish the unavailable full Normal packet population. It could eventually serve a small malicious/semantics witness, but current evidence does not justify it as the next qualifying v2 core-source acquisition.

The pinned binary inspection is complete; do not repeat it or reacquire these annotations. The exact remaining source-authority blocker is the publisher's historical input snapshot and category predicate for **206**, or an independently labelled alternative with enough C&C volume. No additional current C&C records are justified by the inspected taxonomy. Establish a defensible full-payload Benign-control source separately. Do not expand CC membership, lower floors or substitute Capture-34/Capture-49. Four CC subtypes and 17 original counter/state patterns describe annotation diversity only, not native feature diversity or sufficient per-origin support.

If authoritative new evidence changes this decision, a later bounded task would reuse all acquired annotations, reader and configuration, then inspect the original [botnet PCAP](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-46/botnet-capture-20110815-fast-flux.pcap). It must answer: complete/integral source? two identical native extractions? verified clock/vantage/tuple alignment? unique packet membership and directional counters/bounds? correct byte/payload/flag semantics? exact rejected/retained class/R/vector coverage? **This task acquires no PCAP and trains no model.**

## Validation

Current validation: **149 existing tests passed** (67 native/annotation/linkage tests; 82 group-comparison, compatibility/semantic-audit, pipeline and end-to-end SOC regressions). **78 focused reader/source/schema/provenance checks passed**, including the complete alternate schema, repeated reader exports, original labels/counters, all 25 larger raw timestamp-qualifier witnesses, source hashes and protected data. Exact commands and check names are in the JSON/evidence companions. No new production validator or test framework was added.

The two assessment documents are the only existing files updated. **All 1,056 other pre-existing files remain unchanged**, with recorded SHA-256 or size/mtime comparisons. Complete frozen Capture-9/3/34 record files also match their release hashes; both model hashes and the Capture-49 reservation are unchanged. Earlier assessment snapshots remain preserved under the new evidence directory. `git diff --check` and explicit whitespace checks for the two untracked report files pass. New source annotations, reader/build artifacts and derived audits remain ignored dataset evidence. No frozen subset, split, historical experiment/result, feature, threshold or SOC source was modified; no PCAP was acquired and no model trained.
