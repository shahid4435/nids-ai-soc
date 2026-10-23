# Actual UNSW-NB15 PCAP ↔ CSV linkage validation

Version: `nids-unsw-actual-linkage-validation-v1`, 2026-10-17.

**Final disposition: NOT SUITABLE for integration-model training.** The candidate correspondences are reproducible and many are strongly corroborated against actual packets. They do not establish an authoritative source-record membership/boundary contract. **Trusted attack labels: 0; trusted benign labels: 0; transferred labels: 0.** All 43,372 native flows remain unassigned. No model was trained.

This extends the [CSV ingestion/audit](unsw_nb15_csv_validation.md), without changing that snapshot, the extractor, CSVs or PCAP. Full results and source references are in [unsw_nb15_actual_label_linkage.json](unsw_nb15_actual_label_linkage.json).

## Method and reproducibility

1. Recomputed the complete four-CSV candidate search over **2,540,047 source records**. Both `comparison.json` and `candidate_links.jsonl` match the previous canonical audit byte-for-byte; no new matching tolerance or clock offset was introduced.
2. Reloaded the native manifest, checked source/output hashes, content-derived flow IDs, timestamps, protocol and packet ranges. Reloaded original CSV records by **file SHA-256 + one-based data-row**, checking every saved matching field, source `Label`/`attack_cat` and corroboration flag against the original values. No saved flag was accepted as proof on its own.
3. Replayed **all 3,526,992 packets** from `data/external/unsw_nb15/pcap/1.pcap`. Verified exclusive packet ownership and every native flow's actual endpoints, transport protocol, first/last epoch times and all nine numeric features. All **43,372** flow records agree with the packet replay, including accepted/excluded packet accounting. Neither payload meaning nor rule output was used to determine a label.
4. For the **6,616** one-candidate flows with matching timestamp buckets and directional packet counts, independently searched the actual same-tuple packets in the uncertain source interval. Counted source-reference multiplicity, other-flow packets, exact numeric duration agreement and transaction-byte versus native-IP-byte agreement. Byte/duration equality is corroboration only: publisher semantics are not silently asserted to equal native definitions.
5. Repeated the full packet/source validation. Both per-flow results and summary are **byte-identical**.

The capture hash remains `dd31911957f744eaa96da6c3b10237d622c3d2e3f33c8f8a1f12c894b31309ac`. CSV archive/extraction integrity was established in the preceding audit; no publisher signature, capture-ID mapping or packet membership manifest is supplied locally.

## Exact linkage counts and coverage

| Result | Native flows | Coverage of 43,372 |
|---|---:|---:|
| Unique **candidate** source row | **10,304** | Not a trusted-label count |
| Unmatched | **32,912** | Remain unknown |
| Ambiguous: multiple source rows, same binary value | **156** | No majority/vote resolution |
| Conflicting binary candidate labels | **0** | Within this search scope only |
| Any candidate | **10,460** | **24.1169%** |
| Unique + timestamp-bucket + packet-count corroborated | **6,616** | **15.2541%** |
| Additionally exact duration/byte agreement and one-to-one ownership | **6,255** | **14.4217%** |
| Trusted/transferred labels | **0** | **0%** |

Source annotations among all 10,304 unique candidates are **9,509 Label=0 / 795 Label=1**. Among the 6,616 corroborated candidates: **6,361 source Label=0 / 255 source Label=1**. These are supplied CSV values, not labels assigned to native flows.

The stronger 6,255 empirical correspondences carry **6,202 source Label=0 / 53 source Label=1**. They remain withheld under the documented no-transfer policy. The trusted native-label distribution is **0 benign / 0 attack / 43,372 unassigned**; benign coverage of the PCAP remains unresolved despite explicit benign annotations existing in the dataset.

## What the 6,616 packet checks demonstrate

| Additional check | Passing candidates |
|---|---:|
| Source row maps to only one candidate native flow | **6,616** |
| No other native flow's same-tuple packets in searched source interval | **6,616** |
| Source `dur` numerically equals actual packet elapsed time | **6,586** |
| Source directional transaction bytes equal actual directional IPv4 byte totals | **6,284** |
| All preceding checks together | **6,255** |

Thus **30** have duration disagreement and **332** have byte-count disagreement, with overlapping failure sets. No values were repaired, rounded into agreement or dropped to manufacture acceptance. Source integer `Stime/Ltime` was compared using the existing disclosed `[Stime, Ltime+1)` search interpretation; it is not an authoritative timestamp-precision or inclusivity definition. No reconstructed fractional start time was inferred from `dur`.

The interval ownership check establishes completeness **inside the supplied PCAP and searched time bucket only**. It cannot prove that a publisher transaction has no missing packets in an adjacent shard, that publisher flow direction/termination matches the native window policy, or that each matching packet belongs to the source-labelled activity.

## Duplicate keys and mapping multiplicity

Across the complete candidate graph:

- **10,687 candidate edges** refer to **10,687 distinct source rows**.
- **0 source rows → multiple native flows**.
- **156 native flows → multiple source rows**; same-value labels do not remove source identity ambiguity.
- **160 duplicate oriented tuple/start/end key groups**, containing **221 extra source rows** beyond one per key.
- **143 groups** contain field-identical full source records (canonical parsed values, not physical CSV quoting bytes); there are **0 binary-label conflicts within duplicate keys**.

Duplicate-key scope is the source rows participating in this PCAP's candidate graph, not a global dataset leakage census. The three exact CSV-chunk boundary duplicates from the ingestion audit remain preserved. One PCAP is still one capture group; four CSV chunks do not create independent training/validation/test groups.

## Authority decision and limitations

Policy `unsw-no-transfer-without-established-membership-v1` separates **record identity corroboration** from **authority to transfer labels**. It assigns neither `Label` nor `attack_cat` to a native flow using overlap, same-second buckets, counters, majority voting or attack-category text. Nonmatching flows never become benign.

The 6,255 stronger correspondences are substantial empirical evidence worth retaining. They are not declared erroneous. However, the local CSVs provide no capture identifiers/digests, packet membership, original transaction boundaries, precise clock/rounding policy or source-extractor configuration proving the relationship to these separately defined 90-second windows. Other flows are unmatched/ambiguous and some aggregate checks disagree. A one-to-one candidate fingerprint is therefore not promoted to authoritative membership by this validator. Its accepted label count is intentionally zero rather than an estimated or heuristic training set.

**A trustworthy labelled PCAP-derived dataset cannot yet be declared constructed from this validation.** Obtain the source capture/transaction membership and clock/segmentation documentation (or an equivalent authoritative packet/flow mapping), validate it against these retained records, then review an explicit transfer policy. No further seed/threshold experiments, new models or expanded acquisition are required by this task. Independent collection groups would still be needed before any separately authorised model training.

## Reproduction and artifacts

Entry point:

```bash
venv/bin/python -B -m ml.preprocessing.validate_unsw_linkage \
  --pcap data/external/unsw_nb15/pcap/1.pcap \
  --extraction data/external/unsw_nb15/validation/native-integration-flows-v1/1-pcap/extraction \
  --audit data/external/unsw_nb15/validation/csv-linkage-audit-v1/1-pcap \
  --dictionary data/external/unsw_nb15/metadata/UNSW-NB15_features.csv \
  --output /tmp/new-unsw-actual-linkage
```

The input audit must first be reproduced with the preceding report's command if completeness is being re-established. This task did so; the validator separately rereads the original source rows and actual capture. Outputs refuse overwrite and write the completion summary only after verification.

Canonical artifacts: `data/external/unsw_nb15/validation/actual-linkage-v1/1-pcap/flow_linkage_checks.jsonl` and `validation.json`. Each flow retains its ID, source-record references, per-check results, packet verification status and null transferred fields. Resolve the chain through the unchanged native `flows.jsonl` packet ranges to original PCAP ordinals and capture hash.

Files added by this stage:

- `ml/preprocessing/validate_unsw_linkage.py`
- `ml/preprocessing/test_validate_unsw_linkage.py`
- `documentation/integration_model/unsw_nb15_actual_label_linkage.md`
- `documentation/integration_model/unsw_nb15_actual_label_linkage.json`
- The two canonical validation artifacts above.

No existing project file was modified.

## Tests and preservation

**332 tests passed**: preprocessing **68** (including **12 new** actual-linkage tests), historical inference/compatibility **47**, integration **19**, incident/SOC **167**, pipeline **19**, FTP **12**. Session controls passed **17/17**; capture replay passed **7/7**; no skips reported. Tests cover raw-packet replay, source-row and flag verification, rehashed false metadata, duplicate/conflicting annotations, one-to-many mappings, timing disagreement, unknown nonmatches, disabled transfer even for strongly corroborated attack annotations, output non-overwrite and byte-identical repeated validation.

Full source audit and packet validations reproduced; source/capture/extractor hashes remain valid. Before/after SHA-256 checks verified all **715 pre-existing project files unchanged**. No model was trained; historical datasets, RF artifacts, thresholds, experiments/results, extractor and SOC functionality were not modified. The historical compatibility assessment remains integrity-verified and `pcap_unvalidated`. `git diff --check` passed.
