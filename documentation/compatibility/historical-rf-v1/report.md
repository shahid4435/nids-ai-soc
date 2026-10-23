# Historical RF / PCAP compatibility audit

**Decision: BLOCKED.**

Current unmodified exporter plus adapter cannot recover reference semantics from CSV. Historical extractor identity is missing; no claim that all future packet-based implementations are impossible.

No extractor, adapter, model or research result was changed.

All 78 features are structurally mapped; zero are certified against the unknown historical generator.
23 existing time scalings and the checked duplicate-header alias are structural conversions, not full semantic repairs.

## Packet counterexamples

| Check | Observed | Expected | Matches |
| --- | --- | --- | --- |
| cwr_information_loss | True | False | False |
| session_first_packet_count | 2 | 1 | False |
| two_packet_iat_total_seconds | 0 | 2 | False |
| whole_frame_bytes | 118 | 10 | False |
| population_length_std | 1.0 | 1.4142135623730951 | False |
| tcp_option_header_bytes | 40 | 64 | False |
| idle_gap_seconds | 0 | 16 | False |
| bidirectional_forward_packets | 2 | 2 | True |
| bidirectional_backward_packets | 1 | 1 | True |
| duration_seconds | 2.0 | 2 | True |
| packet_rate_per_second | 1.0 | 1 | True |

## Real capture

```json
{
  "path": "data/pcap/bruteforce.pcap",
  "sha256": "d06135c0405803a0a6fbf0b595ba6e2b9264a9cbea4f012b6fbb9b6ee596e402",
  "eligible_packets": 606,
  "extracted_flows": 30,
  "exported_packet_total": 636,
  "valid_rows": 30,
  "rejected_rows": 0,
  "feature_count": 78,
  "exact_feature_order": true,
  "all_values_finite": true
}
```

## Feature-by-feature review

Every row remains uncertified for historical training semantics.

| Feature | Assessment | Reason |
| --- | --- | --- |
| Destination Port | equivalent_local_only | Destination port is retained; flow orientation and historical session boundaries remain unverified. |
| Flow Duration | transformable_units_only | Seconds to microseconds already implemented; historical flow boundaries/termination remain unknown. |
| Total Fwd Packets | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Total Backward Packets | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Total Length of Fwd Packets | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Total Length of Bwd Packets | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Max | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Min | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Mean | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Std | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Max | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Min | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Mean | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Std | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Flow Bytes/s | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Flow Packets/s | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Flow IAT Mean | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Flow IAT Std | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Flow IAT Max | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Flow IAT Min | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Total | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Mean | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Std | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Max | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Min | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Total | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Mean | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Std | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Max | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Min | incompatible | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd PSH Flags | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Bwd PSH Flags | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Fwd URG Flags | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Bwd URG Flags | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Fwd Header Length | incompatible | IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths. |
| Bwd Header Length | incompatible | IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths. |
| Fwd Packets/s | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Bwd Packets/s | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Min Packet Length | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Max Packet Length | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Packet Length Mean | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Packet Length Std | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Packet Length Variance | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| FIN Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| SYN Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| RST Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| PSH Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| ACK Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| URG Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| CWE Flag Count | incompatible_information_loss | Actual CWR is not exported; forward URG is copied instead. Identical CSVs can require different true CWR values. |
| ECE Flag Count | incompatible | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Down/Up Ratio | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Average Packet Size | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Avg Fwd Segment Size | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Avg Bwd Segment Size | incompatible | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Header Length.1 | transformable_alias_only | Duplicate alias is checked against all processed training rows; underlying header semantics still mismatch. |
| Fwd Avg Bytes/Bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Fwd Avg Packets/Bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Fwd Avg Bulk Rate | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Bwd Avg Bytes/Bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Bwd Avg Packets/Bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Bwd Avg Bulk Rate | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Subflow Fwd Packets | incompatible | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Subflow Fwd Bytes | incompatible | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Subflow Bwd Packets | incompatible | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Subflow Bwd Bytes | incompatible | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Init_Win_bytes_forward | unresolved | Zero doubles as an unset sentinel, allowing a later nonzero window to replace an initial zero; absent-direction/reference sentinels unknown. |
| Init_Win_bytes_backward | unresolved | Zero doubles as an unset sentinel, allowing a later nonzero window to replace an initial zero; absent-direction/reference sentinels unknown. |
| act_data_pkt_fwd | incompatible | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| min_seg_size_forward | incompatible | IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths. |
| Active Mean | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Active Std | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Active Max | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Active Min | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Mean | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Std | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Max | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Min | incompatible | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |

## Data and resolution

No suitable independently labelled PCAP-derived training set; benchmark CSV labels cannot be transferred to unrelated local captures.

Recover historical generator/configuration and paired PCAP/78-feature reference fixtures, or obtain independently labelled benign/attack captures with flow/session label provenance, pin a shared tested extractor, and train a separate integration RF with isolated validation/test data.

Saved Java evidence: 54/78 comparisons match, over 13 features and six fixtures. It was not rerun; its generator is not certified as the training generator.

Do not relabel converted features as native benchmark inputs or infer attack labels from names/rule hits.
