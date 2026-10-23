# Historical PCAP feature dispositions

PCAP inference BLOCKED: compatibility_unvalidated. This is an assessment, not an executable feature contract.

| Feature | Family | Final status | Existing evidence / blocker |
|---|---|---|---|
| Destination Port | counts_flags_rates_direction_duration | unresolved | Destination port is retained; flow orientation and historical session boundaries remain unverified. |
| Flow Duration | counts_flags_rates_direction_duration | unresolved | Seconds to microseconds already implemented; historical flow boundaries/termination remain unknown. |
| Total Fwd Packets | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Total Backward Packets | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Total Length of Fwd Packets | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Total Length of Bwd Packets | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Max | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Min | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Mean | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Packet Length Std | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Max | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Min | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Mean | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Bwd Packet Length Std | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Flow Bytes/s | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Flow Packets/s | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Flow IAT Mean | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Flow IAT Std | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Flow IAT Max | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Flow IAT Min | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Total | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Mean | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Std | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Max | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd IAT Min | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Total | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Mean | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Std | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Max | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Bwd IAT Min | inter_arrival | unresolved | Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient. |
| Fwd PSH Flags | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Bwd PSH Flags | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Fwd URG Flags | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Bwd URG Flags | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Fwd Header Length | headers | unresolved | IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths. |
| Bwd Header Length | headers | unresolved | IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths. |
| Fwd Packets/s | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Bwd Packets/s | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Min Packet Length | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Max Packet Length | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Packet Length Mean | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Packet Length Std | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Packet Length Variance | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| FIN Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| SYN Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| RST Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| PSH Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| ACK Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| URG Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| CWE Flag Count | cwr_vs_forward_urg | unresolved | Actual CWR is not exported; forward URG is copied instead. Identical CSVs can require different true CWR values. |
| ECE Flag Count | counts_flags_rates_direction_duration | unresolved | Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified. |
| Down/Up Ratio | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| Average Packet Size | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Avg Fwd Segment Size | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Avg Bwd Segment Size | packet_lengths_statistics | unresolved | Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction. |
| Fwd Header Length.1 | headers | unresolved | Duplicate alias is checked against all processed training rows; underlying header semantics still mismatch. |
| Fwd Avg Bytes/Bulk | bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Fwd Avg Packets/Bulk | bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Fwd Avg Bulk Rate | bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Bwd Avg Bytes/Bulk | bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Bwd Avg Packets/Bulk | bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Bwd Avg Bulk Rate | bulk | unresolved | Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable. |
| Subflow Fwd Packets | subflows | unresolved | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Subflow Fwd Bytes | subflows | unresolved | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Subflow Bwd Packets | subflows | unresolved | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Subflow Bwd Bytes | subflows | unresolved | Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable. |
| Init_Win_bytes_forward | initial_windows | unresolved | Zero doubles as an unset sentinel, allowing a later nonzero window to replace an initial zero; absent-direction/reference sentinels unknown. |
| Init_Win_bytes_backward | initial_windows | unresolved | Zero doubles as an unset sentinel, allowing a later nonzero window to replace an initial zero; absent-direction/reference sentinels unknown. |
| act_data_pkt_fwd | counts_flags_rates_direction_duration | unresolved | Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown. |
| min_seg_size_forward | headers | unresolved | IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths. |
| Active Mean | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Active Std | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Active Max | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Active Min | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Mean | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Std | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Max | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |
| Idle Min | active_idle | unresolved | Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown. |

## Remaining blockers

- Historical extractor revision/dependencies/configuration and all-78 paired PCAP/reference outputs are absent.
- Current export loses CWR, singleton-IAT, initial-zero-window and ordered-gap state; CSV transforms cannot restore lost information.
- Counts, header/length populations, ddof, subflow/bulk and flow termination/direction are not historically certified.
- No independently labelled suitable PCAP-derived training/validation dataset exists in inspected resources.
