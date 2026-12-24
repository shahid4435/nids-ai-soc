# Standalone network detection policy (T08)

This describes implemented v1 behavior. Tests exercise synthetic batches only.
No production threshold, severity mapping or operational accuracy is established.

## Experimental configuration

| Rule (version 1) | Required minimum | Metric | Unit | Range |
|---|---|---|---|---|
| N03 | min_ports | distinct_destination_ports per source, destination and protocol | ports | 1..65536 including port zero |
| N04 | min_packets | observed_packet_count per destination and protocol | packets | >=1 |
| HOST_SWEEP | min_hosts | distinct_destination_hosts per source and protocol | hosts (IP addresses) | >=1 |
| CONNECTION_RATE | min_connections | unique_connection_starts per initiating source and TCP | connections | >=1 |

Every call requires both the minimum and window_ns. Use positive Python integers.
Boolean, float, string, zero, negative or out-of-range values return
invalid_configuration before batch preparation. Missing keyword arguments raise
TypeError. No defaults. All counts use capture-local event time in integer
epoch nanoseconds. Expire times strictly earlier than t - window_ns. Both ends
of [t - window_ns, t] count. Emit when the measured count first reaches or
exceeds the minimum. The metric is a count within the window, not a per-second
estimate. The test_scenarios methods exercise exact, below, above, inclusive
and expired cases in each rule. See each rule's configuration test as well.

## Three separate identity decisions

1. Observation. Within each capture, a repeated observation ID must have
   identical record content. Drop exact repeats and reject conflicts. Sort by
   capture, time and observation ID. IP comparison for measurement uses parsed
   addresses with mapped IPv4 normalized. Raw observation equality remains strict.
2. Measurement. Packet rules require one distinct positive canonical packet
   ordinal linked to the same capture. Different ordinals remain distinct even
   at identical times and endpoints. Check every supported copy against known
   endpoints, protocol, time, size and TCP flags, including after a crossing.
   Missing optional values do not contradict known facts. Use the first eligible
   representation. Shared context never replaces packet identity. Connection
   starts instead require a capture-scoped connection ID and confirmed initiator.
   Changed endpoints or original time invalidate a repeated ID. Repeats cannot
   refresh a start. Composite references and shared context are allowed.
   Within a capture, each original packet reference may belong to only
   one connection ID among eligible connection starts. Conflicting
   ownership rejects the batch as invalid_input, including conflicts
   found in aliases or after a threshold crossing. Multiple packet
   references for the same connection ID remain valid. Shared opaque
   context is permitted. Ownership resets between captures and calls.
   Explicit capture and packet links must agree. Opaque references require
   provider verification. No external evidence lookup occurs.
3. Candidate. Retain one crossing per rule, capture and group per invocation.
   Use latest representatives per distinct port/host, or qualifying packets
   and original starts in window order. Preserve tuple order within each
   representative and retain each evidence string once. Later peaks and
   repeated bursts are suppressed. New calls start fresh. Overlap between
   rules is legitimate even for identical references. Persistent deduplication,
   alert correlation and incident ownership remain with Shahid.

## Evaluation outcomes

| Batch (no other eligible inputs) | N03 / HOST_SWEEP | N04 | CONNECTION_RATE |
|---|---|---|---|
| Empty or eligible below threshold | evaluated | evaluated | evaluated |
| TCP response or missing TCP flags with packet link | insufficient_evidence | evaluated | insufficient_evidence |
| Ordinary linked UDP packets | evaluated | evaluated | unsupported |
| TCP/UDP flows only | unsupported | insufficient_evidence | insufficient_evidence for TCP, unsupported for UDP |
| TCP packet with context only | insufficient_evidence | insufficient_evidence | insufficient_evidence |
| Explicit confirmed TCP starts | unsupported | unsupported | evaluated |
| Unknown types or unsupported protocols only | unsupported | unsupported | unsupported |
| Malformed batch or conflicting identity | invalid_input | invalid_input | invalid_input |
| Invalid supplied parameters | invalid_configuration | invalid_configuration | invalid_configuration |

The table assumes otherwise eligible addresses. Host sweep excludes non-unicast
cases documented in README. Evaluated can include findings. With mixed input,
inspect excluded_count and limitations. A batch status cannot establish coverage
for each capture. Ineligible rows are not negative evidence. Only supported
measurement rows undergo rule-specific evidence checks.

Construction precedes evaluation. Missing mandatory constructor arguments
raise TypeError. Invalid values, including an explicit start without identity
or confirmed direction, raise ValueError. A future adapter must surface these
as invalid input. Raw TCP packets and first-observed flows cannot substitute
for starts. An integer supplied in the wrong unit can be indistinguishable
from a valid timestamp. Preserve provider resolution and verify units upstream.

## Severity proposal and open decisions

Implemented: all candidates are NEEDS_REVIEW with severity None. A threshold
crossing supplies no severity, risk score, confidence percentage or attribution.

Proposed review before assigning any severity:

- Check evidence links, clock quality, coverage gaps, sampling and identity
  reliability. Verify that the count and window measure the intended behavior.
- Compare with normal activity for the source role, service and network scope.
  Consider NAT, inventory, backup jobs, UDP replies and reconnection bursts.
- Seek independent corroboration. Two rules using the same packets do not
  independently prove impact. Record availability or business impact only
  when independently supported. Leave unresolved cases unassigned.
- Before operational use, compare representative labeled normal and unusual traffic across
  roles and time periods. Review false positives, misses, capture quality and
  sensitivity to thresholds on held-out evidence before approving settings.

Shahid and the detection developer must agree on evidence delivery, timing,
address scope, stable connection identities, calibration and severity criteria.
Shahid owns application configuration, integration and prioritization. DNS
observation semantics remain pending. T11 covers volume and resource testing.

## T02 robustness traceability

Rows refer to synthetic unittest methods, omitting the test_ prefix.
F = test_foundation, P = test_port_scan, D = test_dos_like, H = test_host_sweep,
C = test_connection_rate, X = test_policy. Pass refers to the stated check only.

| ID | Check | Test | Status |
|---|---|---|---|
| RB-001 | Empty | X.statuses | Pass |
| RB-002 | Null batch | F.empty_and_invalid | Pass |
| RB-003 | Missing timestamp value | X.timestamp_contract | Pass |
| RB-004 | Invalid IP | F.endpoints | Pass |
| RB-005 | Invalid port | F.endpoints | Pass |
| RB-006 | Optional fields | F.missing_optional, X.packet_aliases | Pass |
| RB-007 | Exact copies and aliases | X.packet_aliases, C.aliases_never_refresh | Pass |
| RB-008 | Conflicting observation or packet | F.duplicate_and_conflict, X.packet_aliases | Pass |
| RB-009 | Reordering | C.expiration_and_recrossing, X.overlap | Pass |
| RB-010 | Equal timestamps | P.equal_times, D.distinct_identical_packets_and_equal_time_order | Pass |
| RB-011 | Independent sources | H.ports_and_source_isolation, C.different_destinations_and_summary | Pass |
| RB-012 | Independent destinations where grouped | P.endpoint_and_transport_groups, D.scenarios DS-009 | Pass |
| RB-013 | Two subthreshold captures | H.capture_isolation, C.capture_scoped_identity | Pass |
| RB-014 | Two qualifying captures | P.capture_groups, D.capture_isolation | Pass |
| RB-015 | Unsupported protocol | H.unsupported, C.packets_and_flows | Pass |
| RB-016 | Mixed inputs | C.mixed_protocols_and_granularities, X.overlap | Pass |
| RB-017 | Large-volume correctness and resources | [T11](BENCHMARK.md) | Pass for sorted and shuffled synthetic batches through 100,000 rows only |
| RB-018 | Repeatability | X.overlap, C.order_reset_and_immutability | Pass |
| RB-019 | Reset after crossing | X.overlap, F.capture_isolation_and_reset | Pass |
| RB-020 | Missing evidence | F.required_fields, X.packet_provenance | Pass |
| RB-021 | Missing capture | F.required_fields | Pass |
| RB-022 | Input immutability | X.overlap | Pass |
| RB-023 | Wrong field, missing value, precision | X.timestamp_contract, F.order_precision_and_immutability | Partial: mislabeled integers need upstream checks |
| RB-024 | Ambiguous initiation | F.connection_identity, C.packets_and_flows | Pass |
| RB-025 | Synthetic fixture namespace | X.fixture_guard | Pass |

The test-only guard checks the capture and evidence namespaces for all 41
fixture cases and rejects unlabelled inputs. It cannot authenticate provenance.
Operational observations do not require synthetic labels. X.overlap also checks
order independence, original evidence and unassigned severity across all rules.
