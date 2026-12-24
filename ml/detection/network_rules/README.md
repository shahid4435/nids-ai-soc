# Independent network detection foundation

Provisional contracts and N03/N04/HOST_SWEEP for standalone, in-memory use. No parser, model,
application adapter, persistence or response action is included. These frozen
Python dataclasses use tuples for immutable sequences. They are not the existing
PeelSight evidence schema. Omitted optional values default to None unless noted.
Use keyword arguments. Missing required constructor arguments raise TypeError,
invalid values raise ValueError. Map construction errors to invalid_input or,
for threshold settings, invalid_configuration at the rule boundary.

## Observation (network-observation-v1)

Required unless marked optional or conditional. Strings must contain non-whitespace.

| Field | Type and meaning |
|---|---|
| schema_version | str, defaults to network-observation-v1 and must match |
| capture_id, observation_id | str, together identify one observation |
| evidence_refs | nonempty tuple of original evidence strings in supplied order |
| observation_type | str, packet, flow or connection_start. Other kinds can be excluded during preparation |
| timestamp_ns | int Unix epoch nanoseconds UTC. Packet time, observed start event time or flow start |
| source, destination | Endpoint objects with ip (IPv4/IPv6 str) and port (int 0..65535, required for TCP/UDP, otherwise optional) |
| protocol | uppercase str, default preparation accepts TCP and UDP |
| timestamp_resolution_ns | optional positive int indicating source precision |
| packet_bytes | optional positive int, packet only. Agree byte accounting before use |
| tcp_flags | optional int 0..511, TCP packet only |
| direction_basis | str, defaults to unknown. Other values are packet_direction, first_observed, initiator_confirmed |
| connection_id | optional str, required for connection_start together with initiator_confirmed |
| flow_start_ns, flow_end_ns | int, required only on flows. Start equals timestamp_ns and cannot exceed end |
| packet_count, byte_count | optional flow-only integers, respectively positive and nonnegative |

Do not infer initiation from first-observed flow orientation or expand flows into
invented packet times. Integer timestamps are preserved without float conversion.
A wrongly supplied integer in seconds cannot reliably be distinguished from an
early epoch timestamp. The provider must declare units correctly and preserve
source resolution. Normalize IP spelling upstream before grouping equivalent IPs.

## Preparation and results

Call prepare(rows, observation_type="packet") with a list or tuple of Observation
objects. Optional protocols is a nonempty tuple of uppercase names. Optional
required is a tuple of additional non-null fields (packet_bytes, tcp_flags,
connection_id, packet_count, byte_count or timestamp_resolution_ns).

Success returns (groups, excluded_count). Each capture maps to a tuple ordered by
(timestamp_ns, observation_id). No state carries across calls. Exact repeats of
the same capture/observation identity count once. Conflicts reject the batch.
Distinct IDs may share evidence. References are preserved without validating
against an external store. Exclusions count duplicate and ineligible input rows.
Empty input returns ({}, 0). A rule can report evaluated with zero candidates.
Preparation alone makes no detection decision.

Unusable input returns an EvaluationResult. The same type represents rule output.
Fields are status (required str), candidates (tuple of Candidate, default empty),
evaluated_count and excluded_count (nonnegative ints, default zero), and
limitations (tuple of strings, default empty). Counts on rejected batches default
to zero. Candidates require evaluated status and a positive evaluated_count.

- evaluated means a completed evaluation, possibly with no findings.
- insufficient_evidence means matching observations lack requested measurements.
- unsupported means no matching observation kind or protocol.
- invalid_input means malformed records or conflicting identities.
- invalid_configuration means invalid preparation settings or rule parameters.

For mixed captures, report exclusions and assess coverage per capture before
interpreting absent findings. No outcome establishes that traffic is benign.

## Candidate (network-candidate-v1)

One measured quantity per candidate. Required strings are rule_id, rule_version,
detection_type, capture_id and explanation. Fixed fields are schema_version
(network-candidate-v1), status (NEEDS_REVIEW) and severity (None pending agreement).
Optional source and destination are Endpoint objects, protocol is an optional
string. Leave varying summary endpoints unset. limitations defaults to an empty
tuple of strings. evidence_refs is a required nonempty tuple of unique original
supporting strings, in deterministic selection order.

Required window_start_ns and window_end_ns are inclusive integer epoch nanoseconds.
Their difference equals threshold.window_ns. Required threshold is a Threshold
with metric and unit strings, positive integer value and positive integer window_ns.
Required observed_value is an integer in that same unit at or above the threshold.
These are experimental parameters with no operational defaults. N03 selects
evidence at the first crossing per capture and group. Later peaks may be omitted.
Candidates are review suggestions only. Never create alerts or incidents here.

## Synthetic tests

From the development checkout root run:

    python -B -m unittest -v ml.detection.network_rules.tests.test_foundation

tests.fixtures supplies capture(label), evidence(label, ordinal), packet(ordinal),
flow(), connection_start(ordinal) and port_cases(). Ordinals start at one.
Use a distinct fixed label for each independent synthetic capture. References use
synthetic:capture:sha256: plus a label digest and #packet= ordinal suffix. They
are never evidence from actual captures. Scenario labels and expected counts and
references stay in tests. PS-001 and PS-002 are synthetic regression inputs.

Shahid owns observation delivery, evidence linkage, packaging and application
integration. General traffic availability, direction and byte semantics, severity,
DNS fields and final schema compatibility remain pending.

## N03 version 1 - destination-port diversity

From the checkout root, using only synthetic observations:

```python
from ml.detection.network_rules.port_scan import evaluate
from ml.detection.network_rules.tests.fixtures import port_cases

case = port_cases()[1]
result = evaluate(case.observations, min_ports=case.distinct_port_threshold,
                  window_ns=case.window_ns)
```

Both keyword arguments are required. Supply a positive integer min_ports (up to
65536 including port zero) and a positive integer window_ns. No operational
defaults are validated. Invalid values return invalid_configuration. N03 uses
Threshold("distinct_destination_ports", "ports", min_ports, window_ns).

Only packet observations qualify. TCP requires SYN with ACK, FIN and RST clear.
Other flags may accompany SYN. This filters ordinary responses but cannot prove
who initiated a connection. Missing flags exclude a TCP row. UDP has no such
handshake, so all observed UDP directions count and replies can cause findings.
Flow or connection-only input is unsupported. Supported packets with no
qualifying evidence return insufficient_evidence. Empty input and qualifying
traffic below threshold return evaluated without candidates. Check excluded_count
and limitations for partial coverage. evaluated_count includes eligible rows
after a group has crossed, even though no more candidates are emitted for it.

Group by capture, canonical observed source IP, destination IP and protocol.
Source ports do not split a group. For each time t in preparation order, discard
ports last seen before t - window_ns. Refresh the latest packet for its port.
The first crossing in [t - window_ns, t] emits one network-candidate-v1
(port_scan, NEEDS_REVIEW) per group per call. No endpoint port is asserted in
the summary. Emit original references from the latest representative per port
in last-visit order, preserving each tuple's order and dropping repeats.
Equal timestamps use observation ID order. Later bursts are suppressed.

Within a capture, original #packet= references identify packets and must have
the matching capture prefix. Without these, all references are treated as packet
identifiers, so supply packet-specific IDs rather than shared context alone.
Matching packet identities are counted once. Contradictory endpoint, protocol,
time or flag facts for a packet invalidate the batch. The caller must supply
trustworthy linked references. No capture or external evidence store is read.

For n rows and r total references, expected time is O(n log n + r) including
sorting, assuming bounded identifier lengths. Ordered dictionaries support
amortized constant-time refresh and expiration. Crossing traverses each group's
representatives once. Space is O(n + r) for sorting, deduplication and results.
Inactive groups retain their last window until revisited or the capture ends.
Crossed groups release their windows immediately. State never spans calls.

PS-001 through PS-010 include authorized multi-service administration, which
can legitimately cross the threshold. Diversity alone does not establish
malicious intent. Integration requires general packet delivery, reliable TCP
flags and direction, stable capture-linked evidence and operational calibration.
The FTP-only pipeline is insufficient. No ingestion or alert routing is included.

Run the complete local suite from the checkout root:

    python -B -m unittest discover -s ml/detection/network_rules/tests -t ml/detection -v


## N04 version 1 - observed destination packet concentration

From the checkout root, using DS-002 and experimental fixture parameters:

```python
from ml.detection.network_rules.dos_like import evaluate
from ml.detection.network_rules.tests.dos_cases import scenarios

rows = next(rows for name, _, rows, _, _ in scenarios() if name == "DS-002")
result = evaluate(rows, min_packets=3, window_ns=1000)
```

Both keyword arguments are required positive integers. No operational defaults
are validated. Invalid values return invalid_configuration. The metric is
observed_packet_count in packets. Each TCP or UDP packet counts once toward
its capture, canonical observed destination IP and protocol. All source IPs
and ports contribute. Replies and packets without TCP flags count. No initiator,
connection or byte-volume inference is made.

Each eligible observation must contain one distinct original reference of the
form <capture_id>#packet=<positive decimal ordinal without leading zeros>.
Malformed, foreign or ambiguous packet references return invalid_input.
Contextual references may be shared. A repeated packet ID counts once even if
represented under another observation ID. Conflicting timestamps, endpoints,
protocols, known sizes or known TCP flags reject the batch even after a crossing.
The provider remains responsible for the authenticity of evidence.

Supported flows alone or packets without packet-specific references yield
insufficient_evidence. Flow totals cannot reconstruct individual packet times.
Unsupported-only traffic yields unsupported. Mixed batches report exclusions.
Empty batches and eligible counts below threshold yield evaluated without
findings. Check coverage before interpreting any absence of candidates.

Within each capture, process by timestamp then observation ID. A per-group
deque retains the inclusive interval [t - window_ns, t]. At the first crossing,
emit one dos_like candidate (NEEDS_REVIEW, severity unset) with destination IP,
protocol, no source or summary port, and original references from the window
in first-seen order, including context once. Later bursts and peaks are omitted.
Eligible packets after crossing still contribute to evaluated_count.

Expected time for n rows and r references is O(n log n + r) for bounded identifier
lengths, including sorting and evidence selection. Each active packet enters
and leaves a deque at most once. Expiration runs on group visits. Completed
windows are released immediately. Inactive windows and per-capture duplicate
checks can retain state until the capture ends. Batch sorting and evidence
retention require O(n + r) space overall.

Legitimate backups (DS-008), popular services and response bursts can qualify.
Elevated packet concentration alone cannot establish denial of service,
disruption, malicious intent or distributed attribution. Operational use needs
general packet delivery beyond FTP, stable original ordinals, reliable timestamps,
coverage assessment and calibration against representative benign traffic.


## HOST_SWEEP version 1 - distinct destination IP addresses

From the checkout root, using experimental HS-002 fixture settings:

```python
from ml.detection.network_rules.host_sweep import evaluate
from ml.detection.network_rules.tests.host_cases import scenarios

rows = next(rows for name, _, rows, _ in scenarios() if name == "HS-002")
result = evaluate(rows, min_hosts=3, window_ns=1000)
```

Both keyword arguments are required positive integers without operational
defaults. Invalid values yield invalid_configuration. HOST_SWEEP measures
distinct_destination_hosts in hosts (distinct IPs). N03 counts ports at one
destination. Here, both ports are ignored for grouping and counting. Each
capture, observed source IP and protocol has its own window.

Only TCP opening SYN packets (SYN set, ACK/RST/FIN clear) and UDP packets
qualify. Missing TCP flags exclude the packet. UDP direction alone cannot
establish initiation. Flow and connection-only input is unsupported. The rule
never infers initiation from flow orientation. With supported packets but no
eligible evidence the result is insufficient_evidence. An empty batch or
eligible traffic below threshold yields evaluated with no findings. Check
excluded_count for mixed batches.

Normalize IPv4 and IPv6 spellings and map IPv4-mapped IPv6 to IPv4. Exclude
multicast and unspecified destinations, IPv4 0.0.0.0/8 and 240.0.0.0/4
(including limited broadcast). Ordinary private addresses are eligible.
No subnet mask is available to distinguish directed broadcasts from legitimate
hosts ending in .255. Upstream filtering needs subnet context. Anycast,
aliases and multiple IPs per device also limit host interpretation.

Reuse N04 packet identity checks: one distinct original capture-linked
#packet= ordinal per eligible observation. Missing references exclude the
packet. Malformed, foreign, ambiguous or contradictory packet evidence
invalidates the batch even after a crossing. Same-packet aliases count once
using the first eligible representation. Shared context is allowed.

In timestamp and observation ID order, keep the latest qualifying packet per
destination in last-visit order. At t, discard hosts last seen before
t - window_ns. Refreshing a host moves it to the end. The first inclusive
threshold crossing emits one host_sweep candidate per group per invocation,
with observed source IP, protocol, no ports and no destination summary.
Evidence uses the representatives in last-visit order and original reference
order, retaining shared context once. Later bursts and peaks are suppressed.

For n rows and r references, expected time is O(n log n + r) with bounded
identifier lengths, including input sorting. Refresh and expiration are
amortized constant time per row. Each crossing traverses its representatives
once and releases the window. Inactive windows can persist until capture end.
Batch preparation, packet identity checks and retained evidence use O(n + r)
space. No state persists between evaluations.

Inventory and monitoring (HS-009), shared source addresses and UDP replies
can qualify. Diversity alone cannot establish malicious reconnaissance,
intent or host reachability. Operational use needs general packet delivery,
stable ordinals, TCP flags, address scope and subnet context, reliable
timestamps and calibration against representative legitimate traffic.

