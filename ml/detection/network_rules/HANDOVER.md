# PeelSight | Network detection handover to Shahid

**Review target:** standalone batch detection. Saquib Azam Khan maintains
the rules, contracts, synthetic tests and reports in
`ml/detection/network_rules/`. Shahid owns observation delivery, adapters,
packaging, configuration, application security, APIs, persistence, alert and
incident handling, severity mapping, investigation and UI. No adapter is
implemented. The FTP-only pipeline cannot supply representative general traffic.

## Call surface

Call each module's `evaluate(observations, *, ...)` with a list or tuple of
frozen Observation records. All rules are version "1". Both the named minimum
and window_ns are mandatory positive integers. N03 additionally caps its
minimum at 65536. No operational defaults. Each group includes capture and
transport, plus the keys below.

| Module / ID | detection_type | Minimum | Inputs and group |
|---|---|---|---|
| port_scan / N03 | port_scan | min_ports | Eligible packets by source and destination IP. Count distinct destination ports. |
| dos_like / N04 | dos_like | min_packets | All linked TCP/UDP packets by destination IP, including replies. Count distinct original ordinals. |
| host_sweep / HOST_SWEEP | host_sweep | min_hosts | Eligible packets by source IP. Count distinct destination IPs across ports. |
| connection_rate / CONNECTION_RATE | connection_rate | min_connections | Explicit TCP starts by confirmed initiating IP. Count capture-scoped connection IDs across destinations. |

N03 and HOST_SWEEP accept TCP SYN with ACK, RST and FIN clear. Missing flags
exclude TCP packets there. UDP observations can include replies. Host sweep
excludes multicast, unspecified destinations, IPv4 0/8 and 240/4 including
limited broadcast. Private addresses remain eligible. Subnet context is
needed for directed broadcasts. Distinct IPs do not prove distinct devices
or reachability. N04 measures neither bytes nor service availability.

### Synthetic examples

Run from the checkout root. Numbers exercise fixture behavior only.
Each call below yields one candidate measuring three units.

```python
from ml.detection.network_rules import port_scan, dos_like, host_sweep, connection_rate
from ml.detection.network_rules.tests.fixtures import packet, connection_start
from ml.detection.network_rules.tests.host_cases import host

ports = [packet(i, port=8000+i) for i in (1, 2, 3)]
hosts = [host(i, f"198.51.100.{i}", label="hosts") for i in (1, 2, 3)]
starts = [connection_start(i, "starts") for i in (1, 2, 3)]
results = [
    port_scan.evaluate(ports, min_ports=3, window_ns=1000),
    dos_like.evaluate(ports, min_packets=3, window_ns=1000),
    host_sweep.evaluate(hosts, min_hosts=3, window_ns=1000),
    connection_rate.evaluate(starts, min_connections=3, window_ns=1000),
]
for result in results:
    assert result.status == "evaluated" and len(result.candidates) == 1
    print(result.candidates[0].rule_id, result.candidates[0].observed_value)
```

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
source resolution. Rules canonicalize IPs and map IPv4-mapped addresses to IPv4.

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

## Adapter acceptance requirements

- Import the types from [contracts.py](contracts.py). Preserve original
  capture identity, stable observation IDs, ports and observed packet roles.
  Map each actual packet to one positive canonical ordinal, e.g.
  `<capture_id>#packet=17`. Resolve every reference against the original
  capture before display. Never mix synthetic examples with operational data.
- Verify integer epoch units and original resolution at the provider. Never
  manufacture missing flags, packets, timestamps or connection starts.
  Reject malformed constructor inputs (TypeError or ValueError) before
  evaluation. Distinguish configuration mistakes from unavailable observations.
  A missing required keyword raises TypeError. Invalid supplied settings
  return invalid_configuration.
- For explicit TCP starts supply connection_id, initiator_confirmed, original
  start time, consistent endpoints and resolvable composite evidence. A SYN
  alone or aggregate flow cannot establish unique starts. TCP packet/flow-only
  input is insufficient here. UDP starts are unsupported. A start cannot
  establish completion. Report exclusions and coverage per capture.
- Preserve rule_id, rule_version, observed_value, threshold (metric, unit,
  value, window_ns), original references and limitation text. N03 summarizes
  both IPs, N04 only destination, the others only source. Summary ports are
  unset. Candidate timestamps are inclusive [t - window_ns, t]. Keep
  NEEDS_REVIEW and severity None until an approved mapping exists.
- Repeated packet aliases count once. Known packet facts must agree. Connection
  IDs never refresh and cannot change endpoints or original times. Check
  contradictions even after crossing. Each original packet reference may
  support only one connection ID per capture within an evaluation call.
  Conflicting ownership rejects the batch, including composite evidence
  and aliases. Shared opaque contextual references remain valid.
  Opaque IDs require upstream verification. Keep first-crossing findings
  independent across rules. Later peaks are suppressed within a call, but
  replay across calls can yield repeats. See [policy](POLICY.md) for the
  status matrix, evidence selection, proposed severity criteria and test map.

## Academic results and limits

[Evaluation artifact](evaluation_summary.json): 41 separate correctness scenarios
are excluded from scoring. The manual design has 32 exploration units across
20 rule/configuration pairs and 40 held units, 72 units total. Each rule
scores 8 of 10 held groups (80% coverage, four per class). The other two have
missing evidence or unsupported traffic. Percentages below are synthetic.

| Rule | TP/TN/FP/FN | Precision | Recall | Specificity | FPR | FNR | Accuracy | F1 |
|---|---|---|---|---|---|---|---|---|
| N03 | 3/3/1/1 | 75 | 75 | 75 | 25 | 25 | 75 | 75 |
| N04 | 2/2/2/2 | 50 | 50 | 50 | 50 | 50 | 50 | 50 |
| HOST_SWEEP | 2/2/2/2 | 50 | 50 | 50 | 50 | 50 | 50 | 50 |
| CONNECTION_RATE | 3/2/2/1 | 60 | 75 | 50 | 50 | 25 | 62.5 | 66.7 |

Administration, backups, inventory and reconnects produced false positives.
All four missed interrupted workloads. N04 and HOST_SWEEP also missed spread
activity. One label changes a class rate by 25 percentage points. See
[error IDs and methodology](EVALUATION.md). No field accuracy claim follows.

[Benchmark artifact](benchmark_summary.json): 32 accepted synthetic cases,
100 through 100,000 observations. Sorted / shuffled median milliseconds at
100,000 rows were N03 912.422 / 1100.095, N04 783.233 / 908.309,
HOST_SWEEP 1063.424 / 1134.503 and CONNECTION_RATE 576.148 / 699.258.
Incremental Python traced peaks were 18.337 / 19.039 MiB respectively for
each rule. These exclude input construction and ingestion and are not process
RAM or live throughput. [Benchmark details](BENCHMARK.md) include the first
run's rejected equal-time expectations. Of 25 synthetic robustness cases,
24 passed within scope. RB-023 remains partial for mislabeled integer units.

Use the [checkout-root verification commands](README.md#verify-locally) for
tests, JSON evaluation and smoke benchmarking. Compare evaluation summaries
after omitting outcomes. Benchmark timings will vary. Unit tests establish
tested behavior only. Operational accuracy, thresholds, severity and
end-to-end capacity remain unverified.

## Proposed integration sequence and decisions

1. Confirm application compatibility with both v1 contracts and packaging.
2. Agree on field mapping, clock quality, unsupported data and error reporting.
3. Supply authorized general packet observations with original ordinals.
4. Replay isolated fixtures through N03, N04 and HOST_SWEEP and resolve evidence.
5. Agree on connection identity lifetime and initiation before enabling CONNECTION_RATE.
6. Define candidate-to-alert conversion, persistent deduplication and replay handling.
7. Validate severity criteria and incident correlation with independent evidence.
8. Measure false positives, misses and coverage on representative labeled captures.
9. Calibrate by role, service and site, then verify on unseen traffic.
10. Assess [DNS](DNS_ASSESSMENT.md) separately. Decoded queries and responses,
    reliable transaction association, an approved contract extension and
    explicit implementation approval are prerequisites.
