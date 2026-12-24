# T09 | DNS anomaly feasibility

**Assessed and deferred.** The four existing rules remain the only implemented
detectors. Everything below the availability review is a proposal. No DNS
decoder, tracker, fixture, public schema change or accuracy claim is included.

## What the checkout supplies

| Source | Available | DNS gap |
|---|---|---|
| [Operational parser](../inspect_ftp_pcap.py#L134) and [offline pipeline](../../pipeline/offline.py#L46) | TCP with exactly one endpoint on port 21. Packet endpoints, float-derived times and capture-linked original ordinals support FTP events. | No decoded UDP or TCP DNS observations. FTP event times and evidence cannot substitute for DNS messages. |
| [Research flows](../../preprocessing/deterministic_flows.py#L177) | IPv4 TCP/UDP endpoints in first-observed order, start/end epoch ns, packet ranges and aggregate counts, bytes and flags. | No client/resolver roles, individual DNS times, message boundaries or transaction associations. |
| [Observation](contracts.py#L41) and [preparation](validation.py#L5) | Generic endpoints, protocol, integer time, optional resolution and original references. Supported kinds are packet, flow and connection_start. | A DNS kind is outside the supported set. No query name, type, decoded response code, DNS identity, pairing, completeness or malformed-message semantics. |

No operational DNS query or response producer was identified. A port number,
packet rate or generic UDP flow cannot establish a DNS transaction. Even a
synthetic test of decoded DNS requires an agreed extension or isolated design
data outside the current public contract.

## Feasibility by measurement

All five are **operationally unavailable**. Each is synthetically specifiable
with the indicated fields. Use capture, observed client IP, resolver IP and
transport as the initial group. Count distinct logical transactions unless
otherwise stated. Q and R mean decoded query and response, each with original
capture-linked packet references and original completion time.

| Measurement | Required data and unit per inclusive window | Time and evidence | Benign explanations and limits |
|---|---|---|---|
| Query frequency | Q, stable request identity and retry association. Unique queries | Q time and Q references | Startup, updates and cache misses. Retries and shared resolvers distort counts. |
| Repeated NXDOMAIN | Paired Q/R, logical ID, final decoded name-error code. Transactions | R time, both sides | Typos, stale settings, suffix searches and resolver policy. Does not establish cause. |
| Distinct queried names | Q and stable normalized full-name equality token. Distinct full names, not registered domains | Q time, representative Q references per token | CDNs and service discovery. Token scope and normalization change cardinality. |
| Unsuccessful transactions | Matched Q/R with an agreed explicit error-code set. Unique transactions by code | R time and both sides | Outages, refusal or policy filtering. No reply alone cannot prove failure. |
| Query-name characteristics | Q plus provider-computed length or label count. Queries meeting a declared length criterion | Q time and Q references | Vendor-generated labels and service discovery. Opaque tokens cannot reveal length. |

The last two require separate definitions and calibration. None proves
tunneling, malware communication or malicious intent.

## Recommended first capability: repeated NXDOMAIN

Count only uniquely associated ordinary lookup transactions with a complete
final response explicitly decoded as NXDOMAIN (RCODE 3). An empty answer,
NOERROR/NODATA, other error or timeout does not qualify. See
[RFC 2308, sections 2.1-2.2](https://www.rfc-editor.org/rfc/rfc2308.html#section-2.1).

Proposed extension for Shahid's review, **not an accepted schema**:

| Field or concept | Proposed requirement |
|---|---|
| observation_type, capture_id, observation_id | Proposed dns_transaction kind and stable string identities. Keep the original capture identity. |
| dns_transaction_id | Capture-scoped logical string ID supplied by the producer. Reuse across representations of the same lookup only. |
| client, resolver, protocol | Explicit observed IP and port for each role, TCP or UDP. Identify the observed hop only. Ports aid pairing, not grouping. |
| association, completeness | Explicit matched, unanswered, missing-side, ambiguous, truncated or malformed state. Mark final response and link both sides. |
| query_time_ns, response_time_ns, timestamp_resolution_ns | Original message completion times as integer epoch ns, with source resolution, separately if different. Response time drives evaluation. Never replace a missing time. |
| query_type, response_code | Normalized numeric question type and full decoded response code. Preserve zero. Missing is unknown. |
| query_refs, response_refs | Nonempty ordered original packet references per required side, allowing multiple packets per message and shared context. |
| optional name token | Omit for the initial rule. If later approved, use a scoped opaque equality token over a normalized name. Document scope, retention and linkability. |

Shahid's producer must match question, endpoint roles, transport/session and
message identity within the capture. The DNS wire ID can recur. It cannot
serve as the logical ID alone. See [RFC 5452 section 9.1](https://www.rfc-editor.org/rfc/rfc5452.html#section-9.1).
Collapse retransmissions, repeated replies and retry representations of one
transaction. For linked transport fallback use the final response transport
once. Exclude unresolved association or fallback. Require complete TCP message
framing. Never derive timings from flow totals.

Deduplicate by capture and logical ID before windowing. Use a stable original
pair and timestamps. A conflicting finalized representation (roles, times,
question, final code or association) invalidates the batch even after crossing.
Shared packet references alone do not merge different logical transactions.
Order by response time and observation ID within capture. Keep one original
representative per ID. Reject foreign packet links. Preserve unique references
in transaction order, query then response.

Proposed network-candidate-v1 output: NEEDS_REVIEW, severity None, client and
resolver IPs, protocol, capture, metric unique_nxdomain_transactions in
transactions, observed count, threshold, inclusive window, evidence and
limitations. Require experimental positive integer min_transactions and
window_ns. At time t count responses in [t - window_ns, t]. Emit once at the
first count >= minimum per group per evaluation. Reset between evaluations.
Explain the observed name-error count only. No production defaults.

## Status and privacy

- Valid complete pairs with too few qualifying responses: evaluated, no finding.
- Only generic transport observations, unanswered queries, missing association,
  times, type, response code or evidence: insufficient_evidence. Report mixed
  exclusions. Quarantine malformed wire messages without inventing a result.
- Encrypted DNS without authorized decoded visibility or unsupported operations:
  unsupported. Packet sizes, endpoints and port 53 cannot resolve this gap.
- Invalid contract fields or conflicting identities: invalid_input. Bad supplied
  settings: invalid_configuration. No status establishes benign traffic.

Keep payloads, raw names, credentials and private examples out of the contract,
logs and candidates. References may still link to sensitive captures. Restrict
access and retention. Do not collect or decrypt traffic for this assessment.

## Future synthetic specifications only

No DN case has been implemented or executed. T is an experimental minimum
of at least two, W the positive window in ns. Unless specified, use complete
distinct pairs in one group with no other qualifying window. C means one
candidate with both sides of the first T qualifying pairs. N means evaluated
without a candidate. Ground truth is independent of expected output.

| Case | Synthetic ground truth or input | Expected |
|---|---|---|
| DN-001 | Ordinary successful resolutions and NOERROR/NODATA | N |
| DN-002 | Elevated distinct paired name errors | C |
| DN-003 | T - 1 qualifying transactions | N |
| DN-004 | Exactly T | C |
| DN-005 | T + 1 | C, exclude later evidence |
| DN-006 | T responses span exactly W | C |
| DN-007 | T responses span W + 1 ns | N |
| DN-008 | Benign misconfigured resolver or application reaches T | C, potential false positive |
| DN-009 | T - 1 distinct IDs plus retries and duplicate representations | N |
| DN-010 | Only generic UDP packets including port 53 | insufficient_evidence |
| DN-011 | Response without a reliable query association | insufficient_evidence |
| DN-012 | Same logical ID with conflicting final codes after crossing | invalid_input, discard findings |
| DN-013 | Reused wire ID, T independently matched logical IDs | C |
| DN-014 | Two captures each below T, then each independently at T | N, then two isolated candidates |
| DN-015 | Only unanswered, truncated or incomplete exchanges | insufficient_evidence |
| DN-016 | Encrypted traffic without decoded messages | unsupported |
| DN-017 | Matched records missing response codes | insufficient_evidence |
| DN-018 | Benign repeated lookup failures from suffix expansion reach T | C, potential false positive |

## Approval gate

Request Shahid's approval for event delivery, role and pairing semantics,
ID reuse, retries, transport fallback, clocks, evidence scope, privacy and
status mapping before any implementation. Confirm how the public contract and
validation would be extended. Then test approved synthetic cases and calibrate
on representative authorized evidence. [T10](EVALUATION.md) evaluated the four existing rules only. DNS remains deferred.
