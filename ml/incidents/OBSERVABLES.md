# Contextual observables / IOC candidates

`observables.py` adds an independent extraction stage after verified incident
investigation. Correlation, incident IDs/membership, source evidence and historical
ML work are not changed. No DNS, reputation, threat-intelligence, network service,
LLM, ATT&CK or response system is called.

## Allowed evidence and values

`ObservableExtractor(repository).extract(incident_id)` first calls the existing
investigation API. This re-verifies revision chains, source records/event links,
capture digests and incident membership. The public extractor accepts a repository
and incident ID, not arbitrary JSON carrying a user-provided `verified` flag.

Only `observed_fact` FTP session/authentication records belonging to that incident
are considered. Each must have a supporting session with actual retained packet
references. Invalid typed values and insufficient packet provenance are omitted
with a reason. Alerts, hypotheses, analyst decisions and arbitrary text are never
parsed for indicator-like tokens.

| Type | Actual structured source | Normalization |
| --- | --- | --- |
| `ip_address` | Observed source/destination endpoint IP | Valid IPv4 or compressed lowercase IPv6; no DNS lookup |
| `port` | Observed source/destination port | Integer 0–65535; null/invalid values omitted |
| `protocol` | Observation's protocol field | Uppercase supported label; `FTP/TCP` remains that label, not two inferred values |
| `session_identifier` | Observed session event ID or an observation's session reference | Exact stable event ID |
| `ftp_reply_code` | Paired authentication observation's `details.reply_code` | Integer 100–599 |
| `ftp_authentication_outcome` | Observation's recorded outcome | Existing `failure`, `success`, or `other` value |

Hostnames/domains/URLs are not present in the current supported structured schema
and are not emitted. There is no payload, credential or free-text scraping. Session
aggregate command/reply counters are not converted into precise individual reply
observations. The existing paired reply event is the source for FTP reply/outcome
candidates. Capture-file hashes remain integrity metadata, not extracted malware
hash indicators. Internal session identifiers are context markers, not global IOCs.

## Schema and deduplication

Collection schema is `nids-observables-v1`; extractor version is
`incident-observed-fields-v1`. Each candidate has:

- Stable `observable_id` derived from schema/extractor version, incident ID,
  type and normalized value. Equal values of different types remain distinct.
- Normalized value and distinct original `raw_values`.
- `status: observed`, `classification: ioc_candidate`,
  `maliciousness: not_assessed`, and `confidence: null`.
- First/last observation bounds, explicit timing basis, protocols and observed
  source/destination roles. Roles describe evidence fields, not attacker/victim roles.
- All supporting event IDs, session IDs, packet/capture evidence references,
  and per-field occurrences identifying the exact structured source and raw value.
- Original capture reference and digest; extractor source digest; bound evidence
  records/capture digests and immutable incident-context digest.

Deduplication is within one incident by `(type, normalized value)`. It unions all
support and preserves per-event/field occurrences rather than keeping one example.
IDs and ordering are deterministic. Lifecycle state/timestamps are excluded from
the immutable incident-context binding, so administrative review/closure does not
invalidate unchanged observed evidence or alter candidate identity.

Session endpoint/protocol/identifier ranges use the session's recorded first/last
times as **interval bounds**, not proof of a specific field's exact sighting time.
Paired reply/outcome ranges use recorded reply-line completion timestamps. The
per-occurrence basis, clock quality and unknown original timezone are retained.
All normalization is to UTC; capture clock accuracy remains unverified. The
existing schema links paired replies to session packet evidence, not to a precise
reply packet ordinal, so support is explicitly `session` granularity.

Trace:

```text
candidate -> source_event_ids / per-field occurrence
          -> source_session_ids -> source_evidence_refs (original packet ordinals)
          -> capture ID + SHA-256 -> retained raw PCAP
```

Use the unchanged `investigate(id)` API to retrieve the referenced original event,
session and packet records. An address in an alerted incident is an observed
endpoint; no malicious IP, attacker identity, intent, causal link or technique is
asserted. No numeric confidence is invented. PCAP ML remains `pcap_unvalidated`.

## API / CLI

```python
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.observables import ObservableExtractor

repo = IncidentRepository('/tmp/nids-incidents')
identity = repo.list_incidents()[0]['incident_id']
collection = ObservableExtractor(repo).extract(identity)
same = Investigator(repo).observables(identity)
repo.save_observables(identity)
saved = Investigator(repo).observables(identity, persisted=True)
```

```bash
venv/bin/python -m ml.incidents observables --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST'
venv/bin/python -m ml.incidents observables --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST' --persist
venv/bin/python -m ml.incidents observables --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST' --saved
```

`--persist` atomically publishes a separate `observables-v1-<incident-hash>.json`
sidecar with a collection digest. It does not edit incident revisions or evidence.
Repeating persistence is idempotent if the stored collection is still valid;
conflicting/tampered snapshots are rejected, never overwritten. Reload verifies
the collection digest and compares it with a fresh extraction from re-verified
evidence. Simply recomputing a file digest cannot make fabricated candidates pass
this comparison. Extractor/version changes require an explicit migration or new
artifact; there is no silent reinterpretation of old saved data.

As in the existing repository, hashes are not signatures or adversarial access
controls. Keep the bound evidence directory available. Raw evidence retains its
sensitive payloads; candidate JSON does not add credential text.

## Supplied PCAP example and boundaries

The existing five-session bounded incident from `bruteforce.pcap` produces 16
candidates: two endpoint IPs (`192.168.56.1`, `192.168.56.101`), six ports
(`21`, `54017`–`54021`), protocol `FTP/TCP`, five session identifiers, reply code
`530`, and recorded outcome `failure`. The two addresses are not classified as
malicious or globally relevant. For example, port 21 is one consolidated candidate
with 10 supporting observation/session events across all five sessions.

The remaining 25 capture sessions are outside that incident and do not contribute
observables. Extraction coverage is limited to fields currently preserved in the
schema. No new raw-packet parsing, protocol support, timeline synthesis, external
enrichment or ML research is introduced. Next stage: evidence-linked incident
timeline generation with explicit source times and uncertainty, not AI analysis.

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_observables -v
```

Stage verification: 21 observable tests and 21 existing incident tests passed
(42 combined), along with 19 pipeline tests, 32 inference/audit tests, 12 FTP
tests, 17/17 session controls and 7/7 capture replays. No skips. Tests include
real IPv6 packet normalization, successful-login recovery, maliciously altered
sidecars, unchanged lifecycle/evidence bindings, and the blocked ML boundary.
CLI persistence/reload matched the API output. A SHA-256 inventory verified 629
pre-existing ML files unchanged; only incident repository/query/CLI hooks and
their README changed among existing files. Historical artifacts, correlation
code, inference contract and pipeline were untouched. `git diff --check` passed.
