# Offline evidence-grounded ATT&CK candidates

This stage provides candidate associations for analyst review, not attack
classification or confirmation. No response, approval, enrichment, new ML or
LLM authority is introduced. The existing deterministic analysis, AI adapter,
observables, timeline and PCAP ML boundary are unchanged.

## Versioned knowledge

`knowledge/attack-demo-v1.json` is a small curated Enterprise ATT&CK subset:
`nids-attack-ftp-demo-v1`, containing only `T1110.001` (Password Guessing), with
parent `T1110`. Its provenance records the MITRE source URL, technique version
1.7, source modification date 2026-05-12 and review date 2026-10-16. The selection
criteria and description are local paraphrases/policy, not a full STIX dataset
or an assertion that the whole Enterprise catalog has been imported.

Source: [MITRE T1110.001](https://attack.mitre.org/techniques/T1110/001/).
The relevant source describes iterative credential guessing and includes FTP
among the authentication services it may target. This does not mean an FTP
failure proves password guessing.

The mapper pins the local file's SHA-256 and version. There is no runtime
network request, download, implicit update or fallback. Changes require explicit
knowledge/policy versioning and migration; previously persisted output is never
silently reinterpreted. The local pinned representation is sufficient to
reproduce this policy without access to the source website.

## Candidate and confirmation policy

Policy `ftp-paired-rejections-candidate-v1` requires both:

1. A freshly verified deterministic analysis finding with category `finding`
   and status `supported`, not a hypothesis or rule alert.
2. Independent checks of its original referenced observations: at least two
   paired FTP authentication attempts, observed integer reply code 530, failure
   outcome, valid FTP sessions, and one source IP/destination IP/destination
   service port/protocol context. The finding's counts and endpoint values must
   exactly match these observations.

No narrative keyword, port alone, binary prediction, session counter, rule name
or AI statement can satisfy the policy. The minimum count selects a reviewable
candidate; it is not a new alert threshold or a maliciousness threshold. No rate,
username, password variation or account identity is inferred. AI output is not
consumed, so it cannot override these checks.

The explicit confirmation rule `disabled-for-current-evidence-v1` always returns
false: the available evidence cannot distinguish deliberate guessing from benign
mistakes or authorised tests. Consequently v1 cannot generate or accept any
`confirmed` mapping. A future confirmation-capable policy would require new,
explicit evidence criteria and a separately versioned implementation. The mapper
does not promote a hypothesis or introduce an analyst approval workflow.

No eligible pattern produces `insufficient_evidence` with an empty mappings
array, rather than a forced technique. This only evaluates the local policy;
it does not rule out other ATT&CK techniques or activity outside incident scope.

## Schema and evidence chain

`nids-attack-mapping-v1` is a collection containing incident/collection IDs,
generation timestamp/basis, assessment, candidate mappings, knowledge version
and digest, policy/source provenance, source analysis references/unknowns,
integrity binding, preserved timing assessment, limitations and blocked ML status.
Each mapping contains:

- Stable mapping ID, incident ID, technique/sub-technique ID, parent ID and name.
- `candidate` status, `review_required: true`, confirmation rule and false result.
- Supporting analysis/claim IDs and typed behavioral-pattern values.
- Event, session, observable, timeline-entry, packet/evidence and capture refs.
- Rationale, uncertainty, knowledge/policy/source versions and generation time.

Observed facts remain source observations; the repeated rejection pattern stays
a supported behavior; the ATT&CK association is a candidate. None is converted
into a confirmed technique or malicious-intent finding. The trace is:

```text
ATT&CK candidate -> supported analysis claim -> paired authentication event
                -> session/observable/timeline -> original packet references
                -> SHA-256 capture identity -> retained raw PCAP
```

Source evidence is session-granular; references do not assert exact packet-level
attribution of each reply. Capture clock uncertainty, session bounds and
indeterminate ordering survive unchanged. Mapping generation time is not event
time. Pure drafts use null time with an explicit deterministic-draft basis;
persistence records actual UTC generation time. IDs exclude generation time and
mutable incident lifecycle state.

## API, CLI and persistence

```python
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.attack_mapping import AttackMapper

repo = IncidentRepository('/tmp/nids-incidents')
incident_id = repo.list_incidents()[0]['incident_id']
draft = Investigator(repo).attack_mappings(incident_id)
saved = repo.save_attack_mappings(incident_id)
reloaded = Investigator(repo).attack_mappings(incident_id, persisted=True)
AttackMapper(repo).validate(saved)
```

```bash
venv/bin/python -m ml.incidents attack-mappings --store /tmp/nids-incidents --incident 'incident:ID'
venv/bin/python -m ml.incidents attack-mappings --store /tmp/nids-incidents --incident 'incident:ID' --persist
venv/bin/python -m ml.incidents attack-mappings --store /tmp/nids-incidents --incident 'incident:ID' --saved
```

All outputs are JSON. A separate `attack-mappings-v1-*.json` sidecar wraps the
collection with a digest and publishes atomically without overwriting. Reload
re-verifies source incident/capture, validates the pinned knowledge and
deterministically regenerates the complete mapping using the recorded generation
time. Invented technique/evidence IDs, missing provenance, hypothesis-only
citations, unjustified confirmation, altered rationale, stale knowledge or source
tampering fail closed, including when a changed sidecar has a recomputed digest.
Lifecycle changes alone do not invalidate the evidence-bound mapping.

Source records and historical ML work are never rewritten. Digests detect
inconsistency, not malicious rewriting of the complete trusted repository or
code; they are not signatures or external attestations. PCAP inference remains
`pcap_unvalidated`, with no fabricated prediction or attack score.

## Fixture and tests

The supplied `data/pcap/bruteforce.pcap` produces one T1110.001 candidate with
five paired rejections across five linked sessions, one supported analysis claim,
16 observable refs and 20 related timeline-entry refs. The collection preserves
all 22 timeline entries. The candidate remains unconfirmed because guessing,
intent, authorisation, credential variation and compromise are not established.
Two original rule alerts still require review. A session-rule-only capture with
no reliable paired exchanges produces no candidate.

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_attack_mapping -v
```

Tests cover mapping/IDs, raw observation checks, citations, hypothesis/AI-only
support, unjustified confirmation, insufficient evidence, pinned knowledge,
persistence, rehashed tampering, source integrity, lifecycle stability, CLI/API
consistency and unchanged baseline. Tests need no credentials or network.
Only this one technique policy is supported. ATT&CK coverage, mapping precision
or maliciousness accuracy across other traffic are not claimed. This stage stops
before response automation or analyst approval.
