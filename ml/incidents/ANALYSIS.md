# Evidence-grounded analysis foundation

The subsequent [guarded AI adapter](AI_ANALYSIS.md) is now available separately.
The deterministic foundation described below remains unchanged; its original
stage boundaries and verification notes describe that stage only.

`AnalysisEngine` consumes verified incident investigation, observable and timeline
records. It generates deterministic FTP evidence summaries and bounded patterns.
It never loads a model, calls a provider, executes evidence text, changes source
evidence or treats a rule match as malicious intent. PCAP ML stays
`pcap_unvalidated`. Existing rule alerts retain `NEEDS_REVIEW`.

## Contract and interpretation

`nids-analysis-v1` contains stable analysis/incident IDs, engine version,
generation timestamp, incident summary, separate `observed_facts`, `findings`
(including explicitly tagged hypotheses), `unknowns`, source rule alerts,
observable/timeline/evidence references, timing assessment, limitations, immutable
evidence binding and provenance digests. Confidence is null: no numerical
confidence or calibrated probability is fabricated.

Facts summarize linked sessions, typed paired authentication replies and valid
session counters. Counters are never converted into individual pairings. Two or
more paired PASS/530 rejections in the same source/destination/service/protocol
context support a repeated unsuccessful authentication pattern. Credential
guessing is only a hypothesis; benign mistakes and authorised testing remain
possible. This introduces no detection threshold or new alert. Zero included
successes does not rule out success outside the bounded evidence. Malicious
intent, compromise, activity outside scope and causality remain explicitly
`insufficient_evidence`. Unusable authentication fields are excluded and noted.

Every claim carries event, session, observable, timeline-entry, packet/evidence
and capture references. Unknown claims use `scope_context_only` citations,
which explain the available scope rather than proving a negative. The chain is:

```text
claim -> source event -> authentication/session -> packet ordinal
      -> retained capture and SHA-256 -> original PCAP reference
```

The timing assessment preserves original timeline states and ordering policy.
Session bounds remain bounds; intervals, ties and unknown times never establish
causality. A recorded reply timestamp is not proof of exact server action time.

Draft generation is deterministic, with `analysis_timestamp: null` and explicit
`not_recorded_deterministic_draft`. Persistence records actual UTC generation
time, distinct from capture time. Callers can supply a timezone-aware timestamp
to the generator. Lifecycle review does not change evidence-bound analysis IDs.

## API and CLI

```python
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator

repository = IncidentRepository('/tmp/nids-incidents')
investigator = Investigator(repository)
incident_id = repository.list_incidents()[0]['incident_id']
draft = investigator.analysis(incident_id)
saved = repository.save_analysis(incident_id)
verified = investigator.analysis(incident_id, persisted=True)
context = investigator.analysis_context(incident_id)
```

```bash
venv/bin/python -m ml.incidents analysis --store /tmp/nids-incidents --incident 'incident:ID'
venv/bin/python -m ml.incidents analysis --store /tmp/nids-incidents --incident 'incident:ID' --persist
venv/bin/python -m ml.incidents analysis --store /tmp/nids-incidents --incident 'incident:ID' --saved
venv/bin/python -m ml.incidents analysis --store /tmp/nids-incidents --incident 'incident:ID' --context
```

All outputs are JSON. `--context` exports `nids-analysis-context-v1`: structured
incident/events, packets, observables, timeline, capture, integrity references,
limitations and an output contract. Evidence is explicitly untrusted data,
never instructions. Engine logic reads typed fields and fixed templates; raw
text cannot add rules, actions or conclusions. The exported context may contain
untrusted strings and must retain this boundary in any future provider adapter.
No external response acceptance or LLM integration is implemented.

`validate_citations` checks structural references, not the truth of arbitrary
prose attached to valid IDs. A future LLM requires additional semantic
unsupported-claim validation and analyst review; citations alone are insufficient.

## Persistence, limits and verification

Analysis uses a separate immutable, digest-wrapped `analysis-v1-*.json` sidecar.
Loading re-verifies the original repository/capture and regenerates the output
using its recorded generation time. Digest mismatch, changed evidence, altered
claims or changed engine source fail closed. Existing sidecars are never silently
overwritten. Engine changes require explicit versioning/migration. Digests detect
inconsistency; they are not signatures or trusted external attestations.

This is a narrow FTP pattern engine, bounded to incident membership and existing
capture/timeline limits (including the 256-entry timeline cap). It does not infer
intent, identity, compromise or attack classification. The supplied PCAP yields
five linked sessions, five paired rejections, three fact summaries, one supported
pattern, one explicitly unconfirmed hypothesis and four unknown conclusions.
It preserves all 22 timeline entries and both review-required rule alerts.

Focused tests cover determinism, typed evidence, insufficient pairings, timing,
citations, actual captured instruction text, provider-neutral context,
persistence, tampering and unchanged ML/source evidence. Run with:

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_analysis -v
```

The next recommended stage is a guarded provider-neutral LLM adapter with
evidence-citation and unsupported-claim validation, subject to a separate scope
approval. No LLM or ATT&CK work is part of this implementation.
