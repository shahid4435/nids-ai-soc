# Minimal incident correlation and bounded investigation

The [end-to-end integration demo and regression audit](../integration/README.md)
composes all existing offline stages and verifies reruns without duplicate reviews.

The [incident reporting stage](REPORTING.md) provides versioned, validated JSON
and Markdown reports with explicit unavailable sections and non-execution status.

The [analyst review and recommendation workflow](ANALYST_REVIEW.md) now adds
caller-attributed, append-only decisions and conservative response proposals.
No response execution is implemented.

The [offline ATT&CK candidate mapper](ATTACK_MAPPING.md) provides a versioned,
evidence-linked T1110.001 review candidate policy and verified persistence.
It cannot confirm techniques or trigger response actions.

The [guarded provider-neutral AI adapter](AI_ANALYSIS.md) adds an offline mock,
strict baseline grounding and explicit unavailable/rejected states. No remote
LLM provider is configured by default.

The subsequent [evidence-grounded analysis foundation](ANALYSIS.md) provides
deterministic, cited findings and a provider-neutral context contract; no LLM
is integrated. The base-stage scope below describes the original stage only.

Evidence-linked [timeline generation](TIMELINES.md) is available separately,
with explicit bounds, unknown timing and indeterminate ordering.

The subsequent [observable/IOC-candidate stage](OBSERVABLES.md) is now available
as a separate extractor and persistence sidecar. The base-stage scope below
describes correlation/investigation itself; their evidence and IDs are unchanged.

This stage consumes existing `ml.pipeline.store.DirectoryStore` records without
editing evidence, generating new detections or loading ML models. It adds a
deterministic grouping, lifecycle storage, and read-only evidence queries. There
is no IOC extraction, incident timeline synthesis, AI, ATT&CK, response approval,
dashboard, live capture or additional ML work.

## Correlation boundary

Policy `same-capture-endpoints-shared-session-v1` uses rule alerts as seeds.
Two alerts join only when they have the same capture, client IP, server IP,
server port and protocol **and** their explicit evidence resolves to a shared
FTP session. Components may connect transitively; each direct edge records its
supporting sessions. Client ephemeral ports can differ between linked sessions
in an endpoint-window rule. Endpoint agreement is checked against the sessions.

Temporal proximity or matching addresses alone never merges events. No alerts
means no incidents. Processing is one capture per repository; cross-capture
merging is not implemented. Incidents contain seeded alerts, linked sessions,
observations/status events in those sessions, and supporting reference closure.
They do not automatically absorb every event from the endpoint or capture.
This conservative boundary may split activity a human would associate, and
first-hit alert suppression can leave later activity outside incident membership.

Grouping is an explicitly labelled **correlation**, not causation or a finding
of malicious intent. Existing rule alerts retain `NEEDS_REVIEW`. A status change
does not rewrite that source field or convert a rule match into a fact.

## Incident schema

`nids-incident-v1` records:

- Stable content-derived `incident_id`, based on schema/policy, capture and sorted
  seed alert IDs; it excludes pathname, query time and lifecycle status.
- `status`, `created_at`, `updated_at`, and append-only `lifecycle_history`.
- `observed_start` / `observed_end` from recorded event/session observation times.
  These are distinct from repository creation/review times. Original clock and
  timezone limitations remain; the interval is not an attack-duration claim.
- Capture, event, session and evidence references, involved observed endpoints,
  detection sources and rule names.
- Correlation links, reasons and source-code digest; underlying event provenance
  stays intact and is returned unchanged by investigation.
- Separate empty `hypotheses` and `analyst_decisions`; no such findings are generated.
- Source ML availability unchanged: `pcap_unvalidated`, no attempted inference,
  null prediction and score.

Lifecycle is `OPEN -> REVIEWED -> CLOSED`; CLOSED is terminal. These are only
administrative record states, not response recommendations/approval or a recorded
analyst security verdict. No identity/authentication or authorization system is
implemented. Invalid/skipped/no-op transitions are rejected.

## Persist and query

First create evidence with the existing pipeline if needed:

```bash
venv/bin/python -m ml.pipeline.offline --pcap data/pcap/bruteforce.pcap --output /tmp/nids-evidence
venv/bin/python -m ml.incidents create --evidence /tmp/nids-evidence --output /tmp/nids-incidents
venv/bin/python -m ml.incidents list --store /tmp/nids-incidents
venv/bin/python -m ml.incidents show --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST'
venv/bin/python -m ml.incidents status --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST' --status REVIEWED
```

Both create commands require new output directories. Python API:

```python
from ml.incidents.correlation import correlate
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.pipeline.store import DirectoryStore

bundle = DirectoryStore('/tmp/nids-evidence').load()
drafts = correlate(bundle)  # pure and deterministic; creation time not assigned
repository = IncidentRepository.create('/tmp/nids-evidence', '/tmp/nids-incidents-other')
incident = repository.list_incidents()[0]
result = Investigator(repository).investigate(incident['incident_id'])
repository.set_status(incident['incident_id'], 'REVIEWED')
```

The incident repository stores separate `revision-00000000.json`, etc. Evidence
files are reused through DirectoryStore, not rewritten or copied by this stage.
Retain the bound evidence directory and its stored raw PCAP; the original input
PCAP can disappear. Repositories currently bind the evidence directory's absolute
location and records/capture digests. Relocation/rebinding and multi-capture
storage are outside this minimal stage.

Each immutable revision has a content digest and previous-revision hash, and is
published atomically without overwrite. The local single-writer design fails on
revision collisions rather than losing updates. Loading checks revision order,
chain, lifecycle, immutable incident membership/provenance, records digest and
raw capture digest, then recomputes correlation against the bound evidence.
Queries re-run these checks. Correlation code changes require an explicitly
versioned policy/migration; existing records are not silently reinterpreted.

Digest chains detect corruption, gaps and inconsistent content. They are not
signatures, access controls or an external immutable audit log; rewriting the
entire store or deleting a trailing revision cannot be ruled out without a
trusted external head. Partial temporary writes are not published revisions.

## Investigation output

`Investigator.investigate(id)` returns metadata, original alerts, observations,
session records, endpoints, timestamps/timing quality, packet metadata, source
capture reference, retained raw-copy path, integrity details and explicit edges:

```text
incident -> rule alert -> authentication observation -> FTP session
         -> original packet ordinal -> SHA-256 capture / stored raw PCAP
```

No payload text or credentials are added to JSON. Raw evidence retains sensitive
data with the existing store's access/retention limitations. Source event order
is not presented as an inferred causal sequence or a reconstructed attack timeline.

The supplied `bruteforce.pcap` gives **one OPEN incident** with two rule alerts,
five linked sessions, five paired observations, 12 events total and 106 packet
references. Its bounded observation interval is `2014-01-14T17:37:24.820046+00:00`
through `2014-01-14T17:37:35.345235+00:00`. Twenty-five other capture sessions
remain available in the evidence store but are outside the seeded incident.
This is an evidence grouping, not a confirmed intrusion or malicious IOC verdict.

## Tests and next stage

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/incidents -p 'test_*.py' -v
```

Tests cover deterministic grouping/IDs, explicit/transitive evidence links,
separation, lifecycle/history, persistence, investigation, unchanged source
provenance, tampering and the blocked ML boundary. They reuse the existing
pipeline PCAP fixture helper, generate no traffic, and never train models.
Existing pipeline, inference/audit and FTP suites plus session/capture controls
remain the regression baseline. The exact next bounded stage is contextual
observable/IOC-candidate extraction from these verified incident records,
retaining source references and distinguishing observed endpoints from malicious
indicators. It is not implemented here.

Stage verification: 21 incident tests, 19 pipeline tests, 32 inference/audit tests
and 12 FTP unit tests passed with no skips; 17/17 session controls and 7/7 saved
capture replays passed. A CLI investigation query matched the reusable API
output. A before/after SHA-256 inventory verified all 626 pre-existing ML files
unchanged, including models, datasets, experiments, reported results, inference
and pipeline sources. Only this new package was added; demonstration and replay
artifacts were written under `/tmp`. `git diff --check` passed.
