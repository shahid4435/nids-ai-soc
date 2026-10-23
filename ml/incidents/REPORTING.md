# Versioned evidence-linked incident reports

`nids-incident-report-v1` is a derived presentation of validated local artifacts,
not another authoritative evidence store. It never reads arbitrary files for
analysis, invokes a remote provider, changes evidence, approves a response or
executes recommendations. Original evidence and its established artifact
validators remain authoritative. PCAP ML remains `pcap_unvalidated`.

## Contents and provenance

The report contains incident identity/lifecycle, executive and technical summaries,
observed endpoints, original capture reference/digest and evidence-chain edges,
observables/IOC candidates, timeline, deterministic analysis, guarded AI results
when recorded, ATT&CK candidates, chronological review history and recommendations.
Each available section identifies its source (`persisted` or freshly `derived`),
schema, artifact ID where applicable, content SHA-256 and validated presentation.
The report records reporter/policy versions, knowledge provenance, baseline
analysis digest, immutable evidence binding and a source-artifact inventory.

Substantive statements retain their original claim IDs and event/session/
observable/timeline/packet/capture references. Source payloads and raw PCAP bytes
are not copied. Snapshot presentation is deliberately labelled derived and is
never accepted as a replacement input to evidence investigation or analysis.

Facts, behavioral findings, hypotheses, unknowns, ATT&CK candidates and analyst
judgments remain separate. Candidate approval does not confirm a technique or
establish intent/compromise. Timeline ranges, bounds, recorded timestamps and
indeterminate ordering remain unchanged; capture-clock accuracy stays unknown.
Historical recommendation collections are marked against the latest review.
Every report says `execution_status: "not_executed"`, with false execution
authorisation and an empty executed-actions list.

## Generation and validation

Generation first verifies the incident repository and retained capture. Every
existing relevant observable, timeline, analysis, mapping, review and
recommendation artifact is loaded through its existing validator. Missing
deterministic sidecars are derived without saving them. Missing AI is explicitly
unavailable, not generated. No review means no invented reviewer/decision or
response recommendation. If the latest review has no saved recommendations,
the existing policy can derive its proposals; unsaved proposals for superseded
reviews are explicitly excluded rather than fabricated.

Malformed/stale/tampered existing artifacts cause an error, not fallback to a
fresh artifact. Orphan recommendations referencing an absent review are rejected.
The report lists unavailable/excluded sections and reasons. A validated AI
failure record is retained with its unavailable/rejected guarded status and fixed
error code, without pretending it is a successful AI response.

The generator verifies the incident and source inventory again before returning,
rejecting changes during construction. Inventory includes recognized repository
source artifacts and excludes report snapshots and unpublished temporary files.
The local repository snapshot is conservative: changes to recognized artifacts
elsewhere in the same repository can invalidate an old report too. There is no
transactional multi-writer snapshot guarantee; existing single-writer boundaries
apply.

Drafts are deterministic and have null generation time with
`not_recorded_deterministic_draft`. Persistence assigns actual UTC report time,
separate from evidence time. Stable report IDs exclude only report generation
time/basis; all source versions and lifecycle/review content remain bound.
Immutable digest-wrapped `report-v1-<report-id>.json` snapshots never overwrite.
Repeated saves of unchanged inputs reuse the saved record. Reload regenerates
the report against current validated dependencies using its recorded timestamp.
New reviews, lifecycle changes or new/changed artifacts make an old snapshot
stale; it is not silently returned as a current validated report. Historical
files remain on disk, but current validation requires their source snapshot.

Digests are consistency checks, not signatures or authenticated claims. Existing
reviewer identities are caller assertions. Full malicious rewriting of the
trusted repository/code cannot be detected by local hashes alone. No report
migration, redaction service or external immutable audit store is implemented.

## Replayable AI audit artifacts

The earlier guarded AI adapter produced results but had no persisted validation
record. Reporting adds `ai_artifact.py` and `nids-ai-artifact-v1` as a small
wrapper; `ai_analysis.py` and its grounding semantics remain unchanged.

Explicit `save_ai_analysis` records guarded output and a bounded structured
provider response for offline replay through the same adapter. Metadata, request/
baseline/source versions, citations, unsupported states and failure behavior are
checked again on reload. Mock provenance stays explicitly mock. Replay has no
external transport. Provider failures store only a fixed sanitized failure mode;
malformed response text is discarded. Unconfigured providers store the explicit
unavailable result. No API credentials or exception messages are recorded.

Valid structured raw provider responses, including unsupported prose, remain
untrusted private audit data in the sidecar. They are not copied into the report;
only the adapter's validated/sanitized output is presented. Local access and
retention controls remain the caller's responsibility. This does not authenticate
that a remote model generated a response. Existing sidecars are immutable;
repeated save calls validate and reuse them rather than rerunning a provider or
silently replacing an unavailable record.

## API and CLI

```python
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator

repository = IncidentRepository('/tmp/nids-incidents')
investigator = Investigator(repository)
incident_id = repository.list_incidents()[0]['incident_id']
draft = investigator.report(incident_id)
saved = repository.save_report(incident_id)
verified = investigator.report(incident_id, persisted=True,
    report_id=saved['report_id'])
markdown = investigator.report_markdown(verified)
```

```bash
venv/bin/python -m ml.incidents report --store /tmp/nids-incidents --incident 'incident:ID'
venv/bin/python -m ml.incidents report --store /tmp/nids-incidents --incident 'incident:ID' --format markdown
venv/bin/python -m ml.incidents report --store /tmp/nids-incidents --incident 'incident:ID' --persist
venv/bin/python -m ml.incidents report --store /tmp/nids-incidents --incident 'incident:ID' --saved --report-id 'report:ID' --format markdown
```

JSON is the default. Both formats use the same validated model; Markdown
rendering revalidates the model before presentation. It includes readable
summaries, timing states, findings, candidates, reviews and recommendations plus
a full JSON appendix with every citation, limitation and digest. Untrusted text
is escaped in prose; the appendix uses a collision-safe code fence. Rendering
does not execute embedded HTML, Markdown instructions or payload text.

Optional offline mock AI preparation, explicitly separate from reporting:

```bash
venv/bin/python -m ml.incidents ai-analysis --store /tmp/nids-incidents --incident 'incident:ID' --mock --persist
venv/bin/python -m ml.incidents ai-analysis --store /tmp/nids-incidents --incident 'incident:ID' --saved
```

Without `--persist` the earlier AI CLI behavior is unchanged. Report generation
never requires these commands and never invokes a provider to fill missing AI.

## Reproducible FTP demonstration

Run the following with `venv/bin/python -B` from repository root. It creates a
fresh temporary workspace; the reviewer label is explicitly fictional and
caller supplied. The mock is a deterministic fixture, not an actual LLM.

```python
from pathlib import Path
import json
import tempfile
from ml.pipeline.offline import run
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.ai_analysis import MockProvider

root = Path(tempfile.mkdtemp(prefix='nids-report-demo-'))
run(Path('data/pcap/bruteforce.pcap'), root/'evidence')
repo = IncidentRepository.create(root/'evidence', root/'incidents')
incident_id = repo.list_incidents()[0]['incident_id']
repo.save_observables(incident_id)
repo.save_timeline(incident_id)
repo.save_analysis(incident_id)
repo.save_ai_analysis(incident_id, MockProvider(),
    provider_name='offline-mock', model_name='deterministic-fixture-v1')
mapping = repo.save_attack_mappings(incident_id)['mappings'][0]
target = repo.review_target(incident_id, mapping['mapping_id'])
review = repo.submit_review(incident_id, mapping_id=mapping['mapping_id'],
    decision='approved', reviewer='fictional-offline-demo-reviewer',
    rationale='Candidate review only; malicious intent and compromise unknown.',
    expected_target_sha256=target['target_sha256'])
repo.save_response_recommendations(incident_id, review['review_id'])
report = repo.save_report(incident_id)
(root/'incident-report.json').write_text(json.dumps(report, indent=2)+'\n')
(root/'incident-report.md').write_text(Investigator(repo).report_markdown(report))
print(root, report['report_id'])
```

The fixture report retains five sessions, five paired rejections, two review-
required alerts, 16 observables, 22 timeline entries, an unconfirmed Password
Guessing candidate, the explicit fictional review, and three conservative
proposals. Malicious intent/compromise remain unknown and nothing is executed.

Tests cover complete and partial reports, exact citations, JSON/Markdown
consistency, stale/tampered dependencies including AI, uncertain timing,
insufficient evidence, review history, persistence, escaping, CLI/API agreement
and unchanged sources. Run:

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_reporting -v
```

The report can be large because citations and validated presentations are
preserved. No PDF, dashboard, live capture, continuous monitoring, new ML or
response execution is implemented in this stage.
