# Analyst review and non-executing response recommendations

The workflow is explicit:

```text
incident -> verified evidence -> deterministic analysis -> ATT&CK candidate
         -> caller-supplied analyst review -> response recommendations
```

Reviews and proposals are separate derived records. They never rewrite source
events, analysis, AI output, ATT&CK knowledge, candidate status or incident
lifecycle. No execution API, live response transport or response command exists.
PCAP ML remains `pcap_unvalidated`; no historical ML work is modified.

## Review states and exact target

`nids-analyst-review-v1` records incident/review IDs, sequence and previous-record
hash, decision timestamp, caller-supplied reviewer and rationale, exact reviewed
target, references, policy/source provenance, and false execution fields.

Supported decisions are `approved`, `rejected` and `needs_more_evidence`.
The last remains `unresolved`. Any later decision appends a new record and
supersedes the previous decision for new recommendation generation; earlier
decisions are retained. Neither approval nor rejection changes observed facts.
Approval means accepting the referenced analysis/candidate as an analyst
judgment, not confirming a technique, proving maliciousness/compromise, or
approving a response action. The original incident `OPEN/REVIEWED/CLOSED`
administrative lifecycle stays independent and is not changed automatically.

First retrieve `review_target(incident_id, mapping_id)`. Submit the resulting
`target_sha256` as mandatory `expected_target_sha256` along with the exact mapping
ID, decision, reviewer and rationale. Unknown IDs and stale digests fail closed.
Omit mapping ID to review the deterministic analysis, including incidents with
no eligible ATT&CK candidate. This cannot approve a nonexistent mapping.

The target binds the immutable incident evidence context, capture/records
digests, deterministic analysis ID/content digest/engine version, exact candidate
ID/content digest, mapping collection digest/policy, and knowledge version/hash.
Draft content excludes administrative generation timestamps, so the binding is
stable across queries and lifecycle changes. It does not depend on wall-clock
query time. Existing saved analysis/mapping artifacts are also revalidated when
present; corrupted/stale sidecars cannot silently be bypassed by fresh drafts.
AI statements are not review authority and cannot replace deterministic support.

Reviewer identity is supplied explicitly; the application never invents or
infers it. It is not authenticated, digitally signed or linked to a user account.
Rationales are stored as untrusted caller text, never parsed as instructions or
used to authorise disruptive actions. Decision time is actual UTC record time,
distinct from capture/event timing. Clock rollback is rejected; equal times are
ordered by append sequence, not treated as precise causal evidence.

## Recommendation policy

`nids-response-recommendation-v1` provides a collection and individual records
with stable IDs, incident/review/mapping/analysis references, source evidence
citations, rationale, conservative uncertainty, policy/source provenance and
generation time. Every record is `requires_analyst_approval`, with
`recommendation_only: true`, `execution_authorized: false`, and `executed: false`.
Collection `executed_actions` is always empty. Priority, severity and confidence
are null because this evidence does not justify numerical or ranked claims.

Policy `bounded-evidence-investigation-only-v1` permits only:

- `preserve_evidence`: retain the capture/digests/history for investigation.
- `collect_additional_logs`: seek authorised authentication/service context.
- `investigate_additional_sessions`: inspect coverage beyond bounded membership
  without assuming relatedness or intent.

Current evidence is insufficient for disruptive response for every supported
review decision, including `approved`. Isolation, credential resets, blocking,
account disabling, firewall edits and command execution are neither generated
nor implemented. The recommendation layer has no caller action override. Forged
action types or execution flags in saved records are rejected on reload. Even
the permitted preservation/investigation operations are only proposals: no
retention change, collection or investigation is performed automatically.

No recommendations can be generated before a valid recorded review. New
recommendations require the latest incident decision; superseded reviews cannot
be used to bypass a later rejection or request for evidence. Saved historical
recommendations remain retrievable by their exact review ID for auditing. They
are historical proposals, not current approval or permission to execute. Consult
the chronological review history to identify the latest decision.

## Storage and validation

Reviews are immutable digest-wrapped `analyst-review-v1-<incident>-00000000.json`
records, chained by record digest and review ID. Recommendations are separate
`response-recommendations-v1-<review>.json` sidecars. Publication uses atomic,
non-overwriting hard links, matching existing repository conventions. Collisions
fail rather than overwriting; this is a local single-writer workflow.

Loading reviews re-verifies the incident and evidence, knowledge, analysis,
candidate, source versions, entire chain and chronology. Loading recommendations
re-verifies that history and regenerates the exact policy output against the
referenced review, including its timestamp and evidence citations. Rehashed
tampering of evidence references, rationale, provenance, action type or execution
flags is rejected. Stale source/code/knowledge versions require an explicit
migration; this stage does not silently rebind old judgments to new evidence.

Digests and local histories are not signatures, authentication or an external
immutable audit log. Full rewriting or deletion of a trailing record cannot be
detected without a trusted external head. There is no multi-user authorisation,
remote identity service or simultaneous-writer coordination beyond collision
failure. Reviewer rationale is auditable human judgment, not mechanically proven
truth. These are inherited local-demo boundaries, not production SOC guarantees.

The audit chain answers what was reviewed (target IDs/digests), its source
evidence, who supplied the decision (`reviewer`), when, and which proposal
followed (`review_id` on recommendations). Execution fields explicitly show
nothing was automatically executed. The capture chain remains:

```text
recommendation -> review -> exact analysis/candidate -> event/session/
observable/timeline references -> original packet references -> hashed PCAP
```

## API and CLI

```python
target = repository.review_target(incident_id, mapping_id)
review = repository.submit_review(
    incident_id, mapping_id=mapping_id, decision='approved',
    reviewer='CALLER_SUPPLIED_IDENTITY', rationale='CALLER_SUPPLIED_RATIONALE',
    expected_target_sha256=target['target_sha256'])
history = investigator.reviews(incident_id)
draft = investigator.response_recommendations(incident_id, review['review_id'])
saved = repository.save_response_recommendations(incident_id, review['review_id'])
verified = investigator.response_recommendations(
    incident_id, review['review_id'], persisted=True)
```

```bash
venv/bin/python -m ml.incidents review-target --store /tmp/nids-incidents --incident 'incident:ID' --mapping 'attack-mapping:ID'
venv/bin/python -m ml.incidents review --store /tmp/nids-incidents --incident 'incident:ID' --mapping 'attack-mapping:ID' --decision approved --reviewer 'YOUR_IDENTITY' --rationale 'YOUR_RATIONALE' --expected-target-sha256 'DIGEST_FROM_REVIEWED_TARGET'
venv/bin/python -m ml.incidents reviews --store /tmp/nids-incidents --incident 'incident:ID'
venv/bin/python -m ml.incidents recommendations --store /tmp/nids-incidents --incident 'incident:ID' --review 'review:ID' --persist
venv/bin/python -m ml.incidents recommendations --store /tmp/nids-incidents --incident 'incident:ID' --review 'review:ID' --saved
```

## Reproducible offline FTP example

Run from repository root with `venv/bin/python -B`; all output goes to a new
temporary directory. `offline-demo-reviewer` below is an explicitly supplied
fictional demonstration label, not an assertion about a real analyst identity.

```python
from pathlib import Path
import tempfile
from ml.pipeline.offline import run
from ml.incidents.repository import IncidentRepository

root = Path(tempfile.mkdtemp(prefix='nids-review-demo-'))
run(Path('data/pcap/bruteforce.pcap'), root/'evidence')
repository = IncidentRepository.create(root/'evidence', root/'incidents')
incident_id = repository.list_incidents()[0]['incident_id']
candidate = repository.save_attack_mappings(incident_id)['mappings'][0]
target = repository.review_target(incident_id, candidate['mapping_id'])
review = repository.submit_review(
    incident_id, mapping_id=candidate['mapping_id'], decision='approved',
    reviewer='offline-demo-reviewer',
    rationale='Accept as a review candidate only; intent remains unknown.',
    expected_target_sha256=target['target_sha256'])
recommendations = repository.save_response_recommendations(
    incident_id, review['review_id'])
assert recommendations == repository.load_response_recommendations(
    incident_id, review['review_id'])
assert recommendations['executed'] is False
print(root, review['review_id'])
print([r['action_type'] for r in recommendations['recommendations']])
```

The candidate retains five paired rejections across five sessions. Approval
records the review without changing that candidate. The three proposals are
preservation, additional logs and additional session investigation; none executes.

Tests run offline:

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_analyst_review -v
```

Stop at review and recommendation generation. Reporting/UI and any execution
mechanism are outside this stage.
