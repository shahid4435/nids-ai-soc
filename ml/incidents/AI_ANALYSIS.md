# Guarded provider-neutral analysis adapter

This stage adds an offline-testable LLM adapter boundary. It is an analytical
aid, never an autonomous decision maker. No vendor SDK, API credentials, remote
provider implementation, tools, retrieval, response actions or ATT&CK mapping
are included. The deterministic `nids-analysis-v1` engine remains authoritative
and unchanged. PCAP ML stays `pcap_unvalidated`.

## Interface and request construction

`AnalysisProvider.generate(request: dict) -> str` is a structural Python protocol.
An application may inject an implementation; no configuration is discovered
implicitly from environment variables or filesystem files. Implementations are
trusted application code, not sandboxed plugins. They must preserve instruction
and data roles, disable tools/retrieval, and own transport, timeouts, retries,
credential management and token limits. Never pass credentials as metadata labels.
There is no working remote transport in this stage.

`GuardedAnalysisAdapter.request(incident_id)` verifies the existing incident,
baseline, observables and timeline, checks their context binding, and creates
`nids-ai-request-v1`. Trusted `system_instructions` and JSON-encoded
`evidence_json` are separate fields; `tools` is empty. The data contains the full
deterministic baseline, typed observable projection, timeline, references and
integrity information. Capture filenames/absolute paths and raw payload/log text
are omitted; capture IDs and digests retain the link to local investigation.
Original records remain unchanged. Other evidence-derived strings remain
explicitly untrusted, even when they resemble instructions.

The adapter performs no arbitrary filesystem reads or external retrieval for
model context. Existing repository verification reads only its established
bound evidence; the adapter records its own source digest for provenance.

```python
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.ai_analysis import GuardedAnalysisAdapter, MockProvider

repo = IncidentRepository('/tmp/nids-incidents')
incident_id = repo.list_incidents()[0]['incident_id']
adapter = GuardedAnalysisAdapter(repo, MockProvider(),
    provider_name='offline-mock', model_name='deterministic-fixture-v1')
request = adapter.request(incident_id)
result = adapter.generate(incident_id)
# Also available as Investigator(repo).ai_analysis(incident_id, provider, ...).
```

```bash
venv/bin/python -m ml.incidents ai-analysis --store /tmp/nids-incidents --incident 'incident:ID' --mock
venv/bin/python -m ml.incidents ai-analysis --store /tmp/nids-incidents --incident 'incident:ID'
```

The first command runs a deterministic fixture, not an actual LLM. The second
returns `unavailable` / `provider_not_configured`; it makes no API call. Output
is JSON and can be exported using ordinary shell redirection. AI sidecar
persistence is not added; existing deterministic persistence remains unchanged.

## Provider output contract and validation

Provider JSON must contain exactly:

```json
{
  "schema_version": "nids-ai-analysis-v1",
  "summary": "<exact baseline incident_summary.statement>",
  "findings": [],
  "hypotheses": [],
  "unknowns": [],
  "limitations": [],
  "outcome": "insufficient_evidence"
}
```

Each claim has exactly `baseline_claim_id`, `statement`, and `references` copied
from a supplied baseline claim. References include event/session/observable/
timeline-entry/evidence/capture IDs. Findings may select baseline facts or
findings; hypotheses only baseline hypotheses; unknowns only baseline unknowns.
The provider can select and order supported claims. New prose, paraphrases,
new interpretations or changed citation combinations are conservatively marked
`unsupported_needs_review` and excluded from accepted findings. Even a plausible
paraphrase is not automatically accepted. The adapter does not need to infer
semantic entailment from arbitrary prose.

Invalid citation IDs reject the entire response. Grounded claims require an
exact baseline statement/category/reference match, not merely existing IDs.
Hypotheses retain `hypothesis_only`; all authoritative unknowns and limitations
are returned even if the provider omits them. Summary is always the baseline
summary, never unvalidated provider prose. Unsupported claims are represented
only by their location and reason; raw unsupported text is not promoted or
echoed. Unknown conclusions cite scope, not proof of a negative.

Output is bounded to 128 KiB, arrays to 256 items. Unexpected fields, invented
timestamps/actions/metadata, duplicate JSON keys, non-finite numbers, wrong
types, invalid schema and definitive attack outcomes are rejected. No markdown
or unrestricted text output is accepted. Mechanical citation checks alone do
not prove semantic truth; the stronger baseline-match policy is deliberately
restrictive and still depends on the baseline's evidence quality.

## Result envelope and failure behavior

The adapter returns `nids-ai-analysis-v1` with incident/baseline IDs, UTC
generation timestamp, summary, findings, hypotheses, unknowns, limitations,
preserved timing assessment, trusted provider/model labels, request/response/
baseline/source digests, integrity binding, ML status and empty response actions.
`ai_analysis_id` identifies a validated response/configuration; generation time
is separate and does not assert evidence timing. The baseline's LLM-disabled
field continues to describe the deterministic engine only.

Statuses:

| Status | Meaning |
|---|---|
| `validated_baseline_selection` | Valid baseline claim selection; not an independent AI security verdict |
| `needs_review` | Unsupported material excluded; any accepted claims remain baseline-backed |
| `rejected` | Malformed or invalid provider output; no accepted AI findings or summary |
| `unavailable` | Provider unconfigured or failed; no fabricated AI response |

Failures retain authoritative baseline unknowns, limitations and timing but have
null summary and empty findings/hypotheses. Provider exceptions are never logged
or echoed; errors use fixed codes. Invalid/tampered evidence raises before the
provider is contacted. Source capture-clock uncertainty, bounds, indeterminate
ordering, unestablished intent/compromise/causality and bounded-scope limitations
survive all response paths. Provider invocation receives a copy of the request.

Prompt instructions alone are not a universal injection defense. Protection
here relies on omitting unnecessary raw content, separating data/instructions,
exposing no tools/actions, and rejecting all output outside the baseline
grounding contract. Mock tests demonstrate those boundaries; they do not prove
resistance of an arbitrary future real model or transport implementation.
Digests are consistency checks, not signatures or trusted attestations.

## Tests and current limits

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_ai_analysis -v
```

Tests use no network or credentials. They cover valid selection, invented IDs,
unsupported prose with valid citations, hypothesis promotion, insufficient
evidence, preserved uncertainty, captured FTP greeting/filename injection,
provider failure with secret-bearing exception text, malformed output, unchanged
baseline/source evidence, tampered captures and the existing PCAP fixture.

The narrow baseline still limits the analytical scope to current FTP evidence.
No real-model quality, latency, provider configuration, token budgeting or
semantic paraphrase evaluation is demonstrated. Source timeline bounds remain
inherited, and large requests are not silently truncated. A future configured
provider must enforce transport/context limits explicitly. This implementation
stops at the guarded adapter; no ATT&CK or response stage is included.
