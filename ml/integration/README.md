# Offline SOC integration and regression audit

For the interactive local dashboard, see [startup and teacher walkthrough](../demo/README.md).
It reuses the stages below through a small HTTP adapter, with explicit browser
review and report actions rather than automatically submitting a demo judgment.

This package composes the existing stages and verifies their boundaries. It adds
no detector, inference algorithm, mapping policy, review semantics or response
capability. The default input is the existing FTP fixture. Every stage uses its
existing persistence/validation API; source modules and historical research stay
unchanged.

The summary also exposes `ml_compatibility` from the pinned semantic assessment:
PCAP inference is false, reason `compatibility_unvalidated`, and no executable
PCAP feature-contract version exists. The original `ml_status` remains
`pcap_unvalidated`. See [feature dispositions](../../documentation/compatibility/DISPOSITIONS.md).

## Run the complete offline demonstration

From repository root, using the existing environment:

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m ml.integration.offline_soc \
  --output /tmp/nids-offline-soc-demo \
  --reviewer fictional-offline-demo-reviewer \
  --decision needs_more_evidence \
  --rationale 'Offline demonstration only; intent and compromise remain unestablished.'
```

The reviewer label is explicitly fictional. The caller must supply reviewer,
decision and rationale; the command does not infer identity or decide an analyst
verdict. The demonstration automatically records those supplied inputs against
the verified target. For real investigation, inspect the existing `review-target`
and `review` commands separately before submitting a judgment. Supported decisions
are `approved`, `rejected` and `needs_more_evidence`; none authorises execution.

The default AI is an explicitly labelled deterministic mock, not an actual LLM.
Use `--ai-mode unavailable` for a persisted unconfigured-provider failure record,
or `--ai-mode missing` to leave AI absent and explicitly unavailable in the report.
No external provider/credentials/network are required. `--pcap` can select another
offline fixture, but this deliberately bounded demo requires exactly one
rule-seeded incident; it is not a general capture-processing service.

Python API:

```python
from ml.integration.offline_soc import run
summary = run('/tmp/nids-offline-soc-demo',
    reviewer='fictional-offline-demo-reviewer', decision='needs_more_evidence',
    rationale='Offline demonstration only; intent and compromise remain unestablished.')
```

## Stages and artifacts

```text
PCAP -> ml.pipeline.offline.run -> DirectoryStore evidence
     -> IncidentRepository.create -> incident/revisions
     -> save_observables -> save_timeline -> save_analysis
     -> save_ai_analysis (mock, unavailable, or omitted)
     -> save_attack_mappings -> review_target -> submit_review
     -> save_response_recommendations -> save_report -> JSON + Markdown
     -> audit_chain -> integration-manifest.json (written last)
```

Existing individual entry points remain available:

- `python -m ml.pipeline.offline --pcap ... --output ...`
- `python -m ml.incidents create --evidence ... --output ...`
- `python -m ml.incidents observables|timeline|analysis|attack-mappings ... --persist`
- `python -m ml.incidents ai-analysis ... --mock --persist`
- `python -m ml.incidents review-target|review|reviews ...`
- `python -m ml.incidents recommendations ... --review review:ID --persist`
- `python -m ml.incidents report ... --format json|markdown`

The output workspace contains `evidence/` (retained PCAP, records, manifest),
`incidents/` (all derived sidecars and chained review), `reports/incident-report.json`,
`reports/incident-report.md`, and the digest-wrapped integration completion manifest.
The printed JSON summary includes actual capture/incident counts, stage states,
all stable source IDs, review/report IDs, substantive fingerprint and report paths.
The manifest stores that summary, explicit configuration, runner source digest and
the hash inventory of completed files. There are no invented ML metrics.

For the repository FTP fixture the expected verified observations are:

| Scope | Counts |
|---|---|
| Original capture | 606 packets, 30 sessions, 63 events, 2 rule alerts |
| Bounded incident | 5 sessions, 12 events, 2 rule alerts |
| Derived context | 16 observables, 22 timeline entries |
| Review/proposals | 1 caller-supplied review, 3 recommendations |

The original capture SHA-256 is
`d06135c0405803a0a6fbf0b595ba6e2b9264a9cbea4f012b6fbb9b6ee596e402`.
The incident ID is
`incident:5b164408ca957b04803b2d78b4023ffc91d8aae2d4f89ef76cc011158f8a524d`.
The Password Guessing association remains a candidate; intent and compromise are
not established. `needs_more_evidence` stays unresolved. Recommendations are
preservation, additional logs and additional session investigation only. Every
report retains `execution_status: not_executed` and ML `pcap_unvalidated`.

## Integrity and cross-stage verification

`audit_chain` is reusable independently of the demo runner. It reloads the
evidence, incident, saved report, AI audit replay, reviews and recommendations
through existing validators. It additionally verifies:

- Event/session/alert membership and uniqueness of observable/timeline IDs.
- Observable and timeline links to incident events, sessions and original capture.
- Claim references through observables/timeline/evidence to original packet IDs.
- Exact AI claim agreement with deterministic facts/findings/unknowns.
- Candidate mappings cite supported behavioral findings, never hypotheses alone.
- Current review identity and recommendation/review links; proposals require approval.
- Uncertain timing stays bounded, ML stays blocked, and execution fields remain false.
- Report evidence/knowledge binding and byte-for-byte-equivalent JSON/Markdown exports.

The evidence chain is:

```text
report finding -> analysis claim/candidate/review/recommendation
               -> event/session/observable/timeline -> original packet ordinal
               -> retained PCAP SHA-256
```

Local digests provide consistency checks, not signatures or authentication against
complete rewriting of trusted files/code. Original capture/reference, source
versions, uncertainty and privacy limits remain inherited. Raw PCAP and the AI
audit response may contain sensitive untrusted data; access/retention is not a
production SOC control implemented by this stage.

## Reproducibility and idempotence

Run the **same command again with the same output**. The runner checks exact
configuration, source version and inventory, then re-runs cross-stage validation.
It does not rerun providers, append reviews, create another incident, duplicate
observables/timeline entries, or rewrite reports. Every file and the returned
summary stay identical. An incomplete directory or changed configuration fails;
use a new output directory rather than overwriting evidence or changing judgments
implicitly. A changed source capture, artifact, added review or export invalidates
the completed workspace. No partial-workspace recovery or concurrent-writer
service is added.

Fresh workspaces with the same input pathname/bytes, software, and supplied
judgment retain core capture/event/session/incident/observable/timeline/analysis/
mapping IDs and `substantive_sha256`. Fresh UTC creation/decision/generation
timestamps, evidence-directory paths and repository inventories intentionally
differ. Consequently fresh review, recommendation and report IDs/digests can
differ; the audit does not erase or falsify those provenance fields. The semantic
fingerprint compares supported claims, actual timing, core IDs, judgment and
action types rather than administrative times and output paths. Dependency/code
changes may intentionally change source IDs and require fresh artifacts.

## Failure behavior

Missing required evidence, stale analysis/knowledge, malformed schemas, tampering,
invented references, invalid AI claims, changed reviews and altered exports fail
explicitly before any new completion manifest is published. Existing invalid
sidecars are never silently replaced. Optional missing AI is an explicit unavailable
section; a recorded provider failure retains its sanitized error status. Rejected
or unresolved reviews still yield only conservative evidence-gathering proposals.
Session-rule evidence without reliable paired failures yields no ATT&CK candidate,
not a forced attack conclusion. No-alert traffic cannot be forced into an incident
by this single-incident demonstration.

## Regression commands and scope

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/integration -p 'test_*.py'
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/incidents -p 'test_*.py'
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/pipeline -p 'test_*.py'
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/inference -p 'test_*.py'
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/detection -p 'test_*.py'
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B ml/detection/ftp_rule_validation.py --output /tmp/nids-session-regression
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B ml/detection/validate_ftp_attempts.py --captures ml/results/localhost_ftp/20260923T174916_687756Z ml/results/localhost_ftp/20260923T175935_819561Z --output /tmp/nids-replay-regression
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m ml.preprocessing.audit_historical_compatibility --output /tmp/nids-compatibility-regression
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B ml/preprocessing/audit_extractor_semantics.py --output /tmp/nids-extractor-regression
```

The last two are diagnostic audits, not new training or validation experiments.
They continue to report BLOCKED compatibility and known extractor mismatches;
these are reasons to preserve `pcap_unvalidated`, not failing SOC integration
assertions to hide or repair opportunistically. The reviewed Java-reference
comparison needs an external pinned checkout/jars; its saved historical findings
remain untouched. No new seed/sample/window/threshold experiments are run.

Inspection found all unit suites above. `ml/training/test_ddos_generalization.py`
contains zero test cases/functions and trains a Random Forest at import time;
it is historical research, not a unit regression suite, and is not rerun by this
audit. Other retraining experiments likewise remain frozen. Backend/frontend
placeholders contain no additional test suites. No tests are weakened or skipped.

This CLI stage ends at integration verification. The separately added local
[dashboard](../demo/README.md) presents these existing capabilities. PCAP RF
compatibility, real-model AI quality, production identity/storage controls,
live/continuous capture and response execution remain outside the demonstrated scope.
