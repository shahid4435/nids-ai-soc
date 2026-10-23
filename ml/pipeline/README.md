# Offline detection and evidence pipeline

This stage joins the existing plaintext FTP session inspection, PASS/reply pairing,
and both unchanged five-in-60 rules. It produces linked, persisted evidence.
It does not run CICFlowMeter, load a model, call ML inference, create incidents,
extract IOCs, reconstruct an incident timeline, or generate AI/ATT&CK/response output.

## Entry point

From the repository root, with the existing Scapy environment:

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m ml.pipeline.offline \
  --pcap data/pcap/bruteforce.pcap --output /tmp/nids-evidence-example
```

Choose a new output directory; existing stores are never overwritten. Python API:

```python
from ml.pipeline.offline import process_capture, run
from ml.pipeline.store import DirectoryStore

bundle = process_capture("data/pcap/bruteforce.pcap")  # read-only, in memory
saved = run("data/pcap/bruteforce.pcap", "/tmp/nids-evidence-other")
reloaded = DirectoryStore("/tmp/nids-evidence-other").load()
```

The output directory contains:

- `capture.pcap`: byte-identical raw evidence copy, verified by SHA-256.
- `records.json`: versioned capture, packet metadata, events, summary, limitations,
  and explicit blocked-ML status. No usernames, passwords, or payload text.
- `manifest.json`: capture/records digests, capture ID and storage schema. Written
  last; its absence marks an incomplete write. Do not reuse incomplete directories.

The original capture is untouched. The persisted copy permits reload after the
original path disappears. Raw evidence still contains original sensitive payloads:
the caller controls its access/retention. This is a local store, not a production
access-control system. Digests detect alteration; they do not authenticate a store
against an adversary rewriting both the manifest and its contents.

## Schema and provenance

The common event envelope is `nids-evidence-v1`; pipeline version is
`offline-ftp-evidence-v1`. `schema.py` constructs and validates records. Fields:

| Field | Meaning |
| --- | --- |
| `event_id`, `capture_id` | Content-derived event identity; SHA-256 capture identity |
| `event_type`, `category` | Session, authentication observation, rule alert, or pipeline status |
| `detection_source`, `detection_name` | Observed fact, independently named rule, or availability status |
| `timestamp` | Normalized UTC capture-observation time, when applicable |
| `original_timestamp`, `original_timezone` | Original float epoch representation for paired replies; unknown source timezone is null |
| `timing_basis`, `clock_quality` | Reply-line completion, session-end proxy, or unavailable; capture clock is unverified |
| `source`, `destination`, `protocol` | Endpoints and FTP/TCP where applicable; endpoint-window alerts have no single source port |
| `session_ref`, `flow_ref` | Session evidence link; independent numeric flow extraction is not implemented, so flow reference is null |
| `evidence_refs` | Supporting event IDs or original capture packet ordinals |
| `severity`, `confidence` | Null: no calibrated severity/confidence is established |
| `details` | Sanitized observed fields, rule parameters, exclusion reasons, or availability state |
| `provenance` | Pipeline/dependency versions, code SHA-256 identities, timing-source declaration |

IDs are deterministic for identical capture bytes and the same pipeline/code/
dependency version. They do not depend on input pathname, output directory, or run
time. Changed code or dependencies may intentionally change derived event IDs.
Packet references use one-based **original capture** ordinals, including positions
occupied by unsupported traffic, rather than filtered FTP-only positions.

Observation times inherit the existing parser's float precision. The PCAP's
original source timezone and clock accuracy are unknown; UTC formatting does not
assert otherwise. Session details retain first/last observed UTC times, and packet
metadata preserves normalized timestamps and the existing float epoch values.
Session-end timing for the session rule remains an explicit proxy.

Traceability:

```text
attempt-rule alert -> paired authentication observations -> session -> packet refs -> raw capture
session-rule alert -> qualifying session observations -> packet refs -> raw capture
```

`observed_fact`, `rule_alert` and `pipeline_status` are separate categories.
No hypotheses, analyst decisions or model predictions are generated. Session
counts merely observe co-occurring commands/replies; paired attempt observations
use the stricter existing parser. Pairing exclusions are separate status events,
not silently discarded sessions. Rule alerts remain `NEEDS_REVIEW`: neither a
rule hit nor a 530 reply proves hostile intent, compromise, an IOC or causation.

Every bundle and an explicit ML status event state:

```json
{"status":"pcap_unvalidated","available":false,"inference_attempted":false,
 "model_reference":"historical-rf-standalone-v1","prediction":null,"attack_score":null}
```

The strict inference interface and model contract are unchanged. Reload validation
rejects invented ML results, inconsistent event IDs, dangling evidence links,
unsupported versions, or altered stored records/raw evidence.

## Scope and example

On the supplied `data/pcap/bruteforce.pcap`, the pipeline observes 606 packets,
30 sessions and 30 paired rejected authentication attempts. It produces two
separate rule alerts (attempt rule and session rule), zero pairing exclusions,
and **63 events** including the blocked-ML status. Two alerts are not two
independently confirmed incidents; no deduplication/correlation is implemented.

Only plaintext FTP/TCP port 21 is supported. Other traffic produces an explicit
unsupported-traffic status, not a benign classification. Existing parser limits
remain: incomplete/ambiguous exchanges, encrypted FTP, fragmentation and TCP
sequence wrap are unsupported. Slow failures can evade the 60-second rules;
success does not reset attempt-rule failure history. Each rule emits at most one
alert per endpoint pair per capture. Processing is bounded to 16 MiB capture size,
100,000 packets and 4 MiB FTP TCP payload, using in-memory existing parsers.

## Tests and next boundary

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/pipeline -p 'test_*.py' -v
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/inference -p 'test_*.py' -v
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/detection -p 'test_*.py' -v
```

Tests generate disposable PCAPs without sending packets and exercise the supplied
fixture when available. Existing session controls and capture replay scripts can
be run with `--output` under `/tmp` to preserve historical results. Later stages
can consume `DirectoryStore.load()` to correlate alerts and investigate incidents.
Those stages are intentionally not included here.

Verification for this stage: 19 pipeline tests passed (including all seven saved
capture scenarios), 32 inference/audit tests passed, 12 existing FTP tests passed,
17/17 session controls passed, and 7/7 existing capture replays passed. No tests
were skipped in the supplied environment. Output/replay artifacts were written
under `/tmp`; historical result directories were not changed. A before/after
SHA-256 inventory verified 618 pre-existing ML files unchanged, including all
training sources, models, datasets, inference contracts and historical results.
The two existing helper edits add package imports and optional session packet
references; default inspection output and rule thresholds are preserved.
