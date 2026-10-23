# Evidence-linked incident timelines

`timeline.py` derives `nids-timeline-v1` from freshly verified incident evidence
and the existing observable extractor. Correlation, source timestamps, observables,
event IDs and historical ML methodology are unchanged. No AI, ATT&CK, enrichment,
response, dashboard or new detection is implemented.

## Schema and source verification

`TimelineGenerator(repository).generate(incident_id)` reuses investigation's
revision/records/raw-capture integrity checks. Observable links are derived
separately and must have matching capture, records and immutable incident-context
bindings. Creation/review times do not influence timeline identities or content.

Each entry contains a stable `timeline_event_id`, incident and source event IDs,
entry type/category, timing state/range/basis, display index, session/observable
links, evidence/capture references, original timing fields, unchanged source
provenance, generator version/digest, and a readable factual description.
IDs are derived from incident, source event, entry variant and generator version.
No synthetic event is written into the original pipeline schema.

The collection also contains a stable timeline ID, partial-order comparisons,
integrity references, observable-collection digest, capture metadata and explicit
`pcap_unvalidated` ML status. Related observable links refer to the same source
event or its direct supporting observations; they do not assert causation.

## Timing states

All comparison values are normalized to UTC. Original source strings, original
epoch representation, command/reply times, session first/last times, timing basis,
unknown original timezone and clock-quality metadata remain in `source_timing`.

| State | Representation | Meaning |
| --- | --- | --- |
| `exact_timestamp` | equal earliest/latest and a timestamp | A directly recorded capture observation, such as FTP reply-line completion. Not an exact server action time or calibrated wall-clock measurement. |
| `session_start_bound` | no earliest; latest = first retained observation | Actual session start may be earlier. Not a session-start point timestamp. |
| `session_end_bound` | earliest = last retained observation; no latest | Actual session end may be later. Not an exact termination time. |
| `interval` | earliest/latest, timestamp null | Retained coverage or supporting session bounds. Does not prove continuous activity or a specific event time. |
| `unknown` | no range, timestamp or display anchor | Insufficient timing; no epoch-zero or session-end fallback is invented. |

A session emits start-bound, end-bound and observed-coverage entries. Paired FTP
authentication observations currently have reply-line completion times and emit
recorded point entries. The authentication command time remains explicitly
retained source context, rather than being conflated with reply time.

The attempt-rule alert uses its existing reply-line observation time. The
session-rule alert's `session_end_proxy` is represented by its supporting sessions'
bounded evidence window, **never** promoted to a point or treated as the actual
offline rule execution time. A session-only authentication observation likewise
uses interval bounds; if no session range is usable, timing is unknown. Diagnostic
statuses without capture event timing remain unknown, even if they reference a
session. Lifecycle history is administrative metadata, not capture activity, and
is not inserted into this timeline.

The existing observable extractor requires authentication reply timestamps. For
an incident lacking those times, the timeline does not manufacture them or change
observable semantics: it records `unavailable_incomplete_authentication_timing`
for observable links and leaves those links empty. Session/evidence linkage is
retained. The supplied complete incident has normal verified observable links.

## Ordering without false precision

Entries display by their earliest known range endpoint; an open-ended start bound
uses its upper reference endpoint. Unknown entries display last. Stable entry ID
breaks display ties. `display_order_is_temporal_assertion` is false: array position
is presentation, not an inferred total sequence of actions.

The collection explicitly compares each pair:

- `left_before_recorded_range` only if upper(left) is strictly less than lower(right).
- `right_before_recorded_range` for the reverse strict inequality.
- `indeterminate_equal_recorded_time` for tied recorded points.
- `indeterminate_overlapping_or_touching_ranges` for overlapping, touching or
  open-ended ranges that cannot be separated.
- `indeterminate_unknown_time` if either has insufficient timing.

Indeterminate does not establish simultaneous/concurrent actions. Comparisons
describe the recorded capture axis, not guaranteed physical action order: original
clock accuracy, synchronization and error bounds are unknown. No numerical error
interval, server time or extra precision is invented. Pairwise output is bounded
to 256 entries; larger timelines fail explicitly instead of silently truncating.
There is no filtering/pagination implementation in this minimal stage.

## API, CLI and persistence

```python
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.timeline import TimelineGenerator, render_text

repo = IncidentRepository('/tmp/nids-incidents')
identity = repo.list_incidents()[0]['incident_id']
timeline = TimelineGenerator(repo).generate(identity)
same = Investigator(repo).timeline(identity)
repo.save_timeline(identity)
saved = Investigator(repo).timeline(identity, persisted=True)
print(render_text(saved))
```

```bash
venv/bin/python -m ml.incidents timeline --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST'
venv/bin/python -m ml.incidents timeline --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST' --persist
venv/bin/python -m ml.incidents timeline --store /tmp/nids-incidents --incident 'incident:ID_FROM_LIST' --saved --text
```

JSON is the default. `--text` is a factual rendering for inspection/later reporting,
not an AI narrative. `timeline-v1-<incident-hash>.json` is an atomic, separate,
digest-wrapped sidecar. Save is idempotent; conflicting existing data is rejected,
not overwritten. Loading re-verifies source evidence and regenerates the timeline,
including ordering and provenance, before comparison. Rehashing an invented order
cannot make it pass this source comparison. Lifecycle-only changes do not alter
the timeline. Retain the bound evidence directory; digests are not signatures or
an access-control system. Generator changes need explicit artifact/version handling.

## Existing fixture example

The bounded five-session incident from `bruteforce.pcap` produces 22 entries:
five start bounds, five end bounds, five session-coverage intervals, five recorded
authentication replies, one recorded attempt-rule alert and one session-rule
evidence interval. The two alert entries retain their independent rule sources.

Examples from the recorded 2014 capture (not incident creation time):

- Session first observation at `2014-01-14T17:37:24.820046+00:00`: upper bound on
  actual start, with no known lower endpoint.
- Reply `530` at `2014-01-14T17:37:27.191126+00:00`: recorded line-completion time.
- First session's last observation at `2014-01-14T17:37:27.193055+00:00`: lower
  bound on actual end, with no known upper endpoint.
- Session-rule evidence window spans `17:37:24.820046`–`17:37:35.345235` UTC on
  that date; this is not an exact alert-generation time.
- The final paired reply and attempt-rule alert share a recorded timestamp, so
  their pairwise ordering is indeterminate, not forced by entry-ID order.

Each entry traces to original events, linked sessions/observables, original packet
ordinals and the retained capture digest. All 25 non-member sessions remain outside
the incident/timeline. No malicious intent, causal sequence or ATT&CK claim is made.

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest ml.incidents.test_timeline -v
```

Next stage, after approval: evidence-grounded incident analysis using these
verified records and uncertainty labels. It is not implemented here.

Stage verification: 20 focused timeline tests plus the existing 42 incident/
observable tests passed (62 combined), along with 19 pipeline tests, 32 inference/
audit tests, 12 FTP tests, 17/17 session controls and 7/7 capture replays. No skips.
CLI JSON/text persistence and reload matched the API. SHA-256 comparison verified
632 pre-existing ML files unchanged; only incident API/repository/CLI hooks and
their README changed among existing files. Correlation, observable extraction,
source evidence, inference contracts, models, datasets, experiments and historical
results were untouched. `git diff --check` passed. Demonstration outputs are under
`/tmp`; none were written into historical result directories.
