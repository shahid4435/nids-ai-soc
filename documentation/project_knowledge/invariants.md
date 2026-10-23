# Architecture and maintenance invariants

These are preservation rules for the current bounded PeelSight deployment, derived
from the actual code and [validated scope](project_status.md). A new capability
requires its own explicit contract, tests and approval; a UI label cannot grant it.

1. **Evidence comes first.** Retain original capture bytes, source identity, packet
   references and acquisition provenance. Every derived claim must resolve through
   event/session/evidence to the original capture digest. Never reconstruct a missing
   parent from a UI summary or a remembered interpretation.
2. **Verify at read and publish boundaries.** Reuse DirectoryStore, IncidentRepository,
   Investigator and stage validators. A client flag saying `verified` is not evidence.
   Digests provide consistency, not signatures or proof of maliciousness.
3. **No silent evidence repair or deletion.** Changed digests, malformed committed
   records, missing links and stale source/knowledge pins fail closed. Preserve
   partials and diagnostics. No zero-fill, label substitution, dropped-row repair,
   destructive capacity cleanup or implicit migration.
4. **Atomic publication is mandatory.** Fully write/fsync a temporary file, publish
   safely, then sync its directory. A completion manifest/job state is written only
   after its dependencies validate. Individual atomic writes do not make a multi-file
   transaction; do not claim otherwise or weaken current crash refusal.
5. **One workspace, one SOC writer.** Preserve process locks, server RLock, one worker,
   budget reservations and maintenance exclusion. One separately locked capture
   writer may coexist. Never delete a lock to bypass an active process. New mutating
   CLIs must coordinate explicitly; current standalone incident writes require the
   service stopped.
6. **Recover deterministically.** Interrupted is not ready. Retain failed/non-ready
   jobs; do not re-run providers, append judgments or resume partial output silently.
   Restore complete verified state into a new path, never over an active workspace.
7. **Authentication precedes access.** Protect assets and every API. Use the existing
   Principal/owner checks for catalog, status, views, review, reports and exports.
   Admin's intentional all-resource scope must not be confused with analyst isolation.
   Unknown/foreign IDs remain hidden. Never trust forwarded identity headers.
8. **Reviewer identity is server-enforced.** HTTP reviewer equals the authenticated
   user; target digest and latest-review ID must match. Preserve chained historical
   decisions. A decision about a finding/mapping is not response authorization.
9. **Keep transport and host boundaries.** Loopback HTTP only; approved encrypted SSH
   forwarding for remote access, correct Host/Origin and account-bound CSRF. Never
   run the web server as root or store service keys/credentials in source control.
   Trusted filesystem/standalone CLI callers are outside HTTP tenant isolation.
10. **Bound resources.** Preserve finite request, connection, capture, parser, timeline,
    storage and snapshot limits. Overflow/unsupported input is explicit failure or
    recorded scope limitation, never truncated successful evidence. Bounds are not
    load-test results or OS disk quotas.
11. **Preserve uncertainty.** Session bounds are not exact authentication times;
    overlapping/unknown intervals do not establish temporal or causal order. Capture
    epoch rendering does not establish original timezone or clock accuracy.
12. **Keep categories distinct.** Observed facts, deterministic findings, hypotheses,
    unknowns, rule alerts, correlations, model predictions and analyst decisions have
    separate roles. An observed IP/port is an observable/IOC candidate, not a malicious
    IOC. No alert is not a Benign verdict. No reputation/identity/intent inference.
13. **Constrain analysis and mapping.** Deterministic baseline evidence remains
    authoritative. Provider output is untrusted, schema/citation/claim checked and
    audited. Current provider is deterministic, not an external LLM. Current ATT&CK
    subset produces candidates only; approval must not turn them into confirmed facts.
14. **No automatic response execution.** Recommendations remain preservation and
    investigation proposals. Neither `approved` nor a generated report authorizes
    actions. No execution endpoint, shell command or containment workflow exists.
15. **Determinism has a scope.** Fixed-source extraction/linkage/subsets/partitions
    regenerate identically under pinned versions. Fresh run UUIDs and recorded
    administrative times may differ. Never erase provenance to make hashes agree.
16. **ML is separate.** Preserve historical RF/retraining datasets, sources, thresholds,
    results and model pins. Native integration v1 is a separate evaluated artifact,
    WITHHELD. SOC stays `pcap_unvalidated`, no scoring/loading/retraining in capture
    or intake. Do not reinterpret an uncalibrated score as a probability.
17. **No fabricated research or labels.** Publisher annotations and exact lineage,
    not filenames, addresses, ports, malware descriptions, rules or model outputs,
    establish labels. Keep ambiguous/unmatched/conflicting records excluded and
    accounted for. Never tune on diagnostic Capture-34 or consume reserved Capture-49
    as development data; enforce the approved v2 gate before a new fit.
18. **Maintain release honesty.** Tests, earlier rehearsals and proposed work are
    distinguished. Fresh FTP-incident repetition and second-machine SSH/firewall
    checks remain validation gaps, not established software defects. No live
    monitoring, external AI, broad detection, zero-day or universal deployment claim.

Before accepting a change, use the [development safety checklist](developer_guide.md#safe-development),
run affected tests plus the regression suite as warranted, and compare protected
sources/artifacts against a pre-change inventory. A green unit suite does not replace
authorized host/interface or remote-network validation.
