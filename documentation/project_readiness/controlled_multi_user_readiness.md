# Controlled multi-user readiness audit

**Implementation follow-up:** the P0 controls are now implemented and tested in
[controlled-access hardening](controlled_access_hardening.md). The findings and
NOT READY decision below describe the preserved pre-hardening audit baseline;
consult the follow-up for current policy, transport requirements and P1 limits.

22 October 2026 · Target: approximately 10 concurrent users · **Decision: NOT READY**

The current local SOC workflow works, and its single-service concurrency controls
are useful foundations. It does not authenticate users or isolate their data or
permissions. Successful concurrent requests therefore do not establish safe
multi-user deployment. Findings below distinguish current behavior from exposure
that would arise through forwarding or a future remote listener. No fixes were
implemented; only this audit, its JSON companion and characterization tests were added.

## Architecture and access boundary

- `ml.peelsight.server` reexports the existing `ml.demo.server` implementation.
  `DemoHTTPServer.__init__` binds **127.0.0.1 only**. The CLI exposes `--workspace`
  and `--port`, with no remote-bind option. No reverse proxy, TLS, login, user
  database, authenticated session, role or per-run owner exists in these modules.
- `ThreadingHTTPServer` handles connections in threads. One `DemoService` owns one
  workspace, a process-wide `RLock`, one active analysis and a one-thread analysis
  executor. Additional analysis submissions receive `409`, not queued execution.
- `.peelsight-server.lock` rejects another compliant server writer. A separate
  acquisition lock permits server plus one bounded capture process. Neither is a
  per-user lock or an authorization boundary.
- `/api/bootstrap` returns the entire catalog, run list and **one server-wide
  mutation token**. Status, investigation and report GETs require no token. The
  token guards POSTs against unrelated browser origins; it is not a login.
- Browser selection, reference indexes, pending review and drafts are local to
  each page (`static/app.js`, `state`); only appearance is kept in localStorage.
  These presentation boundaries do not restrict access to shared server records.
- `view/review/report/export` serialize through the service lock. New-run evidence
  construction occurs in the worker; incomplete jobs cannot be investigated as
  ready. Evidence, incident revisions and derived sidecars retain their existing
  digest/provenance validation.

## What is already safe within that boundary

| Control | Verified implementation |
| --- | --- |
| Run/incident reference containment | `DemoService._path` accepts only 32-hex run IDs. `_context` checks incident membership in that run. Invalid/foreign incident queries fail; changing to another **valid run** is still allowed because there is no user ACL. |
| Restricted HTTP surface | `Handler._dispatch` serves four fixed assets and explicit API routes. No directory listing, raw-PCAP download, shell command, upload, HTTP workspace selector, capture-start or lifecycle-change endpoint exists. Report formats/filenames and request fields are constrained. |
| Browser hardening | Exact Host/Origin checks, POST token/JSON requirement, 32 KiB body bound, CSP, no-store, nosniff, frame restriction, text-safe DOM and escaped Markdown. These complement authentication; they do not replace it. |
| Write conflicts | `start` admission and `review/report` use `RLock`; review checks latest-review ID plus exact target digest. Repeated report requests reuse the current snapshot. UUID run directories and immutable publication prevent overwriting unrelated evidence. |
| Persistence/recovery | Atomic job/export publication, no-overwrite evidence/revision files, raw/record digests, manifest-last completion, and startup validation. Running jobs become interrupted; corrupt/orphan committed state stops startup without repair. |
| Incident semantics | Report/review operations select an incident explicitly. Review decisions are distinct from the repository's OPEN → REVIEWED → CLOSED lifecycle. Approval does not execute recommendations or confirm maliciousness. ML stays `pcap_unvalidated`. |
| Capture scope | CLI-only acquisition: at most 300 seconds, 100,000 packets and 16 MiB per capture, source/path checks, no shell, immutable acquisition PCAP/manifest. HTTP analysis only selects catalog IDs. |

## Findings and minimum remedies

P0 means required before exposing this service to separate users; P1 means a
follow-up or an explicit operating constraint. Severity assumes sensitive network
evidence, not merely disposable fixtures.

| ID / severity / priority | Concrete issue and exact location | Minimum recommended remedy; not implemented |
| --- | --- | --- |
| MU-01 · High · P0 | **No authenticated access or user session.** `server.py:DemoHTTPServer.__init__`, `Handler._json/_dispatch`: independent clients receive the same token; GETs require no identity; no logout/expiry/per-user revocation exists. | Keep backend loopback-only. Before remote use, add a small authenticated boundary with TLS and individual accounts/sessions, either locally or through a tightly configured gateway. Authenticate every API/asset request; bind mutations to the authenticated session. No OAuth/enterprise identity service is required. |
| MU-02 · High · P0 | **No per-user/team authorization; reviewer impersonation.** `service.py:catalog/list_runs/status/_context/view/review/report/export`, `analyst_review.py:AnalystWorkflow._record`: any reachable client can enumerate/read any run, record another analyst's name, generate and export reports. Target hashes protect evidence binding, not actor identity. | Define whether this is one shared team workspace or separate user scopes. Enforce that policy for catalog, reads, mutations and exports, with viewer/analyst permissions. Bind reviewer identity to the authenticated principal. If isolation is required, store/enforce owner/team grants; random IDs are not access control. |
| MU-03 · High, conditional · P0 | **Raw evidence can be readable by other local accounts.** `DemoService.__init__/start`, `DirectoryStore.save`, `WorkspaceLock.__init__`: with umask 022, server-first workspace/run directories are 0755 and the copied evidence PCAP is 0644. The later 0700 lock-directory mkdir does not tighten an existing workspace. Exposure depends on ancestor permissions; the PCAP can contain plaintext FTP credentials. | Use a dedicated unprivileged service account and a private owned 0700 workspace/ancestor, restrictive file creation, and reject unsafe existing ownership/modes. Do not expose storage as static files. This is independent of HTTP authentication. |
| MU-04 · Medium · P0 | **Unbounded connection threads and blocking reads; expensive serialized work.** `DemoHTTPServer`, `Handler._json`, `service.py:catalog/view/report/export`: no configured connection/body-read timeout or thread/admission/rate bound. A short body can leave a thread waiting; repeated reads rehash/rederive evidence while holding the shared lock. | Add finite request/read deadlines and bounded connection/admission limits, with simple rate/concurrency controls at the service or gateway. Keep the single writer. Measure representative ten-user read/write latency after protection; do not infer capacity from the tiny-fixture tests. |
| MU-05 · Medium · P1 | **Individual atomic files are not a multi-file transaction.** `DemoService.review` publishes review, clears report navigation, then writes recommendations. Injected failure in `save_response_recommendations` leaves a valid review committed, the request failed, and restart refused for missing recommendations. This fails safely but can make the whole workspace unavailable. `report` likewise has multiple publication steps. | Retain fail-closed behavior. Define an operator inspection/recovery procedure before rollout; add a small verifiable operation commit/recovery protocol before unattended recovery is required. Never silently delete/relabel evidence or pretend the failed request rolled back. Full database migration is unnecessary. |
| MU-06 · Medium · P1 / operating constraint | **Advisory locking covers compliant entry points only.** `ml/incidents/__main__.py`, `IncidentRepository.set_status`, `AnalystWorkflow.submit` and sidecar publishers do not acquire the server workspace lock. A same-account mutating CLI can bypass `DemoService` serialization, collide on revisions or invalidate report dependencies. | Make the server the only writer of its active workspace and keep ordinary users off its filesystem/account. If concurrent CLI mutation must be supported, make those mutation entry points honor the same ownership/locking boundary. Do not run a second writer/worker process against the directory. |
| MU-07 · Low · P1 / documented behavior | **Shared report invalidation and stale browser context.** `DemoService.review` clears **all** report navigation in a run because `IncidentReporter._inventory` binds the whole repository. Another user's review can invalidate a different incident's report; cached pages are not pushed updates. | Retain current evidence semantics. Clearly disclose shared invalidation, refresh before decisions, and surface `409` conflicts. Per-incident report inventories, notifications or live synchronization can be deferred. This is not a cross-incident overwrite. |
| MU-08 · Medium · P0 operating prerequisite | **Aggregate storage/catalog growth is unbounded.** `DemoService.start/catalog/list_runs`, `capture_intake._request`, server CLI: per-capture limits exist, but repeated runs duplicate raw bytes and bootstrap lists all records. No total quota/retention/pagination exists; default `/tmp` is not durable retention. The CLI has an 8 MiB response bound, so a sufficiently large bootstrap eventually fails explicitly. | Choose durable private storage, a finite usage/free-space budget and supervised archive/retention/backup policy. Limit repeated submissions/catalog growth for the small pilot; add paging/admission thresholds if needed. Do not silently prune evidence. |

### Beyond-localhost exposure

The current launcher cannot simply be configured to bind `0.0.0.0`. A tunnel or
proxy can nevertheless expose it. A proxy preserving public Host/Origin usually
gets `403`; one rewriting Host to the permitted loopback address can expose GET
data. A non-browser client can omit Origin, retrieve the public bootstrap token
and POST. Host/Origin are caller-supplied request metadata, not credentials.
Do not relax these checks or add a public listener as a substitute for MU-01/02.
An approved gateway must authenticate, enforce transport security and connection
limits, strip untrusted identity headers, and integrate explicitly with backend
authorization. No actual public listener or gateway was enabled/tested here.

## Dynamic audit evidence

`ml/demo/test_multi_user_audit.py` uses disposable synthetic captures and distinct
HTTP connections. Its current-behavior assertions document missing protections;
they are **not** security acceptance criteria for a future authenticated version.

| Check | Observed result |
| --- | --- |
| Separate clients, no credentials/cookies | Same bootstrap token/catalog; read another connection's run, supply arbitrary reviewer name, generate report and export it without a read token. |
| Ten simultaneous analysis submissions, worker held active | Exactly 1 admitted, 9 conflicts; 1 run completes. |
| Ten stale submissions against one review target/history | Exactly 1 review committed, 9 conflicts; linked recommendations verified. |
| Ten simultaneous report requests | One report ID and one immutable report snapshot, export verified. |
| Ten concurrent HTTP investigations | All 200; same ready evidence digest and unchanged `pcap_unvalidated` status. |
| Injected recommendation-write failure | Review retained; no report navigation; restart fails closed, artifacts preserved. |
| Private-parent permission characterization, umask 022 | Workspace/run 0755, evidence PCAP 0644, job 0600. No actual cross-account disclosure was performed. |

Baseline: **118 existing tests passed in 134.476 seconds**, covering capture,
intake, recovery, pipeline, offline SOC integration and HTTP. New audit checks:
`venv/bin/python -B -m unittest ml.demo.test_multi_user_audit`.
**All 7 passed in 14.873 seconds; 125 distinct tests passed overall.** The
[JSON companion](controlled_multi_user_readiness.json) includes commands, finding
locations, evidence classifications and deployment prerequisites.
These small deterministic bursts are not sustained ten-user load certification;
slow-client exhaustion, maximum-size captures and authenticated/network deployment
have not been load-tested.

Final checks: `git diff --check`, audit-file whitespace, Python syntax and
Markdown/JSON finding consistency passed. All **1,105 pre-existing baseline files**
were unchanged under the recorded hash/size/mtime comparison. No application,
model, historical research, frozen dataset or existing evidence files were edited.

## Minimum implementation order and deferred scope

1. Decide shared-team versus isolated-user access; implement authenticated entry,
   authorized object access and authenticated reviewer attribution (MU-01/02).
2. Secure the owned storage location/modes and define retention/backups (MU-03/08).
3. Bound HTTP resource use and validate one-server/one-writer operation (MU-04/06).
4. Retest real separate identities/roles, cross-user ID substitutions, denied
   exports/mutations and representative ten-user workloads before exposure.
5. Improve multi-file recovery and shared-report UX as required by the pilot's
   availability expectations (MU-05/07).

One process, one analysis worker and directory persistence can remain for this
small controlled pilot after those required boundaries pass verification. A job
queue, per-incident locking, cloud/HA/Kubernetes, OAuth, distributed storage,
enterprise RBAC and push notifications are not prerequisites. Disallow direct
CLI mutation while the service owns the workspace. Preserve the current rules,
review/report qualification, RF gate and historical ML artifacts.

**NOT READY for controlled multi-user use in the current state.** Existing
single-operator/local use and verified capture-to-dashboard functionality are not
invalidated by this audit.
