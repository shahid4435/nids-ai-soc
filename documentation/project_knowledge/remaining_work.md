# Remaining work and maintenance order

As of **23 October 2026**. The current controlled-deployment target is one
unprivileged instance, a local private filesystem and approximately ten approved
users, with serialized analysis and explicitly blocked PCAP RF. Do not reopen
completed packaging/auth/capture/backup work merely because older audits called it
missing. The latest rehearsal is **conditionally accepted**.

Each item below gives a bounded next task. P0 concerns today's declared target;
P1 improves reliability/product operation; P2 expands capability/research only with
a separate scope. The two leading P0 items are **validation/environment gaps, not
proven implementation failures**. No fixes are implemented by this package.

## P0 — close current rollout acceptance

### R01. Repeat a fresh authorized FTP incident under supervision

**Purpose/status:** Finish fresh interface→capture→intake→incident→dashboard/report
acceptance in the hardened installed release. Acquisition works; the latest fresh
run had zero packets/incidents. A retained real capture completed the full workflow.
Fresh FTP listener binding to 127.0.0.1:21 was denied, not a parser/rule failure.

**Reuse/files/approach:** Existing `ml/peelsight/{capture,capture_intake,supervision}.py`,
FTP rules, service and browser; procedures in `project_readiness/{bounded_capture_intake,
live_dashboard_validation,supervised_remote_rehearsal}.md`. No new rule/filter/threshold.

**Prerequisites:** Authorized capture-device access and administrator-arranged,
loopback-only disposable FTP listener, preferably privilege dropped after bind;
normal-user web service, approved credentials, clean private test workspace.

**Tests/acceptance:** Wait for actual capture readiness; generate six fresh rejection
sessions within the supported rule window; verify saved packet count, both TCP
directions, immutable hashes, actual paired attempts/rules, incident evidence and
browser review/report. Keep timestamps/receipts and zero page errors. Re-run focused
capture/intake/replay tests if behavior differs. **Risks:** host permissions/libpcap,
traffic timing or incomplete session evidence; report actual outcomes, never force
alerts. Preserve the previous successful 22 October capture as historical evidence.

### R02. Validate SSH access from a second approved machine

**Purpose/status:** Same-host encrypted/pinned SSH, forwarding restrictions and
application account isolation passed. Host/network reachability and distinct
forwarding-only OS identities have not been deployed/validated remotely.

**Reuse/files/approach:** Runbook's OpenSSH Match restrictions and same-port loopback
forward; current `access.py`, server Host/Origin/CSRF and browser access harness.
Configuration belongs to the host administrator, not a new app proxy/auth layer.

**Prerequisites:** Approved SSH host, key fingerprints/individual public keys,
forwarding-only OS accounts separate from service owner, patched SSH/firewall,
stable GUI-owner service session. No wildcard/public HTTP listener.

**Tests/acceptance:** Second-machine browser login and owned run/report work;
foreign ID and reviewer spoof rejected; wrong keys/host key, shell/reverse/arbitrary
destination forwards denied; closed tunnel removes access. Record host/firewall
configuration and evidence without secrets. **Risks:** SSH policy mistakes, leaking
private keys, local-port mismatch, shared OS identity and incorrect firewall exposure.

### R03. Publish a complete reviewed source/release handoff

**Purpose/status:** Runtime wheel 0.1.2 installed/rehearsed successfully; many actual
SOC/product sources and docs are still **untracked**. A clone of current commits
alone is not the current application. Ignored data/model availability also differs.

**Reuse/files/approach:** `pyproject.toml`, `.gitignore`, existing `ml/` packages,
runbook and these docs. Review exact source scope; an operator/maintainer should
deliberately version intended sources and archive verified release wheels/hashes.
Do not indiscriminately stage raw data, root annotations, models, credentials or build output.

**Prerequisites/tests/acceptance:** Review existing user diffs, licenses/data policy
and source inventory. From a clean source export/clone, build/install the runtime,
run preflight and disposable evidence workflow without repository PYTHONPATH, and
verify packaged assets/knowledge and no secrets/raw data. Preserve a matching
release for backups. **Risks:** omitted untracked modules, stale build output,
accidental sensitive-data commits, source-hash compatibility changes.

### R04. Confirm the controlled host and ten-user operating envelope

**Purpose/status:** Auth, finite resources/concurrency and recovery tests passed;
sustained ten-user workload, login/reboot availability and deployed host policy
remain unmeasured. This does not imply enterprise capacity or a software defect.

**Reuse/files/approach:** Existing access/storage/HTTP tests, native service/status,
logs, runbook and backup commands. Record the durable workspace, service owner,
GUI-session availability, backup/log retention, revocation and capacity procedures.
Use a bounded workload, not new infrastructure.

**Prerequisites/tests/acceptance:** R01–R03 plus operator-approved latency/busy/error
expectations and disk budget. Test about ten authenticated viewers with one bounded
capture/analysis and review/report contention; verify isolation, bounded 409/429/503
handling and preserved evidence. Rehearse service stop/restart and login/reboot
autoload if that availability is promised. **Risks:** serialized CPU work, lock
waits, shared-loopback login throttling, GUI logout/sleep and log/disk growth.

## P1 — important reliability and product improvements

### R05. Bound multi-file review/report crash recovery

**Purpose/status:** Individual atomic writes, locks, interrupted-job recovery and
corruption refusal are implemented. A review→job invalidation→recommendations or
report sidecar→exports→job sequence is not an all-or-nothing transaction; some
crashes can require offline inspection/restoration. Current behavior fails closed.

**Reuse/files/approach:** `ml/demo/service.py:{_review_commit,_report_commit,_recover}`,
`ml/pipeline/persistence.py`, incident sidecar validators, backup health checks.
First add boundary fault-injection evidence, then design the smallest explicit
commit/recovery marker if warranted. Keep old formats/reports immutable; no database
rewrite or silently regenerated analyst judgment.

**Prerequisites/tests/acceptance:** Document compatible version/migration boundary
before changing persistence. Interrupt after every publication; restart must preserve
all bytes and deterministically expose a verified old/new commit or explicit pending
state/refusal. No falsely valid report or lost review. Test backup admission and
concurrent HTTP requests. **Risks:** confusing deliberate invalidation with corruption,
source/version pins and stronger guarantees than the format can support.

### R06. Establish routine health, logs and restore drills

**Purpose/status:** Sanitized JSON events, private LaunchAgent logs, authenticated
health path and cold backup/restore exist; scheduling/rotation/encryption/off-host
retention/alerting are operator tasks, not automated application features.

**Reuse/files/approach:** `operator_log.py`, `supervision.py`, `backup.py` and runbook.
Use simple reviewed host-level procedures, keep logs outside evidence and stop
writers correctly for snapshots. Monitor supervisor **and** authenticated readiness,
free space/reservations, failed runs and backup age.

**Prerequisites/tests/acceptance:** Named operator, secure secret delivery and
predeclared retention/health policy. Demonstrate rotations retain audit history,
failed backup alerts preserve source, and periodic restore verifies accounts,
digests/reviews/reports from retained matching releases. **Risks:** unbounded logs,
credential leakage in scripts, mistaking status for health, deleting evidence to
obtain capacity or backing up while launchd restarts a writer.

### R07. Make interrupted-state and lifecycle operation easier to diagnose

**Purpose/status:** Failed/interrupted jobs and unavailable sources are explicit;
no auto-repair or resume exists. OPEN→REVIEWED→CLOSED exists in the incident CLI,
not a dedicated HTTP/UI lifecycle endpoint. Trusted standalone mutating CLIs are
not coordinated with an active service.

**Reuse/files/approach:** `service.py`, incident repository/lifecycle, access/storage,
existing UI System/incident views. If needed, add narrowly authorized diagnostics
or lifecycle actions through the existing service, with explicit retention and
evidence semantics; do not expose arbitrary files or reuse caller-attributed CLIs.

**Prerequisites/tests/acceptance:** Define which actions are administrative versus
review, own-resource authorization and stale-transition guards. Verify concurrent
users cannot modify foreign state, every transition is chained, and corrupt/partial
artifacts remain untouched. **Risks:** accidental approval/execution implications,
generic repair buttons, or changing historical membership to hide failures.

## P2 — separately scoped capability and research

### R08. Satisfy the v2 data/feature gate before another RF fit

**Purpose/status:** Integration RF v1 is evaluated and WITHHELD. The specified v2
gate remains blocked; no accepted training/validation/final sources or revised
contract exist. Latest Scenario-5 assessment is DEFER (24 explicit C&C records,
100/origin required; old 206 unresolved). Existing subsets remain frozen.

**Reuse/files/approach:** v2 plan/screening/holdout JSON, native extractor, lossless
annotation adapter, strict/bounded linkage, origin/collision auditors, saved diagnosis.
Screen metadata first for two independent bidirectional C&C training origins and
comparable Benign controls, then perform authorized bounded validation. Do not
retarget hard-pinned v1 scripts or acquire more bulk PCAPs without feasibility.

**Prerequisites/tests/acceptance:** All 12 approved gate items, independent V/new H,
documented source rights/labels/packet lineage, representation/collision clearance,
performance targets and explicit training authorization. Capture-34 stays diagnostic,
Capture-49 reserved/unacquired, no threshold tuning. Only later fit/evaluation and
a separately approved operational contract can permit inference. **Risks:** poor
behavior coverage, selection bias, ambiguous boundaries, holdout contamination and
unsupported score/probability claims.

### R09. Extend detection or acquisition scope only with contracts

**Purpose/status:** Operational rules cover plaintext FTP/TCP21; classic-PCAP
capture is bounded, PCAPNG/continuous monitoring/general protocols are not supported.
This is intentional scope, not evidence that all other traffic is safe.

**Reuse/files/approach:** Capture validation, event/evidence schema, parser/rule
boundary, correlation, query and report validators. Choose one protocol/rule or
container extension at a time, preserving original packet/provenance and uncertainty.
No change is authorized by this roadmap.

**Prerequisites/tests/acceptance:** Grounded observations and scope/exclusion policy,
resource limits, actual packet fixtures, positive/negative/ambiguous/replay controls,
0/many-incident UI coverage and honest unsupported states. **Risks:** reassembly
errors, guessed labels, broad capture privacy, accidental new ML/causal claims.

### R10. Integrate an external AI provider only behind existing guards

**Purpose/status:** Provider-neutral protocol, deterministic baseline and audited
guards are implemented; real network SDK/provider configuration, model quality and
prompt-injection robustness against an actual provider are not demonstrated.

**Reuse/files/approach:** `ai_analysis.py`, `ai_artifact.py`, AnalysisEngine context,
current tests/report sections; isolate a bounded provider implementation rather than
replacing security logic with free-form model text.

**Prerequisites/tests/acceptance:** Approved privacy/egress/secrets policy, finite
timeouts/response bounds, no secrets in evidence logs, schema/claim/citation refusals,
missing/error behavior, audited reproducibility/replay and reviewed factual limits.
**Risks:** untrusted payload instructions, leakage, fabricated claims and provider drift.

## Intentionally out of scope

No enterprise OAuth/SSO, multi-instance/distributed storage, HA, Kubernetes, cloud
or database rewrite is required for this controlled release. Public plaintext HTTP,
arbitrary uploads/filesystem endpoints, shell access through the dashboard,
autonomous containment/response execution and silently enabling RF are unsupported.
Do not add classifiers, autoencoders, anomaly models, seed/sample/threshold sweeps,
fabricated labels or broad ATT&CK/reputation claims as maintenance work. More UI
polish is optional after preserving the tested responsive/theme/access behavior.

**Recommended order:** R01 → R02 → R03 → R04, then R05/R06 as operational priorities;
R07 only if operator need justifies it. R08–R10 are separately approved expansions,
not reasons to delay an honestly scoped rules/evidence release or change frozen work.
