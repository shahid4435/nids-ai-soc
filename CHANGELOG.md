# Verified project changes

Chronological entries record project-management changes and verified outcomes only. Do not backfill implementation history without evidence.

## 2026-12-24 — Tracker initialization

- **Task / agent:** project continuity setup / Planner.
- **Summary:** Added phased `ROADMAP.md`; normalized task statuses and acceptance/evidence fields in `TASKS.md`; established a concise historical-vs-current snapshot in `PROJECT_STATE.md`; aligned `AGENTS.md`, `agents/planner.md`, and `README-agents.md` on workflow and ownership.
- **Verification:** management consistency check pending; no application tests or regression tests run.
- **Limitations:** At initialization A02 was pending; subsequent handoff reconciliation is recorded below. Historical A01 findings remain historical context.

## 2026-12-24 — A02 handoff reconciled; A03 opened

- **Task / agent:** A02 reconciliation / Planner; A03 / Security Reviewer.
- **Summary:** Recorded the A02 Tester-reported 478 Python and 10 frontend passes as reported evidence, marked baseline collection DONE while retaining overall architectural FAIL, recorded the auth-to-NIDS defect under N01, added scoped child repair N01a, and gated N01/N02 behind A03.
- **Verification:** No tests re-executed. Current tree inspected at `a7df036`; A02 evidence was supplied in the Tester handoff.
- **Limitations:** Counts/outcomes are handoff-reported, not independently reproduced. N01a is READY for a scoped implementation assignment; N01 remains blocked pending repair.

## 2026-12-24 — A03 security review completed

- **Task / agent:** A03 / Security Reviewer; reconciliation / Planner.
- **Summary:** Confirmed the opt-in `--web-auth-session` and teacher-demo path sends browser authentication outcomes through a rule alert, incident, ATT&CK candidate and report pipeline. Traced legacy store/correlation/adapters needed for startup and historical report recovery. Scoped N01a to stop new auth-derived NIDS creation while preserving authentication controls, private audit records, existing read compatibility and FTP detection.
- **Verification:** Read-only review at `a7df036`; no tests run and no application files changed. A02 suite counts remain handoff-reported.
- **Limitations:** N01a is not implemented. Historical auth-derived runs may still display their original immutable alert/report and require explicit legacy labeling; no existing records were inspected or modified.

## 2026-12-24 — N01a and N01 acceptance review

Reviewed a7df036 plus existing service, dashboard, repository, browser auth, adapter and test changes including ml/peelsight/test_auth_recovery.py. N01a READY for Builder rework. N01 BLOCKED on N01a and security acceptance. N02 BACKLOG, Tester, unstarted.

- Independent PASS using ./venv/bin/python -m unittest with ml.peelsight.test_auth_recovery ml.peelsight.test_web_auth_evidence ml.peelsight.test_recovery ml.pipeline.test_offline (42), then ml.peelsight.test_browser_auth ml.peelsight.test_teacher_demo ml.peelsight.test_access (54 with localhost). Detection discovery via ./venv/bin/python -m unittest discover -s ml/detection passed 12. No focused skips. node --test ml/demo/test_theme.mjs passed 10 theme checks, without browser navigation coverage.
- Synthetic restart preserved hashes and mtimes, revision 1, validated sidecars, report audit and both exports. New auth starts and incident creation rejected. Bundled FTP produced 30 sessions, 30 attempts and one each FTP_LOGIN_SESSION_BURST_V1 and FTP_PASS_FAILURE_BURST_V1.
- Builder reported 735 passes. Prior 724 included one failed ftp_attempt_rule import placeholder. Independent loader inventory confirmed 723 distinct other IDs plus 12 disjoint detection IDs. No skips reported in prior summary. Only 108 Python checks rerun here. Exclude ml/training/test_ddos_generalization.py from future discovery because importing it during counting read CSVs and fit a model in memory. It contributed no unittest cases.
- Security FAIL (high). In a disposable seed_history workspace after restart, Principal('operator','analyst') with review_inputs and matching reviewer cleared report navigation via review and obtained a different report ID via report (ml/demo/service.py:459–505, ml/demo/server.py:303–307). No authorization bypass or raw evidence mutation observed. Recovery fixture directly serializes revision zero in tests only. Keep production guards and move fixture report seeding to test serialization when writes are restricted.
- Presentation FAIL (medium). DemoService.catalog exposes sealed sign-ins as available (service.py:212–222). static/app.js:105,309,312 enables selection and defaults to newest run without explicit historical audit labeling. Source review and catalog probe only. Exclude sealed journals from selectable sources, label historical platform audit explicitly and prevent automatic operational selection. Reject historical review/report writes before mutation, retain verified reads and exports, and add owner/API and dashboard regressions.

## 2026-12-24 — N01a / N01 independent corrective retest

2026-12-24 corrective retest, a7df036 plus working tree. Tester PASS (97 Python, 13 frontend, Chrome). Prior UI and service blockers resolved. Security FAIL for direct v1 review write and subsequent restart refusal.

- PASS with `./venv/bin/python -m unittest ml.peelsight.test_auth_recovery ml.peelsight.test_web_auth_evidence ml.peelsight.test_recovery ml.pipeline.test_offline ml.peelsight.test_browser_auth ml.peelsight.test_access ml.peelsight.test_teacher_demo` and `node --test ml/demo/test_auth_history.mjs ml/demo/test_theme.mjs`. No skips. The Builder's 269 Python passes were not rerun in full.
- PASS in isolated headless Chrome via CDP using the login sequence from ml/demo/browser_web_auth_smoke.mjs with in-memory assertions. Six failures then success left the audit-only overview unselected. No auth capture choices, explicit historical label, no operational metrics or write buttons, two export links, FTP opened successfully. Mixed default ordering checked in Node.
- PASS for ownership, direct HTTP rejection, preserved evidence hashes and mtimes, revisions, sidecars, both exports, network review/report and FTP 30 sessions, 30 attempts, FTP_LOGIN_SESSION_BURST_V1 and FTP_PASS_FAILURE_BURST_V1. The preserved review file matches the HEAD serializer blob be084df969f46ae1ceb7e339013dae023d36074a.
- FAIL reproduced twice in disposable workspaces. Run ml.peelsight.test_auth_recovery.seed_history, close and reopen DemoService, load IncidentRepository and review_target for the saved incident. Submit needs_more_evidence with reviewer operator, synthetic rationale, current target digest and mapping ID. Public AnalystWorkflow.submit rejects it. ml.incidents.analyst_review.v1.AnalystWorkflow(repo).submit accepts identical inputs (_analyst_review_v1.py:135–148), increasing persisted reviews from one to two. Next startup refuses the missing response-recommendations sidecar. This requires direct Python access with workspace write permission. No exposed HTTP path found. The recovery check correctly fails closed.
- N01a remains READY for Builder. Prevent direct legacy review submission/publication on auth history while preserving source-bound validation. Test unchanged files and successful restart after rejection. N01 stays BLOCKED pending independent acceptance. N02 remains BACKLOG. No application or test changes.

## 2026-12-24 — Phase 1 accepted and Phase 2 opened

Independent Tester and Security Reviewer both issued PASS for N01a and N01 on
`feature/core-stabilization` at `a7df036` including reviewed uncommitted changes.
This supersedes the earlier presentation, write and restart failures.

- Final scoped regression passed 146 unique Python and 13 frontend tests, 159 total with zero failures, errors or skips. Earlier Chrome automation passed on the unchanged dashboard and was not repeated. Exact final suite commands were absent from the handoff. Documenter and Planner did not rerun application tests.
- Browser authentication remained platform-only. Three historical mutations were rejected. All 23 files retained identical hashes and modification times. Restart succeeded and an unknown serializer digest was rejected. Authorized historical exports and legitimate network reviews and reports worked.
- FTP produced 30 sessions, 30 attempts and one alert each for `FTP_LOGIN_SESSION_BURST_V1` and `FTP_PASS_FAILURE_BURST_V1`.
- Documenter corrected architecture, access and demo guidance. Planner closed N01a and N01, opened Phase 2 with N02 READY for Tester (unstarted), and documented branch ownership and publication gates. A permanent original-source compatibility regression remains optional. Publication is pending.
