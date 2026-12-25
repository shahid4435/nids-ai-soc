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

## 2026-12-25 — N02 pilot failed acceptance

At `1595ac0` on `feature/core-stabilization` with pre-pilot dirty inventory digest prefix `5c64ee86`, independent native Tester `n02tester` and Security Reviewer `n02security` both returned FAIL. Planner reconciled their handoffs without rerunning product tests.

- PASS for 151 unique Python tests with zero failures, errors or skips. Chrome `ml/demo/browser_sources_smoke.mjs` passed with three synthetic runs including stale responses, provenance and scoped reviews. Restart, tampering rejection, duplicate processing checks and platform login isolation passed in the exercised cases. The FTP control produced 30 sessions, 30 attempts and two expected alerts.
- HIGH N02a. Float conversion at `ml/detection/inspect_ftp_pcap.py:152` feeds `ml/pipeline/offline.py:56,108` and `ml/detection/ftp_attempt_rule.py:170`. In a synthetic nanosecond capture with five 530 replies at 15-second intervals, delaying the fifth by 1 ns produced a false alert and incident. A 1000 ns delay correctly produced neither. The coordinator also replayed 25 packets from `ml.pipeline.test_offline.conversation([530]*5)` at 1 ns increments. Times collapsed to one value with zero attempts and alerts, versus five attempts and one alert at 1 µs increments.
- HIGH N02b. On separate disposable copies of a valid PCAP, remove the last byte or append a stray byte. Standalone `offline.run` saved reloadable evidence for both malformed inputs (`ml/pipeline/offline.py:33–61,166–171`). The stricter `capture.inspect_pcap` rejected both.
- LOW N02c. An authorized network run view disclosed the absolute `capture.original_path` recorded at `ml/pipeline/offline.py:149` through `ml/demo/service.py:446–450` and `ml/demo/server.py:290`. Minimize presentation while retaining original provenance.
- N02 moved from READY to BLOCKED. See TASKS.md for corrective scopes. The coordinator stopped for owner review. No repair, publication or subsequent task started.

## 2026-12-25 — N02a accepted

At `1595ac0` plus working changes to FTP detection, offline evidence, schema and incident processing, Tester `atest` (99-boundary) and Security Reviewer `asec` (epoch-edges) independently recorded PASS. Architecture documentation passed review by `adocs`. Planner reconciled persisted verdicts without rerunning tests. See `ml/pipeline/test_exact_time.py` for timing, replay and legacy compatibility cases. Owner authorized N02b then N02c before fresh N02 acceptance. Publication remains pending.

## 2026-12-25 — N02b accepted

At `1595ac0` plus working changes (inventory `f9c188e2`), standalone validation in `ml/pipeline/offline.py` passed independent review. Tester `testb` reported 20 passes and no skips in `ml.pipeline.test_offline`. Removing or adding one byte caused rejection without output. Valid replay retained digests and provenance. Security Reviewer `secb` passed three targeted tests, verified four classic PCAP formats and confirmed rejection of 28 malformed or over-limit variants. Documenter `docb` updated architecture guidance. N02c precedes full N02 reassessment.

## 2026-12-25 — N02c accepted

At `1595ac0` plus working changes (inventory `da9033da`), initial Tester review passed but Security reproduced absolute capture paths in JSON and Markdown downloads. After one correction, all four `ml.demo.test_demo.HTTPTests` passed. Independent Tester `retestc` and Security Reviewer `resecc` confirmed path removal from network views and both downloads, source report identity, unchanged private evidence hashes and denial for another analyst. Documenter `docc` updated architecture guidance. Full N02 reassessment remains pending.


## 2026-12-25 — N02 reassessment passed

On `feature/core-stabilization` at `1595ac0` plus working changes (inventory `da9033da`), independent Tester `ntest` and Security Reviewer `nsec` passed 84 and 37 overlapping tests respectively. The FTP control produced 30 sessions, 30 attempts and both expected alerts. The 1 ns and 1 µs fixtures each produced five attempts and one alert. Inclusive timing boundaries, malformed input rejection, evidence references, provenance, recovery, run isolation and path privacy passed. Six failed platform logins and one success stayed audit-only.

The parent recorded 369 scoped Python passes including loopback HTTP. One standalone FTP suite import failed initially. Running `PYTHONPATH=ml/detection:. ./venv/bin/python -B -m unittest ml.detection.test_ftp_attempt_rule` resolved the import and passed 12 tests, bringing the scoped total to 381 with no skips. Three Node authentication tests passed. Direct dashboard JavaScript checks across three synthetic runs and four views passed evidence hash, scoped report link and stale selection checks. A Chrome rerun was declined and remains UNVERIFIED. The earlier pilot browser result applies only to that pilot. Architecture guidance was updated. Publication verification remains separate.

## 2026-12-25 — N03 standalone review authorized

N02 is complete. At `5f1106b` the prior N03 report lacks a local input checkpoint. Recheck with `./venv/bin/python -B -m unittest ml.detection.network_rules.tests.test_port_scan` and focused synthetic boundary and evaluation checks. Security review must identify where retained packet existence and timestamp alignment require upstream validation. Operational PCAP integration remains pending.

## 2026-12-25 — N03 standalone acceptance and integration plan

On `5f1106b` with inventory `18f11219` and unchanged rules tree `8e45a999`,
Tester `test03` passed all 14 dedicated tests and 54 synthetic boundary cases.
TCP SYN and UDP each used thresholds 3, 4 and 5, distinct port counts one below,
at and one above each threshold, and spans of 999, 1000 and 1001 ns in a 1000 ns
window. All 24 expected crossings and 30 negatives matched.

All six N03 `evaluation.measure` configurations reproduced the saved summaries.
The held four-port, one-second setting gave three true positives, three true
negatives, one false positive (authorized activity) and one false negative
(interrupted scan). Precision and recall were each 75% on eight evaluated
synthetic units. Missing ordinals and ICMP excluded two further units.

Security Reviewer `sec03` passed 29 synthetic probes. The standalone rule can
accept ordinal 999 in a two-packet example, 1999 ns at 1000 ns resolution or
extra opaque context. The provider must verify every reference, packet fact
and exact timestamp against retained evidence in the authorized run.
Documenter `doc03` recorded the boundary in the architecture guide.
Registered NET-01 through NET-06. Only the shared adapter is ready to implement.
Operational alerting, production thresholds and real-world accuracy remain unverified.

## 2026-12-25 — NET-01 retained PCAP adapter accepted

At `5f1106b` plus inventory `3f212dc3`, independent reviewers checked the same
`ml/pipeline/` files. SHA-256 prefixes were `2d79d684` for `network_observations.py`,
`378e3b0a` for `test_network_observations.py` and `13ca90f3` for `offline.py`.

```sh
./venv/bin/python -B -m unittest ml.pipeline.test_network_observations ml.pipeline.test_offline ml.pipeline.test_exact_time ml.peelsight.test_capture
```

Tester `nettest` passed 68 unique tests with zero failures or skips in these
four modules. An extra module in the initial command, `ml.incidents.test_exact_time`,
does not exist and caused one loader error outside this scope. The FTP control
retained 30 sessions, 30 attempts and both expected alerts. All 606 references
matched timestamps and flags. Twelve synthetic IPv6 TCP/UDP crossings matched
the packet rules. Connection rate reported insufficient evidence for TCP and
unsupported input for UDP. No connection starts were inferred.

Security Reviewer `netsec` passed 57 synthetic probes covering provenance,
isolation, authentication exclusion, malformed evidence and resource limits.
Documenter `netdoc` recorded the authorized caller and workspace lock requirements
in [architecture](documentation/project_knowledge/architecture.md). Acceptance
covers a source checkout. The wheel omits `ml.detection.network_rules`.
Operational integration and publication remain separate.

## 2026-12-25 — N04 standalone verification

Independent Tester and Security Reviewer PASS at `a95bf7a` with rules tree
`8e45a999` and local inventory `3fc74d7e`. No standalone edits.
`./venv/bin/python -B -m unittest ml.detection.network_rules.tests.test_dos_like`
passed 12 tests without errors or skips. DS-001 through DS-010 matched expected
candidate counts 0,1,0,1,1,1,0,1,0,0. The benign backup crossed.
Synthetic TCP and UDP probes covered 7–9 packets at one second ±1 ns,
disorder, grouped first crossing, reset, aliases and capture isolation.
NET-01 replay yielded 0/1/2 candidates at 999/1000/1001 ns as expected.
Security passed 45 standalone checks and rejected 15 invalid provider inputs.
Provider checks remain essential for opaque references, ordinals and time.
A direct Python call with a 4,301-digit window raised ValueError while
formatting a crossing on Python 3.14.7. This low-risk configuration limitation
remains for the rule owner. Bound settings before invocation.

All six N04 `evaluation.measure` config and summary pairs matched
[evaluation_summary.json](ml/detection/network_rules/evaluation_summary.json).
In TP/TN/FP/FN order the exploration runs at 7, 8 and 9 packets in one second
returned 2/3/1/2, 1/3/1/3 and 1/3/1/3. Eight packets in half a second and
two seconds returned 1/3/1/3 and 2/3/1/2. No exploration exclusions.
Held at eight in one second matched 2/2/2/2. False positives were authorized
and mixed-normal. Misses were interrupted and spread. Missing ordinals (gap)
and ICMP (outside) excluded two of ten. Intent and disruption remain unknown.

## 2026-12-25 — NET-02 experimental execution

[Source](ml/pipeline/network_detection.py) and [regressions](ml/pipeline/test_network_detection.py)
reviewed at `a95bf7a` plus SHA-256 prefixes `113d794b81f9` and `be60f7190a58`.
See [architecture](documentation/project_knowledge/architecture.md) for
configuration, single-batch execution and coverage. No changes to standalone
rules, application startup, retained formats or operational alert generation.

Initial Security PASS and Tester FAIL despite 80 passing tests. Injected faulty
rule output could use two packet ordinals with the same port or host to claim
diversity. The original evaluators produced correct results. One correction
checks represented values, reference order and first-crossing counts.
Both independent reviewers confirmed rejection with zero candidates.

```sh
./venv/bin/python -B -m unittest ml.pipeline.test_network_detection ml.pipeline.test_network_observations ml.pipeline.test_offline ml.pipeline.test_exact_time ml.peelsight.test_capture
```

Final Tester PASS, 82 tests including 14 new tests, zero failures, errors or
skips. Four synthetic IPv6 SYNs with a two-nanosecond inclusive window and
minimum two yielded the expected N03 (2,3), HOST_SWEEP (3,4) and N04 (1,2)
ordinal pairs. All six references resolved. CONNECTION_RATE reported
insufficient evidence. The separate FTP control retained 30 sessions, 30
attempts, FTP_PASS_FAILURE_BURST_V1 and FTP_LOGIN_SESSION_BURST_V1.
Seven saved scenarios passed. Security PASS on 64 synthetic checks including
login exclusion, workspace isolation, resource bounds and failure redaction.
No broad regression, live monitoring, wheel packaging or production calibration.
