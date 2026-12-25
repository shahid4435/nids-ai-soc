# PeelSight current state

## Phase 3 — Core network intrusion detection

Phase 1 closed on 2026-12-24. N01a and N01 are DONE. Independent Tester and
Security Reviewer verdicts apply to the reviewed working tree on
`feature/core-stabilization` at `a7df036`, including uncommitted implementation,
compatibility modules, dashboard assets and tests. Planner used supplied results.
Phase 2 passed independent reassessment on 2026-12-25. N02 and all three corrections are DONE. Publication remains separate.

24 tasks including corrective children. P0 8, P1 14, P2 2. DONE 13, READY 0, BACKLOG 11, BLOCKED 0, IN_PROGRESS 0, REVIEW 0. Counts describe task status only and do not measure software completion.

## Capability snapshot

| Capability | State | Evidence / next check |
|---|---|---|
| Browser authentication separation | PASS | Platform-only sign-ins. Historical writes including direct v1 rejected. Restart and authorized exports passed. |
| Browser auth/access protection | PASS for tested paths | Browser, access and teacher suites passed independently. |
| PCAP FTP detection | PASS on separately supplied FTP control | 30 sessions, 30 attempts, FTP_LOGIN_SESSION_BURST_V1 and FTP_PASS_FAILURE_BURST_V1. |
| Evidence pipeline / isolation | PASS on tested fixtures | Exact timing, malformed PCAP rejection, provenance, privacy and isolation passed. Dashboard JavaScript exercised directly. Chrome rerun unverified. |
| Port-scan | Standalone PASS | N03 synthetic evaluation only. Operational alerting pending. |
| DoS-like detection | Standalone PASS | N04 synthetic packet concentration only. |
| Network integration | NET-01 and NET-02 PASS in source checkout | Experimental packet candidates and coverage only. No confirmed starts or operational conversion. |
| Live capture | Partial | Bounded acquisition exists; no capture run. Continuous monitoring unavailable per project docs. |
| Investigation/reporting | Partial, reported suites pass | A02 reports incident/integration/dashboard suites pass; no product-wide readiness claim. |
| AI/ML | Guarded/research-only | A02 reports safeguards passed; operational PCAP ML remains unvalidated. Training and dataset audits outside Phase 1. |

## Historical A03 security findings and compatibility decisions

The following describes the pre-repair design. Phase 1 supersedes the defect and old test expectations.

- **P0 / architectural policy violation:** with `--web-auth-session`, `BrowserAuth.login` observes results and after successful admin/analyst login seals the journal and starts `auth:<id>` (`ml/peelsight/browser_auth.py:59-81`). `DemoService._process` routes that source to `web_auth_evidence.run`, then generic `IncidentRepository.create` consumes its events (`ml/demo/service.py:330-342`). Five failures within the window become an HTTP `rule_alert` (`ml/peelsight/web_auth_evidence.py:180-197`), and `correlate_web` creates an incident (`ml/peelsight/web_auth_evidence.py:250-279`). The teacher-demo launcher explicitly enables the flag (`ml/peelsight/teacher_demo.py:323-326`).
- The same path reaches auth-specific analysis/timeline/ATT&CK adapters and generic dashboard/review/report/export routes. The existing test and browser smoke expect the alert, incident and T1110.001 candidate. This is prohibited even though the source correctly has zero packets and is labeled server-auth evidence.
- **Preserve:** login verification, session/cookie behavior, CSRF, throttles, role/ownership checks, private bounded auth audit records and credential redaction. Existing FTP capture/rules and packet-linked evidence remain untouched.
- **Compatibility:** keep old web-auth store/correlation/investigation adapters available for validation/recovery of existing ready runs. `DemoService._recover` reloads saved evidence and sidecars; removing the dispatch can refuse startup or invalidate historical reports. Keep records immutable, label them as historical platform-auth audit, and do not admit new auth sources into NIDS. No deletion/migration.
- **Data handling:** auth journal retains usernames, loopback endpoint metadata, timestamps and outcomes but its schema excludes passwords/packets; it is bounded and owner-scoped in the private workspace. Local digests are integrity checks, not external signatures. A03 found no evidence of auth credentials being exported to a provider or printed by the relevant paths reviewed.
- **FTP separation:** FTP uses the `capture:`/`ftp-validation` path and existing `offline-ftp-evidence-v1` rules. Retire only `auth:` NIDS creation. Keep the FTP positive control as a required regression check.

## Blockers and evidence log

- No outstanding Phase 1 acceptance blocker. See the final entry below and [changelog](CHANGELOG.md).
- A02-reported exclusions: browser/CDP smoke, training, dataset compatibility audits, saved-capture replay and live capture. Port-scan/DoS remain unverified.

| Date | Task | Revision/scope | Result |
|---|---|---|---|
| 2026-12-24 | A01 | `a7df036`; existing dirty tree; read-only | Historical repository inventory delivered in chat. |
| 2026-12-24 | Tracker initialization | Existing dirty tree; management files | Roadmap/register/workflow initialized; no source/test changes. |
| 2026-12-24 | A02 | `a7df036`; isolated test workspaces as reported | Tester reports 478 Python + 10 frontend pass; zero final-suite failures; architectural FAIL from login-derived NIDS incident. Not independently rerun by Planner. |
| 2026-12-24 | A03 | `a7df036`; read-only | Security review confirms opt-in/teacher-demo auth-to-NIDS path and legacy-read compatibility dependency. No source/tests changed; no tests run. |
| 2026-12-24 | N01a / N01 | a7df036 plus dirty tree | Tester PASS for login isolation, access controls, synthetic restart, revisions, sidecars, exports, creation guards and FTP 30/30/2. Final acceptance FAIL for legacy presentation and writes. See CHANGELOG.md for commands, count reconciliation and owner write reproduction. |
| 2026-12-24 | N01a / N01 corrective retest | a7df036 plus dirty tree | 2026-12-24 corrective retest, a7df036 plus working tree. Tester PASS (97 Python, 13 frontend, Chrome). Prior UI and service blockers resolved. Security FAIL for direct v1 review write and subsequent restart refusal. Reproduction in CHANGELOG.md. |
| 2026-12-24 | N01a / N01 final | `a7df036` plus reviewed working tree | Tester and Security Reviewer PASS. 146 unique Python + 13 frontend = 159 passed, zero failures, errors or skips. Three rejected mutations, 23 unchanged hashes and mtimes, restart passed, unknown serializer digest rejected. Historical exports, network reviews and reports passed. FTP 30 sessions, 30 attempts, two expected alerts. Earlier Chrome PASS on unchanged dashboard, omitted from final run. |
| 2026-12-25 | N02 | `1595ac0` plus dirty tree `5c64ee86` | Tester and Security Reviewer FAIL. 151 unique Python passes, zero failures, errors or skips. Chrome passed on three synthetic runs. Additional probes found two high-severity defects. See CHANGELOG.md. |
| 2026-12-25 | N02a | `1595ac0` plus exact-time changes | Tester and Security Reviewer PASS for FTP precision. See CHANGELOG.md. |
| 2026-12-25 | N02b | `1595ac0` plus dirty tree `f9c188e2` | Tester and Security Reviewer PASS for standalone PCAP validation. See CHANGELOG.md. |
| 2026-12-25 | N02c | `1595ac0` plus dirty tree `da9033da` | Tester and Security Reviewer PASS for path privacy including both downloads. See CHANGELOG.md. |
| 2026-12-25 | N02 reassessment | `1595ac0` plus inventory `da9033da` | Tester and Security Reviewer PASS. 381 scoped Python passes and three Node authentication passes. See CHANGELOG.md for scope and limitations. |
| 2026-12-25 | N03 | `5f1106b` plus inventory `18f11219` | Independent Tester and Security Reviewer PASS for standalone port scans. See CHANGELOG.md for synthetic errors and upstream checks. |
| 2026-12-25 | NET-01 | `5f1106b` plus inventory `3f212dc3` | Independent Tester and Security Reviewer PASS. All 606 FTP control references resolved. See CHANGELOG.md for scope and limits. |
| 2026-12-25 | N04 | `a95bf7a`, rules `8e45a999` | Tester and Security PASS. Eight held units evaluated, two excluded. See CHANGELOG.md. |
| 2026-12-25 | NET-02 | `a95bf7a` plus source `113d794b81f9`, tests `be60f7190a58` | Tester and Security PASS after correction. 82 tests and 64 security checks. |

Optional improvement outside the register — retain a permanent regression that creates synthetic history with the original serializer source and verifies read-only recovery with the current code.
