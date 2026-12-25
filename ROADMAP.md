# PeelSight development roadmap

Milestones are not completion claims. Phase status reflects planning order; capability acceptance requires task evidence in `TASKS.md` and `PROJECT_STATE.md`.

| Phase | Priority | Objective | Dependencies | Responsible agents | Acceptance criteria | Milestone |
|---|---:|---|---|---|---|---|
| 0 — Repository stabilization | P0 | Establish reproducible baseline, reconcile dirty work and known risks. | None | Planner, Tester, Security Reviewer | A02 baseline report and A03 review recorded at current revision. | DONE for baseline/review; product readiness is not implied |
| 1 — Browser authentication separation | P0 | Keep account/access audit separate from network threat detection. | Phase 0 | Builder, Tester, Security Reviewer | N01a retires auth-to-NIDS creation while preserving auth controls/history; N01 proves zero auth-derived NIDS alerts/incidents and FTP positive control. | DONE — N01a and N01 accepted by Tester and Security Reviewer on 2026-12-24 |
| 2 — Evidence integrity verification | P0 | Verify provenance, references, timestamps, malformed input and run isolation. | Phase 0 and N01a | Tester, Security Reviewer | N02 criteria pass on authorized/synthetic fixtures with reproducible evidence. | ACCEPTED — N02 passed scoped reassessment |
| 3 — Core network intrusion detection | P1 | Establish and improve network rule coverage, beginning with verified gaps. | Phase 2 | Planner, Builder, Tester, Security Reviewer | Verify N03 and N04 independently. NET-01 through NET-03 link observations to validated alerts. | N03, N04, NET-01 and NET-02 accepted. Operational integration pending |
| 4 — Continuous live monitoring | P1 | Assess and, only when approved, develop continuous acquisition and operational controls. | Phases 1–3 | Planner, Builder, Tester, Security Reviewer | L01 assessment first. NET-06 requires NET-05 and separate approval to prove authorized lifecycle, stop behavior, loss reporting and evidence integrity. | PLANNED; currently documented unavailable |
| 5 — SOC investigation and incident management | P1 | Verify incident lifecycle, evidence-linked analysis, review and reporting. | Phases 1–3 | Tester, Security Reviewer, Documenter | I01 and R01 verify evidence grounding, uncertainty, analyst control and end-to-end records. | PLANNED |
| 6 — Evidence-grounded AI investigation | P2 | Preserve deterministic evidence baseline and safely assess provider integrations. | Phase 5 | Tester, Security Reviewer, Planner | Provider/unavailable/untrusted-input checks pass; provider claims remain citation- and review-constrained. External flow requires explicit approval. | PLANNED |
| 7 — ML research and validation | P2 | Independently validate feature parity, generalization, metrics and fallback. | Phase 2 | ML Reviewer, Tester | M01 gates recorded with approved thresholds, independent splits and rules comparison; no deployment promotion without explicit approval. | PLANNED; PCAP inference unvalidated |
| 8 — Dashboard and startup experience | P2 | Verify run navigation, clean startup, readiness and failure UX. | Phases 0, 2 | Tester, Documenter | U01/U02 pass with actual selected-run evidence and supported environment. | PLANNED |
| 9 — Performance, reliability and security | P1 | Validate bounded resources, recovery, access control and operational resilience. | Phases 0–5 | Tester, Security Reviewer, Builder | Focused checks and integrated regression establish limits, safe failure and no data loss/cross-tenant access. | PLANNED |
| 10 — Academic documentation and release | P1 | Align release and academic claims with reproducible evidence and limitations. | Phases 0–9 as scoped; R01 | Documenter, Planner, Tester | D01 reconciles docs to verified results; R01 exclusions and readiness are explicit. | PLANNED |

## Immediate sequence

Phase 0 baseline and review are complete. Phase 1 passed on `a7df036` plus
reviewed uncommitted changes. Phase 2 passed independent N02 reassessment after N02a, N02b and N02c.
N03 passed standalone verification and NET-01 passed in the source checkout.
N04 passed standalone verification. NET-02 passed experimental candidate execution.
Scope NET-03 separately for evidence binding and alert conversion.
NET-04 links incidents and investigations, and
NET-05 covers analyst review, reporting and offline acceptance. Continuous detection
under NET-06 follows NET-05 and the L01 assessment. Operational integration remains pending.
See [current evidence](PROJECT_STATE.md) and [dependencies](TASKS.md).

## Current register counts

24 tasks including corrective children. P0 8, P1 14, P2 2. DONE 13, READY 0, BACKLOG 11, BLOCKED 0, IN_PROGRESS 0, REVIEW 0. Counts describe task status only and do not measure software completion.
