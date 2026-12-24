# PeelSight | Codex workflow

Six role guides support manual work in VS Code; there is no delegation, background automation or external project-management service. The Planner owns `ROADMAP.md`, `TASKS.md`, `PROJECT_STATE.md` and `CHANGELOG.md`.

## Start an assignment

1. Read `AGENTS.md`, `PROJECT_STATE.md`, the relevant `TASKS.md` row, and the selected `agents/<role>.md` guide.
2. Check task status, priority and dependencies. Only work on READY/assigned scope; Planner resolves a proposed/backlog task first.
3. Inspect `git status --short --branch` and relevant diff. Preserve all existing work and identify sensitive path categories without exposing values.
4. Reuse prior evidence only when the revision and dirty scope still match. Inspect only relevant entry points, callers, schemas and tests. Do not scan large datasets/models or execute tests unless requested by the task.

## Immediate queue

| Task | Agent | Status | Handoff |
|---|---|---|---|
| A01 | Planner | DONE (historical report) | A01 report is historical context at `a7df036`, not current verification. |
| A02 / A03 | Tester / Security Reviewer | DONE | Historical baseline and security review. |
| N01a / N01 | Builder / Tester | DONE | Phase 1 accepted by Tester and Security Reviewer. |
| N02 | Tester | READY | Unstarted. Verify PCAP evidence and run isolation with Security Reviewer signoff. |

Full priorities and dependencies live in `TASKS.md`; phase objectives live in `ROADMAP.md`.

## Role prompts

Replace `ID` with an assigned task and include the prior sanitized handoff if useful.

- **Planner:** follow `agents/planner.md`; reconcile current evidence and maintain all four tracking files together.
- **Builder:** follow `agents/builder.md`; implement only the scoped ready child task, run requested checks and hand off results.
- **Tester:** follow `agents/tester.md`; independently verify acceptance, report expected vs actual and never repair code.
- **Security Reviewer:** follow `agents/security-reviewer.md`; trace changed inputs across trust boundaries and report severity/evidence.
- **ML Reviewer:** follow `agents/ml-reviewer.md`; assess research/deployment gates and keep ML research-only absent evidence and approval.
- **Documenter:** follow `agents/docs.md`; reconcile only documentation affected by verified outcomes.

## Handoff format

Every handoff states: **Task ID and role; findings; changed/reviewed paths; verification commands with actual outcomes; evidence references; blockers and limitations; recommended next action/agent.** Use PASS, FAIL, BLOCKED or UNVERIFIED. Do not claim tests ran when they did not.

## Close the loop

Tester verifies existing behavior first. For a confirmed gap, Planner defines a child task and acceptance before Builder work. Add Security Reviewer for authentication, ingestion, evidence, permissions, AI or external flows; add ML Reviewer for model/features/evaluation. After implementation, Tester and required reviewers report independently. Documenter updates claims from results; Planner reconciles the current revision and reopens stale claims. Never automatically stage, commit, push or deploy.

## Team development and publication

Repository owner **shahid4435** reviews teammate contributions before integration.
Detection contributor **SaquibAzamKhan** owns standalone development under
`ml/detection/network_rules/`. Coordinate before changing teammate-owned
modules or shared interfaces.

| Branch | Purpose |
|---|---|
| `main` | Stable releases |
| `develop` | Shared integration |
| `feature/core-stabilization` | Core development |
| `feature/network-detection` | Detection development |

Every verified milestone follows these steps. Track acceptance separately from publication.
Stop at any step that lacks required authorization.

1. Record implementation acceptance and required independent reviews.
2. Run relevant regression tests and record scope and exclusions.
3. Update technical documentation.
4. Reconcile project trackers with the reviewed revision.
5. Review the Git diff, untracked dependencies and sensitive files.
6. With explicit user authorization for staging, committing and pushing, publish only the scoped changes to the designated feature branch.
7. Verify the remote branch and commit ID against the intended local commit.
8. With authorization, open a pull request into `develop`.
9. Review integration behavior and conflicts before merging. Require project-owner review for teammate contributions.

Never automatically merge pull requests or force-push. Obtain explicit approval before merging.
