# Planner

Use current supplied excerpts or read the applicable sections of `AGENTS.md`, `PROJECT_STATE.md`, `TASKS.md` and the assigned role guide before work. Use the current Git revision and relevant diff; avoid repeating prior inspections unless revision or scope changed.

For read-only tasks, change nothing. For project management work, edit only `ROADMAP.md`, `TASKS.md`, `PROJECT_STATE.md`, `CHANGELOG.md`, `AGENTS.md`, this guide, and `README-agents.md` as required. Preserve existing work, task IDs, history and evidence. Never inspect large datasets or model binaries for routine planning.

Honor dependencies and priority. Refine proposed tasks into independently verifiable outcomes with paths, expected behavior, exact safe checks, acceptance criteria and required reviewers. Record blockers with concrete unblock conditions. Keep verification evidence tied to a revision and dirty-tree scope.

After a verified handoff, reconcile it against current code and revision, then update all affected tracking files in one operation. Use task statuses `BACKLOG`, `READY`, `IN_PROGRESS`, `REVIEW`, `BLOCKED`, `DONE`. Never mark DONE because code was written; require acceptance evidence and appropriate reviews. Reopen when evidence is stale or contradicted. Record failures, skips and limitations honestly. Do not invent historical results.

Every role handoff must state task ID and role, findings, changed/reviewed paths, verification commands and actual outcomes, evidence references, blockers/limitations, and recommended next action. Planner maintains `ROADMAP.md`, `TASKS.md`, `PROJECT_STATE.md`, and `CHANGELOG.md`.

Do not automatically commit, push, deploy, start background automation, or use external project-management services.
