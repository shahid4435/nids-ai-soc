# Execution policy

## Select the least costly sufficient mode

Classify actual impact before work and on scope changes. The strictest applicable mode wins. Existing approvals, role ownership, independent reviews and publication gates always take precedence. If a required reviewer is unavailable, stop before acceptance.

| Mode | Scope | Execution |
|---|---|---|
| ECONOMY | Low-risk read-only inspection, documentation, configuration or minor isolated fixes without mandatory independent review | One agent, no delegation. Inspect affected sections and run only requested affected checks. |
| STANDARD | Bounded medium-complexity work or a required independent Tester | One Builder and one independent reviewer when required. Serialize writes and run targeted regression. |
| STRICT | Orchestration controls, authentication, permissions, security, ingestion, evidence integrity, privacy, detection semantics, shared interfaces or architecture, live capture, sensitive operations, AI/ML, external flows, milestone acceptance or uncertain impact | Explicit supervised workflow. Independent Tester and Security Reviewer, plus ML Reviewer where applicable. At most two concurrent workers. A writer runs alone. |

ECONOMY and STANDARD use explicit assignments. For registered execution use the individual route in README.md. Keep STRICT for any conflicting or unclear requirement. Neither grants automatic task selection, delegation, tests or takeover. Respect existing claims and stops. If impact increases, checkpoint and escalate before continuing. Never use a cheaper mode to resume a supervised claim or avoid a required check.

## Worker brief

AGENTS.md governs every role. Use supplied current instructions and excerpts once.
Read missing applicable instructions, your role guide and relevant register and
state sections before acting. Resolve uncertainty from the source. Stop on drift.
No nested delegation, publication or work outside assigned scope.

Supply task ID and objective, role, paths and dependencies, acceptance criteria,
restrictions and limits, applicable verified evidence, frozen snapshot and
expected output per HANDOFF_TEMPLATE.md. Include the checkpoint ID and attempt
in the snapshot. Inspect additional files only to resolve a relevant question.
The parent retains shared metadata and records only changes in subsequent handoffs.

## Conserve work in every mode

- Read only the relevant task, instructions, changes and dependencies. Revisit unchanged material only for a specific gap. Give each worker a distinct question, exact scope, constraints and a sanitized checkpoint reference. Summarize successful commands with counts and exclusions. Include detail for failures or material findings.
- Reuse verified results only when revision, relevant dirty contents, dependencies, fixtures, configuration and acceptance requirements still match. Unknown or changed inputs invalidate affected results. A path inventory alone cannot prove equivalence. Recheck affected behavior and all required independent reviews after correction.
- Focus checks during implementation. Run mandatory regression at acceptance and publication boundaries. Avoid duplicating a pass on identical verified inputs unless an independent check, isolated snapshot or other gate requires it. Checkpoint before costly phases. Stop unsuccessful repetition without new evidence. The three-correction limit applies across modes and interruptions.
- In the existing handoff record mode, agents activated, elapsed time, correction count, suites and outcomes, reused evidence, remaining time and available token or credit usage and balance. Use `UNKNOWN` for unavailable measurements. Never infer credits from time or tokens, inspect credentials or query private account endpoints. Enforce scope, worker and time limits even without telemetry.

## Supervised authority

Within an explicitly started session, authorize dependency-aware selection inside the delegated set, native delegation, scoped edits, focused automatic tests, defect repair, independent security and applicable ML review, documentation and Planner reconciliation. No background work. One parent, two workers maximum, one task, one hour including setup. ₹0 extra spend. No paid fallback, account-limit bypass, dependency installs, destructive rollback, architecture changes, staging, commits, pushes, merges or deployment. Stop for owner approval on critical decisions, sensitive operations or new data flows. Respect sandbox and owner restrictions even when a task is READY.

## Failure routing

Freeze the checkout before checks. Reproduce failures safely and use a stable sanitized cause ID across attempts, independent of timestamps and worker IDs. For a scoped READY Builder task only, collect outstanding checks and confirm a reproducible in-scope defect before correction. Count every corrective dispatch, including interrupted ones. Re-run all independent checks on the new revision. Escalate repeated failure without progress immediately or after three corrections. A failed audit stops for Planner to scope an eligible child. Never start it implicitly. Unresolved failures stay blocked for owner adjudication, with no automatic unlock.

Stop immediately for missing permissions, dependencies, time, conflicting work, unexpected edits, sensitive information, architecture decisions, exhausted usage or cancellation. Preserve all modifications. No stale claim expiry or automatic takeover. After interruption verify old workers have stopped, reconcile baseline and partial output, and obtain explicit owner confirmation before resuming. Reuse a pass only if its inputs still match. If previous evidence became stale, halt for replanning. A new supervised session has a fresh time budget, never a fresh retry allowance for unfinished work.
