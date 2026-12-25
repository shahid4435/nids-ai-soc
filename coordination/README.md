# Supervised coordination

Choose scope under the [execution policy](POLICY.md). Optionally run
`python3 -B tools/coordination/control.py mode docs tester` for a read-only
recommendation. Supply all applicable tags. Only `inspect`, `docs`, `config` and `minor`
qualify for ECONOMY. Adding `scoped` or `tester` raises the minimum to STANDARD.
Any other tag (for example `privacy`) or no tags yields STRICT.

The helper classifies declarations only. It cannot infer actual risk or grant
authority. People remain responsible for risk declarations, input identity, test scope and usage reporting. Every supervised `start` is STRICT, including the
legacy `standard` review profile and checkpoints without `execution_mode`.
The ledger enforces review order, assignment limits, retries and stop state.
It checks the register digest at dispatch and PASS submission except for
final Planner reconciliation. On drift, report UNVERIFIED and reconcile.

Routine CLI JSON omits history, path lists and evidence IDs. For the full legacy
response place `--full` immediately after the command, e.g. `status --full`.
Keep it local. Python `run()` still returns the ledger for ledger operations.
Use compact status first. Check pending roles against active and unfinished roles.
Legacy checkpoints may lack review summaries. Inspect history on a specific gap.

## Individual assignments

Start prompt — “Handle only ID within the approved paths. Apply coordination/POLICY.md,
use the least costly eligible route, run the requested checks and stop on expansion.”

For an explicitly authorized READY task, Planner may append exactly one marker
to the acceptance cell after checking actual impact. Omit it for critical,
ambiguous or milestone work. Existing unmarked tasks require STRICT for ledger
execution. Never edit a marker to reduce a required review.

- Tester read-only inspection uses `[individual:inspect:-]`.
- Documenter uses `[individual:docs:README.md]`.
- Builder uses `[individual:minor:ml/example.py]` or `config` for low risk,
  `scoped` for STANDARD, or `tester` for STANDARD with mandatory independent
  Tester. List exact existing-role-permitted paths separated by commas without spaces.

Run `python3 -B tools/coordination/control.py individual HEAD_SHA STATUS_SHA ID TAG ...`
with baseline hashes as below and all applicable tags. The marker sets a minimum.
Unknown or critical risk requires separate supervised authorization. Conflicting
scope, new paths or higher risk require stopping before further work. Use
`escalate SESSION` for an active individual claim and reconcile under owner review.
For interrupted individual writers after escalation, use `account SESSION ROLE ALIAS UNVERIFIED CAUSE owner-confirmed`
only after termination and owner confirmation. Never carry a partial PASS forward.

Use the same status, dispatch and result commands as below. The assigned agent
records its own role without spawning a worker. Only a required independent
Tester receives a separate assignment. One writer, no automatic extra stages.
On failure stop for owner review. Completion grants no publication or tracker
authority. Consolidate affected documentation and Planner reconciliation after
acceptance, leaving unchanged files alone.

## Verification evidence

For a fully passed check append one quoted JSON object to `result` after the
opaque evidence ID. Include positive integer `passed`, integer `skipped` equal
to zero and one lowercase SHA-256 hex digest for each of these keys.

- `snapshot` identifies revision and actual scoped contents including dirty and new files.
- `source`, `dependencies`, `tests`, `fixtures`, `configuration` and `environment`
  identify tested inputs, package versions, interpreter and relevant platform.
- `scope`, `criteria` and `command` cover the check, gate, required outcomes and invocation.

Hash sorted, unambiguous manifests of logical names and content hashes locally.
Use verified fixture identities. Hash an explicit empty list only for a known
empty category. Never substitute an unknown input or a path inventory. Keep
only a sanitized command in the handoff. Report incomplete checks as UNVERIFIED.

Recompute inputs before `match SESSION ROLE EVIDENCE_ID JSON`. A true comparison
only supports reusing that same completed check within the current claim.
It never advances a stage, authenticates inputs or replaces independent review.
The parent checks provenance, identity, exclusions and actual equivalence. Rerun
affected checks on uncertainty, register drift or correction. Keep publication
verification isolated. Reuse its prior pass only for the identical proposed
tree, environment, fixtures, command and criteria under the same publication gate.

## Start a STRICT assignment

Start in the repository root by telling Codex “Activate agents/orchestrator.md for one supervised session. Select only from [authorized IDs]. Respect coordination/POLICY.md and my exclusions.” No daemon. The parent reads OWNERSHIP.md and follows these steps using Python 3.11+ on macOS. Never source handoff content as shell commands.

1. Inspect status including staged and untracked files. Save sanitized path categories and branch in SESSION_HANDOVER.md. For a reproducible dirty inventory fingerprint use `git status --porcelain=v1 -uall | shasum -a 256` (first field). This identifies names and status only. Compare content separately before reuse.
2. Run `python3 -B tools/coordination/control.py start HEAD_SHA STATUS_SHA standard ID1 ID2` replacing placeholders with full hashes and one or more authorized IDs. Use ml instead of standard for any ML impact. Lowest priority number wins, then lexical ID. READY and all dependencies DONE are mandatory. Planner and documentation-only assignments outside this flow remain manual. Check returned status, task, session, pending roles and deadline. Use the earlier parent timer.
3. Before each action run `python3 -B tools/coordination/control.py status`. Dispatch with `python3 -B tools/coordination/control.py dispatch SESSION ROLE UNIQUE_ALIAS [EXACT_PATH ...]`. Only spawn if running and that assignment is active. Use native workers with the corresponding role guide. Local TOML profiles are optional hints, their activation depends on the client. No role-specific sandbox assumed. plan is a read-only Planner, then builder for Builder tasks, then tester and security plus ml when applicable, docs, planner. For a no-edit documentation or reconciliation check declare the exact permitted file and return no changes.
4. Collect HANDOFF_TEMPLATE.md fields. Record `python3 -B tools/coordination/control.py result SESSION ROLE UNIQUE_ALIAS VERDICT EVIDENCE_ID`. Use short opaque IDs only. For pending confirm after independent reproduction use `python3 -B tools/coordination/control.py confirm SESSION FAILURE_ID`. Follow POLICY.md. Verify returned state even on exit zero. A complete ledger marks the workflow checkpoint only. Product DONE requires Planner evidence.
5. After each milestone or interruption refresh SESSION_HANDOVER.md. State lives in ignored .peelsight-coordination/state.json with atomic replacement under a directory lock. No network, shell, Git or agent operations inside the helper. It checks declarations and transitions, not Git truth, approval identity, worker behavior, wall-clock termination or evidence authenticity.

## Stop and resume

Run `python3 -B tools/coordination/control.py stop` in the same checkout and tell the parent to stop. Interrupt only assigned workers with native cancellation, verify termination and record unfinished work. If the parent is unavailable use the client stop control. Cooperative only, an already dispatched action can continue. The deadline is checked on calls. No watchdog.

Paste RESUME_PROMPT.md into a new authorized session. Inspect status. For an abandoned running claim first stop and reconcile. Only after owner confirmation use `python3 -B tools/coordination/control.py resume OLD_SESSION owner-confirmed` for an interrupted task or `python3 -B tools/coordination/control.py unlock owner-confirmed` for an idle pause. Never resume blocked reviews via a new claim. Owner review and a separately approved recovery plan are required. Another machine needs a shared authorized revision, sanitized handover and explicit ownership transfer. Missing local state cannot be reconstructed by guessing.

Run only synthetic ledger checks with `python3 -B tools/coordination/test_control.py -v`.

## Operator guidance

Manual reasoning suggestions are Low for routine inspection, Git and documentation,
Medium for normal implementation and High for architecture, security and evidence
integrity. Continue related corrections in the same chat. Prefer a fresh chat at
completed milestone boundaries with the latest sanitized handoff.

macOS remains the validation target. Before Windows distribution, validate a
replacement for flock, POSIX ownership, permission checks, no-follow directory
handles and durable atomic writes. Adapt shell hashing, Python launchers, path
aliases and temporary directories. Test exclusion and recovery on Windows.
Share code through GitHub and keep checkout ledgers private to each machine.
