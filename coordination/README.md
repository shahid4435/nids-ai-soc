# Supervised coordination

Choose scope under the [execution policy](POLICY.md). Optionally run
`python3 -B tools/coordination/control.py mode docs tester` for a read-only
recommendation. Supply all applicable tags. Only `docs`, `config` and `minor`
qualify for ECONOMY. Adding `scoped` or `tester` raises the minimum to STANDARD.
Any other tag (for example `privacy`) or no tags yields STRICT.

The helper classifies declarations only. It cannot infer actual risk or grant
authority. Manual modes, evidence equivalence, test scope and usage reporting
are instruction-based. Every supervised `start` is STRICT, including the
legacy `standard` review profile and checkpoints without `execution_mode`.
The ledger enforces review order, assignment limits, retries and stop state.
It checks the register digest at dispatch and PASS submission except for
final Planner reconciliation. On drift, report UNVERIFIED and reconcile.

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
