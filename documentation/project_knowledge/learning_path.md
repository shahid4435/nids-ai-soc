# Learning PeelSight from scratch

Read the [current status](project_status.md) and [invariants](invariants.md) first.
Then follow these stages in order. Each checkpoint is something to explain or
verify before moving on; no expensive experiment or privileged capture is needed
to learn the architecture. Use a disposable workspace for any execution.

| Step | Read / trace | Understand before continuing |
| --- | --- | --- |
| 1. Repository | `architecture.md`, `pyproject.toml`, directory map | Actual UI/backend are `ml/demo`, product tooling `ml/peelsight`; no separate frontend/backend or database. Know ignored/untracked sources versus release assets. |
| 2. Server lifecycle | `ml/peelsight/server.py`, `ml/demo/server.py:main`, `service.py:__init__/close` | CLI alias reuses one server; lock/recovery before bind, single worker, SIGINT/SIGTERM cleanup. Explain why root or duplicate processes are unnecessary. |
| 3. Preflight/configuration | `ml/peelsight/deployment.py`, `test_deployment.py` | Setup mutates under lock; preflight reads checks and warnings, not full evidence or interface permission. Identify workspace, accounts, port and dependency configuration. |
| 4. Workspace/persistence | `ml/pipeline/persistence.py`, `store.py`, `ml/peelsight/test_recovery.py` | Trace bytes→fsync→publish→manifest; distinguish source/job/evidence/revision stores. Explain partial versus committed corruption, process locks and maintenance exclusion. |
| 5. Authentication | `ml/peelsight/access.py`, HTTP Handler, `test_access.py` | PBKDF2/Basic/CSRF, per-request revocation, roles/ownership, trusted OS boundary. Explain an admin's all-resource scope versus analyst isolation and why ID validation alone is insufficient. |
| 6. Capture/intake | `ml/peelsight/capture.py`, `capture_intake.py`, their tests | Interface/filter→readiness→bounded tcpdump→immutable digest source→authenticated asynchronous run. Distinguish packet-file counts from filter counters and intake acceptance from completion. |
| 7. Evidence | `ml/pipeline/offline.py`, schema/store, FTP rules/parser, `test_offline.py` | Follow one PASS/reply observation to packet ordinal/capture hash. Distinguish paired-attempt alert and session co-occurrence alert, unsupported traffic and no-alert results. |
| 8. Correlation | `ml/incidents/correlation.py`, `test_incidents.py` | Alert-seeded components require shared explicitly linked sessions and matching context. Explain why endpoint/time similarity alone does not merge incidents, and why no alert gives zero incidents. |
| 9. Investigation | `repository.py`, `investigation.py` | A query validates revisions, source records and raw PCAP. Follow incident→event→session/packet→capture, and understand restored local evidence resolution without editing historical provenance. |
| 10. Observables/timeline | `observables.py`, `timeline.py`, stage tests | Values are contextual candidates, not malicious IOCs. Dedup preserves occurrences. Exact/bound/interval/unknown timing and deterministic display order do not fabricate action order. |
| 11. Analysis | `analysis.py`, `ai_analysis.py`, `ai_artifact.py`, tests | Separate deterministic facts/findings/hypotheses/unknowns from provider text. Explain schema/citation/claim guards, audit/replay and explicit unavailable/error. Current provider is deterministic, not an actual external LLM. |
| 12. ATT&CK | `attack_mapping.py`, `knowledge/attack-demo-v1.json`, test | One curated, versioned T1110.001 candidate policy; no confirmed mapping or full ATT&CK service. Understand evidence/policy/hash requirements. |
| 13. Analyst review | `analyst_review.py`, `service.py:review`, stage/access tests | Target/history digest binding, chained records, authenticated HTTP reviewer and concurrency checks. Standalone CLI identity is caller-attributed. Administrative lifecycle is separate. |
| 14. Recommendations | `response_recommendations.py`, review tests | Latest review creates conservative proposals. Neither approval nor recommendation permits execution; understand historical superseded collections. |
| 15. Reporting | `reporting.py`, `service.py:report`, `ml/integration/offline_soc.py:audit_chain` | Report depends on verified stage inventory and current review; JSON/Markdown and export audit. New judgment invalidates navigation without deleting historical reports. |
| 16. Dashboard | `ml/demo/static/{index.html,app.js,theme.js,style.css}`, browser/theme scripts | Backend-derived metrics, scoped selection, draft/cache/account isolation, stale-response guards, Local/disabled Live, dark/light persistence and error/empty states. UI cannot authorize access. |
| 17. Deployment/supervision | Deployment runbook, `supervision.py`, test/rehearsal | Installed wheel outside checkout, GUI-user LaunchAgent behavior/status/logs and operator-managed restricted SSH. Identify what same-host transport tests do not prove about remote host/firewall/login availability. |
| 18. Backup/restore | `backup.py`, `test_backup.py`, backup/rehearsal reports | Cold stopped writers, full hashed inventory, pinned runtime/layout, atomic no-replace clean restore, retained secrets, post-restore account/evidence/report checks. No silent repair or deletion. |
| 19. ML research | `ml_architecture.md`, training sources and saved result METHOD/README/CSV | Historical standalone versus adaptive forests; simulated output shift/oracle labels, sample/update policies, grouped retention/leakage and exploratory candidate gate. Read source; do not import scripts that train. |
| 20. ML integration limits | Native extractor/contract, IoT linkage/subsets/partitions, saved diagnosis/v2 plan | Matching semantics is not adequate detection. Explain two Malicious training vectors, C&C misses, v1 WITHHELD, `pcap_unvalidated`, Capture-34 diagnostic-only and reserved unacquired Capture-49. No training until the separate gate/authorization. |

Practice safely by running one focused test at each stage, inspecting its
temporary fixture and explaining both success and refusal. After step 15, follow
the existing UI through one **explicitly synthetic** evidence-to-report case; do
not describe it as acquired malicious traffic. After step 18, rehearse a private
cold backup/clean restore using the runbook. Real traffic, host SSH configuration
and privileged listener setup require separate operator authorization/validation.

For a first contribution, choose a bounded item in [remaining work](remaining_work.md),
identify its exact invariant and affected tests, write a small change, verify it,
and document what was actually demonstrated. No premium assistant or new framework
is required: source, tests, manifests, CLI help and existing saved evidence provide
the contract.
