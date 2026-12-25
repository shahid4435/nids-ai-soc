# Important module reference

Paths are relative to repository root. **O** = operational domain/runtime, **D** =
deployment tooling, **R** = research/offline validation; **B** = intentionally
blocked operational capability. Internal `demo`/`mock` names are retained for API
compatibility. They do not introduce a second product or external AI provider.
Tables describe the actual public responsibilities, not a proposed refactor.

## Runtime, HTTP and deployment

| Module / status | Responsibility, input → output, state and dependencies | Invariants / common failures | Tests |
| --- | --- | --- | --- |
| `pyproject.toml` — D | Builds 0.1.2 wheel; defines `peelsight`, `peelsight-capture`, `peelsight-account`; pins Python/Scapy, static assets and knowledge | No raw data/models/secrets in runtime wheel; missing packaged assets or wrong environment prevents startup | `ml/peelsight/test_deployment.py`; fresh-wheel rehearsal |
| `ml/peelsight/deployment.py`: `checks`, `main` — D | CLI config → read-only preflight/setup/serve; delegates backup/service commands. Existing service/Accounts/WorkspaceBudget, importlib metadata, assets | Absolute private workspace, valid accounts/policy; preflight is not full recovery or interface proof. FAIL exits 2 | `test_deployment.py` |
| `ml/peelsight/server.py` — O | Product-name aliases to existing `ml.demo.server` main/Handler/server | Do not run a parallel server or rename historical schemas to change branding; bind conflicts/lock refusal are intentional | `test_server.py` |
| `ml/demo/server.py`: `DemoHTTPServer`, `Handler` — O | Loopback requests with Basic or browser sessions on protected routes → allowlisted assets and scoped service/API results. Accounts + service; volatile connection/rate/CSRF state | Auth before access, role/owner/CSRF/Host/Origin; finite body/connections/timeouts/responses. Foreign IDs 404, stale/busy errors; no raw filesystem serving | `ml/demo/test_demo.py`, `test_multi_user_audit.py`, `ml/peelsight/test_access.py`, `test_capture_http.py` |
| `ml/demo/service.py`: `DemoService` — O | Source/account → serialized processing → validated capture/incident presentations; review/report commits; `<workspace>/<run>/job.json`. Pipeline/IncidentRepository/Reporter/audit | Job metadata never replaces evidence validation. One worker, RLock/process lock, reservations. 0/1/many incidents; running→ready/failed/interrupted. Corrupt committed state refuses startup | `ml/demo/test_demo.py`, `test_intake.py`, `ml/peelsight/test_recovery.py`, `test_backup.py` |
| `ml/peelsight/access.py`: `Accounts`, `Principal`, ownership/CLI — O/D | Private hashes + Basic header → account principal/token; prompted password → atomic account record. Source assignment → private `owner.json` | No client identity trust; admin all, others own; viewer no write; no plaintext server password storage except initial private convenience file. Invalid permissions/schema, role/revocation, spoofing fail | `test_access.py`, `ml/demo/test_multi_user_audit.py`, browser access suite |
| `ml/peelsight/storage.py`: `WorkspaceBudget`, `Reservation` — O | Policy + current bytes/counts/free disk → admit/reserve/reject operation; `.peelsight-storage.json`, reservations. Uses locks/atomic metadata | Reservations coordinated across capture/server, reset only with corresponding writer lock; no automatic deletion, not a physical quota. Exhaustion/busy/unsafe entries fail | `test_access.py`, `test_recovery.py`, `test_backup.py` |
| `ml/peelsight/operator_log.py`: `event` — O/D | Allowlisted bounded context → UTC JSON event on stderr | No arbitrary exception bodies, credentials, queries or raw evidence in operator events; source capture diagnostics remain private | `test_deployment.py` |
| `ml/peelsight/supervision.py`: `create_config`, `service_status` — D | Existing setup/private control paths → native macOS GUI LaunchAgent plist/logs; launchctl print → sanitized summary | Same installed serve command; no root, auto-install or raw environment dump. No config overwrite; GUI session/path/preflight failures explicit. Status is not health | `test_supervision.py`; actual native rehearsal |
| `ml/peelsight/backup.py`: `create_backup`, `verify_backup`, `restore_backup` — D | Stopped workspace → fully hashed staged snapshot → verified new restored path. Existing validators + runtime inventory + maintenance lock | No overwrite/repair; all committed state and private account config; matching runtime/layout. Non-ready/partial/corrupt/linked state rejected. Atomic no-replace directory publication; preserve failed stages | `test_backup.py`; backup and supervised-rehearsal reports |

Unless otherwise qualified, tests in this table named `test_*.py` are in
`ml/peelsight/`. HTTP limits default to 16 concurrent connections, 10-second input
deadline, 15-second service-lock wait, 32 KiB JSON, 16 KiB headers, 32 MiB response,
300 requests/minute/account and 30 failed logins/minute/client address. These are
bounded admission settings, not a demonstrated ten-user throughput guarantee.

## Capture, reconstruction and evidence

| Module / status | Responsibility, input → output, state and dependencies | Invariants / common failures | Tests |
| --- | --- | --- | --- |
| `ml/peelsight/capture.py`: `run_capture`, `inspect_pcap`, `validate_source` — O | Interface/BPF/limits → tcpdump subprocess → source PCAP/manifest/digest or failure directory. Scapy + subprocess, capture lock and budget | Readiness before traffic, finite stop, full container, allowed link types, no drops/truncation accepted, read-only completed source. Bad interface/permission/filter, early exit, byte overshoot/interruption fail | `test_capture.py` |
| `ml/peelsight/capture_intake.py`: `check_service`, `submit_source` — O | Completed source + credentials → loopback bootstrap/workspace match → existing HTTP run or reuse receipt/dashboard URL | No second service, redirects/proxies or automatic uncertain POST retry; matching manifest/owner and source ID. Submission can be accepted before processing completes | `test_capture_intake.py`, `test_capture_http.py`, `ml/demo/test_intake.py` |
| `ml/detection/inspect_ftp_pcap.py` — O | PCAP packets → IPv4 TCP21/session/stream facts with packet ordinals and capture statistics; Scapy | Session TCP streams must preserve gaps/overlap/handshake limits; non-FTP traffic unsupported; not a generalized feature extractor or label source | `ml/detection/test_ftp_attempt_rule.py`, `ftp_rule_validation.py`, pipeline tests |
| `ml/detection/ftp_attempt_rule.py` — O | Reassembled session bytes → conservative PASS/reply pairing → attempts/exclusions and 5-failure/60-second alert per endpoint context | Reject ambiguous, pipelined, encrypted/incomplete sessions; no credentials emitted in JSON. Absence/exclusion is not success/Benign; slow failures can evade | `test_ftp_attempt_rule.py`, `validate_ftp_attempts.py` replays |
| `ml/detection/ftp_login_rule.py` — O | Session summary rows → ≥5 qualifying sessions in inclusive 60 seconds → session-rule result | PASS/530 co-occurrence at session level, **not exact authentication-event pairing**. Session bounds stay proxies; benign mistakes may trigger; no intent finding | `ftp_rule_validation.py`, pipeline tests |
| `ml/pipeline/offline.py`: `process_capture`, `run` — O | Source PCAP → reuse parser/two rules → versioned event bundle + DirectoryStore; source/software provenance and explicit ML-unavailable event | ≤16 MiB/100,000 packets/4 MiB FTP payload; no model. Preserve session vs exact attempt timing. New output only; unsupported traffic explicitly recorded | `ml/pipeline/test_offline.py` |
| `ml/pipeline/schema.py`: `make_event`, `validate`, `digest` — O | Typed event content → canonical SHA-derived IDs; bundle → strict identity/link/category validation | `nids-evidence-v1`; observed facts/rule alerts/pipeline status separated; no invented predictions, missing links or non-finite JSON | `test_offline.py` |
| `ml/pipeline/store.py`: `DirectoryStore`, `file_sha256` — O | Valid bundle + raw source → raw copy/records/manifest; reload → revalidated bundle | No overwrite; check source/copy digests, manifest last. An incomplete store is never valid; hashes are consistency checks, not signatures | `test_offline.py`, recovery/backup tests |
| `ml/pipeline/persistence.py`: `atomic_write`, `WorkspaceLock` — O | Complete bytes/private directory → fsync + replace/no-clobber; process → nonblocking advisory lock | Separate server/capture locks + shared directory maintenance exclusion; never unlink lock inode. Partial temporary files remain evidence of interruption | `ml/peelsight/test_recovery.py`, `test_backup.py`, capture tests |

Capture accepts classic PCAP link types 0/1/108/113/276; this is **broader than**
the research native extractor's 1/113. PCAPNG is not accepted by these paths.
Do not equate capture support, FTP session support and native RF feature support.

## Incident and analyst workflow

All paths below begin `ml/incidents/`. Domain modules depend on the existing
repository/validated evidence and canonical digest helpers, not HTTP request state.
They are **O**. Their standalone mutating CLI access is trusted local use only.

| Module / entry | Responsibility, input → output, state | Invariants / common failures | Tests |
| --- | --- | --- | --- |
| `correlation.py`: `correlate` | Evidence bundle → deterministic alert-seeded connected components/incident records | Same capture/endpoints/protocol plus **shared explicitly linked sessions**; no endpoint/time-only merging, cross-capture or causal inference. No alerts→no incident | `test_incidents.py` |
| `repository.py`: `IncidentRepository` | Evidence directory/incident revisions → validated snapshot and stage save/load APIs; immutable revision/sidecar files | Source records/raw digest binding, lifecycle OPEN→REVIEWED→CLOSED, no unsupported transition. Run-local restored evidence resolved with original pins; gaps/stale sources fail | `test_incidents.py`, all stage tests, backup tests |
| `investigation.py`: `Investigator` | Incident ID → verified metadata, alerts, observations, sessions, packet/capture refs, integrity and source times | Load/revalidate each query; membership bounded to incident, not arbitrary repository facts. No malicious/causal verdict | `test_incidents.py` |
| `observables.py`: `ObservableExtractor` | Verified incident fields → normalized/deduplicated IP/port/protocol/session/auth-outcome/reply-code candidates + all occurrences | Original raw values, source refs and first/last bounds retained; `observed`/`ioc_candidate`, maliciousness unassessed. No DNS/reputation/text guessing or invented domains | `test_observables.py` |
| `timeline.py`: `TimelineGenerator`, `order_entries` | Verified incident/events/observables → time ranges, stable display order and defensible pairwise relations; sidecar | Exact capture timestamp/start bound/end bound/interval/unknown; strict nonoverlap gives before. Touching/overlap/unknown indeterminate; display index is not chronology. Max 256, no truncation | `test_timeline.py` |
| `analysis.py`: `AnalysisEngine` | Investigation + observables/timeline → deterministic cited fact/finding/hypothesis/unknown categories and provider-neutral context | Grounded source allowlist and citations; session alert alone cannot justify paired-failure finding. No severity/identity/intent inflation | `test_analysis.py` |
| `ai_analysis.py`: `GuardedAnalysisAdapter`, `MockProvider` | Baseline/context + optional provider protocol → bounded JSON paraphrase or unavailable/error result | No real external provider wired; 128 KiB response, strict schema/claim/reference checks; baseline remains authoritative. Unknown IDs, invented claims or malformed JSON fail | `test_ai_analysis.py` |
| `ai_artifact.py`: `AIArtifact` | Guarded generation → persisted result, request/response audit and replay-verifiable provenance | Audit may contain sensitive untrusted data; do not replace missing/bad output with fabricated success or repeat a provider on load | `test_ai_analysis.py` |
| `attack_mapping.py`: `AttackMapper`, `knowledge/attack-demo-v1.json` | Supported finding + pinned local technique subset → evidence-linked candidate mapping or none | Only curated T1110.001 policy; current confirmation always disabled. Knowledge/source digest mismatch fails; not full/current-live ATT&CK or malware attribution | `test_attack_mapping.py` |
| `analyst_review.py`: `AnalystWorkflow` | Exact analysis/mapping snapshot + judgment → chained immutable review; target/history verification | Decisions approved/rejected/needs_more_evidence; stale target/changed chain fails. Domain reviewer is caller-attributed; HTTP adds authenticated identity enforcement | `test_analyst_review.py`, access/intake tests |
| `response_recommendations.py`: `ResponseRecommendations` | Latest saved review → three bound preservation/log/session-investigation proposals; historical collections reloadable | `requires_analyst_approval`, execution false; no containment/execution mechanism. Superseded review cannot generate new recommendations | `test_analyst_review.py` |
| `reporting.py`: `IncidentReporter` | Validated current stages/reviews → versioned report sidecar and Markdown rendering; service exports JSON/MD | Separate facts/findings/AI/mapping/decisions/proposals; explicit unavailable sections. Repository inventory/source staleness invalidates report; no silent refresh | `test_reporting.py`, integration tests |
| `__main__.py` | Local CLI create/list/show/status and per-stage retrieval/persistence | No HTTP identity boundary; use read-only commands on running stores, stop server for mutations. Lifecycle status is not action approval | Stage tests + CLI help |

`ml/integration/offline_soc.py` (**R/offline integration tooling**) composes these
same APIs, audits the chain and writes `integration-manifest.json` last. It accepts
one incident plus explicit caller judgment and can verify an already completed
identical run without rewriting it. Do not call it from HTTP as a substitute for
0/many-incident orchestration. Tests: `ml/integration/test_offline_soc.py`.

## Browser

| Module / status | Contract, state, dependencies | Invariants / common failures | Tests |
| --- | --- | --- | --- |
| `ml/demo/static/index.html` — O | Persistent navigation/header, dialogs, Local/disabled Live, global theme controls; assets from authenticated server | Accessibility/navigation and honest capability labels; separate /signin form, no provider setup/upload or execution capability invented | Product server/static tests; browser suites |
| `app.js` — O | Bootstrap/run APIs → DOM pages/evidence inspector; selected run/incident, polling serials, in-memory drafts/reference cache | Backend decides access/security; text-safe rendering, clear state on account switch, stale async results ignored. Disconnection/pending/0/many/error views explicit | `browser_smoke.mjs`, `browser_sources_smoke.mjs`, `browser_access_smoke.mjs` |
| `theme.js`, `style.css` — O | Semantic tokens + optional stored theme/system preference → responsive Light/Dark UI | Dark fallback, explicit choice persists; system consulted only without choice. No color inversion, same token keys, focus/contrast/disabled states | `test_theme.mjs` plus browser desktop/mobile/theme checks |

Node/Chrome are optional **development test** dependencies, not a frontend build or
server runtime. The browser stores theme in localStorage; investigation drafts
are in memory, not persisted analyst judgments. Browser/CDP test credentials and
receipts belong outside source control and the backed-up evidence workspace.

## ML and data tooling

These are **R** unless marked B; see [ML architecture](ml_architecture.md) for
methodology and exact frozen evidence. They require research dependencies beyond
the deployed Scapy-only package. Preserve existing sources/results instead of
running fixed-output scripts opportunistically.

| Module(s) | Responsibility / input → output / dependencies and state | Invariants / failures / tests |
| --- | --- | --- |
| `ml/inference/predict.py`, `historical_rf_contract.json`, `ml/detection/detect.py` | Trusted 78-feature benchmark batch/model → strict structured predictions/uncalibrated scores; NumPy/pandas/sklearn/joblib | Contract/artifact/units/order/source pins; no filling/reordering. Missing local ignored fixtures may skip tests. `test_predict.py` |
| `ml/inference/compatibility.py` — B | Pinned semantic assessment → explicit `pcap_unvalidated` refusal/status | No caller flag can enable historical PCAP inference; missing/stale assessment still blocks. `test_compatibility_audit.py`, `test_semantic_disposition.py` |
| `ml/inference/integration.py` | Separate nine-feature native contract + trusted model → strict standalone predictions; no SOC connection | Technical parity ≠ adequacy; v1 WITHHELD. Check full runtime/model/schema/numeric/provenance pins. `test_integration.py` |
| `ml/preprocessing/prepare_data.py`, `ml/training/train_model.py` | CICIDS raw CSV → processed sample → saved standalone historical RF | Module-scope writes/fits; never import casually or use legacy coercion operationally. Preserve historical data/model pins |
| `ml/training/adaptive_vs_fixed_safety.py`, `stable_traffic_control.py`, `multiseed_validation.py`, sample-size scripts | Constructed labelled streams → policy/refit/sample-size/seed results; NumPy/pandas/sklearn | Oracle immediate labels, simulated shift, old retention/FPR/cost; fixed historical paths. Saved CSVs/method notes, not live tests |
| `duplicate_leakage_audit.py`, `group_split_check.py`, `grouped_policy_validation.py`, `retraining_acceptance_check.py` under `ml/training/` | Exact-feature grouping and old-validation candidate gate → frozen comparison/audit outputs | Grouping is not capture independence; gate no guarantee, no production promotion. Gate METHOD/manifest/CSV, source inspection |
| `ml/preprocessing/pcap_to_cic.py`, `convert_features*.py`, extractor/compatibility/reference probes | Diagnostic PCAP→historical-schema candidates and semantic comparisons | Historical conversion cannot recover missing semantics; never enables inference. Reference Java toolchain external/pinned, not packaged. Compatibility tests |
| `ml/preprocessing/deterministic_flows.py` | Narrow classic-PCAP→native flow JSONL/CSV/manifest with packet identity and nine features; stdlib/hash utilities | Link types 1/113, unfragmented IPv4 TCP/UDP, exact epochs/order, finite counters; malformed/truncated input fails/excludes as defined. `test_deterministic_flows.py` |
| `iot23_annotations.py`, `audit_iot23_annotations.py` under `ml/preprocessing/` | Official raw mixed-delimiter records → lossless normalized/linkable annotations and explicit issues | Preserve raw bytes/order/empties/labels/offsets; malformed/ambiguous records surfaced, no repairs. `test_iot23_annotations.py`, `test_audit_iot23_annotations.py` |
| `validate_iot23.py`, `validate_iot23_disk.py`, `forensic_iot23.py`, group/compare auditors | Native + official records/provenance → exact correspondence graph, counts, packet/boundary/overlap explanations; disk validator uses scratch SQLite | Strong means strict one-to-one evidence, never majority/approximate label transfer. Large completed artifacts should be reused. Matching `test_validate_*`, forensic/group tests |
| `freeze_iot23_subset.py`, `freeze_iot23_validated_subset.py`, `freeze_iot23_group_subset.py` | Verified strong links → versioned deterministic subset manifests/records | Original label/native/annotation/capture lineage; refuse overwrite, exclude nonstrong. Matching freezer tests |
| `materialize_iot23_partitions.py`, `verify_iot23_partition_checkpoint.py` | Approved v1 strategy/subsets → exact 100000/4125/2484 partitions and verification; resume verified stages | Pinned v1 ranking/counts/schema/provenance; no random within-capture split or silent repair. Matching partition/checkpoint tests |
| `unsw_labels.py`, `audit_unsw_csv.py`, `validate_unsw_capture.py`, `validate_unsw_linkage.py` | UNSW metadata/official CSV/native PCAP evidence → candidate and strict membership assessment | Reproducible correspondence alone not authoritative transfer; final UNSW trusted labels zero. Matching four test modules |
| `ml/training/train_integration_rf.py`, `verify_integration_rf.py`, `integration_metrics.py` | Frozen v1 partitions/policy → separate RF release + saved ledgers → metric/digest verification | Do not rerun/retarget to v2. Non-overwrite/model pins, no threshold sweep/calibration. `test_train_integration_rf.py`, `test_integration_metrics.py` |
| `ml/training/diagnose_integration_rf.py` | Frozen ledgers/source rows → profiles/collisions/C&C error diagnosis | No fit/predict/proba; no expensive full-capture work. Capture-34 diagnostic-only. `test_diagnose_integration_rf.py` |

Before modifying a module, inspect both its direct tests and callers: a source-hash
change may invalidate persisted artifact verification even when Python signatures
remain compatible. There is no generic safe auto-migration or dynamic plugin layer.
