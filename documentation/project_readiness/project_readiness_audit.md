# PeelSight project readiness audit

2026-10-20 · `peelsight-controlled-deployment-audit-v1` · **AUDIT AND PLAN ONLY**

## 1. Executive summary

**Rough engineering readiness estimate: 65% toward the stated controlled demonstration target.** This is a judgment about integration and delivery work, not measured completion, security certification, detection accuracy, or a delivery-date estimate. Critical blockers outweigh the substantial amount of completed code. A reliable real-network ML demonstration remains blocked independently of the rule/SOC demonstration.

PeelSight has a coherent, evidence-linked **saved-capture FTP investigation application**. Its strongest completed work is capture integrity, deterministic rule evidence, bounded incidents, observables, timing-aware timelines, deterministic analysis, guarded analysis output, a curated ATT&CK candidate, analyst judgment, conservative recommendations and JSON/Markdown reporting. The historical RF/retraining research is substantial and preserved. Neither operational PCAP RF inference nor continuous monitoring is implemented.

The five largest blockers are:

1. Fresh network capture is not integrated into the application: the web catalog accepts one hash-pinned fixture, and the detail view requires exactly one incident.
2. Native RF v1 is **WITHHELD** after poor cross-capture generalization; v2 lacks qualifying data, controls, independent groups and a passed pre-training gate.
3. Durable single-instance operation needs a workspace process lock, interrupted-operation handling and a tested backup/restore procedure.
4. Ten independent browser viewers lack a supported access boundary and measured capacity. Current HTTP is loopback-only with no user authentication.
5. Delivery is not reproducible from the tracked repository alone: new SOC/UI packages are untracked, required captures/models are ignored, and installation/preflight/recovery packaging is incomplete.

**Recommendation:** finish a bounded real-network **rule/evidence-to-report** release first while keeping ML explicitly blocked. Advance the existing v2 data gate separately; do not promise a training date or present the rule release as completed real-network ML.

## 2. Current architecture and audit scope

The actual application is Python plus bundled JavaScript/CSS/HTML under `ml/demo/`, exposed through `ml.peelsight.server`. There are no `frontend/` or `backend/` directories in this checkout. No database, Node build, external AI service or cloud service is needed for the current runtime. The runtime requirements file pins Scapy 2.7.0; the broader local research environment also contains NumPy, pandas, scikit-learn, CICFlowMeter and pyftpdlib.

```text
CURRENT WEB PATH
pinned bruteforce.pcap → ml.pipeline.offline (FTP evidence + two rules)
 → DirectoryStore (raw PCAP + records + digests)
 → IncidentRepository → Investigator
 → contextual observables → uncertain timeline → deterministic analysis
 → guarded deterministic provider → curated ATT&CK candidate
 → caller-attributed review → non-executing recommendations
 → validated JSON/Markdown report → existing PeelSight SPA

SEPARATE PATHS
tcpdump lab driver → newly saved loopback PCAP → manual offline processing
native PCAP extractor → nine-feature flow artifacts → dataset/linkage research
historical CICIDS CSVs → historical RF/retraining experiments
native frozen subsets/partitions → evaluated RF v1 → WITHHELD

OPERATIONAL ML: pcap_unvalidated; no prediction or attack score
```

Repository inventory covered all nine Python module areas: **152 Python files / 29,710 lines** parsed without execution, plus static assets, 30 Markdown and 25 JSON files under `documentation/`, package guides, data/model manifests, saved research results, requirements, ignore rules and recent git state. Critical behavior was inspected directly in code; existing audit outputs were reused without expensive extraction or research reruns. This is not an exhaustive security review of third-party dependencies or every raw packet.

Recent git history ends at `76f926c` (grouped retraining policy documentation). At audit start, README, retraining documentation and `detect.py` already had modifications; new operational packages/documentation were untracked. These are existing user changes, not changes made by this audit. A deployment release must explicitly include the intended sources without adding large ignored raw data.

**Minimum target architecture:** one managed host, one unprivileged PeelSight process, one writer/operator, up to nine other viewers, a separate privileged bounded capture command, completed immutable captures, existing directory stores on durable local disk, and an access-controlled viewing route if independent browser clients are needed. Use a small configuration/preflight layer, ordinary logs and a stopped-writer backup. A database, queue service, new frontend framework or microservice split is not justified by this target.

## 3. Current-state completion matrix

`COMPLETE` below means complete within the stated bounded contract, not universal network support or deployment readiness. Dependencies are shown explicitly; task IDs refer to section 11.

| Subsystem / status | Actual working behavior and source | Dependency / limit | Before target readiness |
|---|---|---|---|
| Historical RF/retraining — **COMPLETE, research scope** | `ml/training/` and saved `ml/results/`: RF baselines, distribution/output-shift triggers, periodic/adaptive updates, sample-size and multiseed work, retention, grouped/leakage checks, candidate acceptance research | CICIDS flow CSVs, offline/oracle labels; grouping identical feature vectors is not capture independence | Preserve; no rewrite or operational retraining claim |
| Historical inference — **COMPLETE, benchmark scope** | `ml/inference/predict.py`, `compatibility.py`; `ml/detection/detect.py` delegates to strict benchmark interface | Pinned 78-feature input/model; PCAP compatibility deliberately rejected | Preserve hard block; M02 governs a separate future release |
| Native extraction — **WORKING BUT NEEDS HARDENING for new sources** | `ml/preprocessing/deterministic_flows.py`: deterministic flow IDs, packet ranges, ordered nine features, manifests | Classic PCAP DLT 1/113, unfragmented IPv4 TCP/UDP; timeout windows, not complete sessions | C01/D01 source-specific semantics and exclusion checks |
| Dataset validation/freezing — **COMPLETE, existing releases** | `iot23_annotations.py`, `validate_iot23*.py`, freezers, materializer/checkpoint verifier; frozen 9/3/34 artifacts | Strict provenance, strong one-to-one linkage; retained-population limitations remain | Reuse helpers; do not repurpose v1 policies or frozen assignments |
| Operational RF / v2 — **BLOCKED** | `ml/models/iot23-native-rf-integration-v1/`, diagnosis and v2 plan | Native v1 technical parity does not establish detection adequacy; no accepted v2 groups | M01 then M02; no model activation now |
| Real-interface acquisition — **PARTIAL** | `ml/detection/capture_localhost_ftp.py` invokes tcpdump and generates real loopback FTP controls | Hardcoded loopback/filter/server port; existing permissions and pyftpdlib required; no general source adapter | C01 |
| Offline evidence/rules — **WORKING BUT NEEDS HARDENING** | `ml/pipeline/offline.py`, `schema.py`, FTP rules/reassembly | Plaintext TCP/21; 16 MiB, 100,000 packets, 4 MiB FTP payload; no generalized network threat coverage | D01; preserve unsupported/no-alert distinctions |
| Evidence integrity — **COMPLETE, bounded contract** | `ml/pipeline/store.py`: copy original, check hashes, manifest last, reject inconsistent reloads | Local digests, not signatures or protection from complete store rewriting; incomplete directories need handling | S01/S02 for operational durability |
| Correlation/investigation/lifecycle — **COMPLETE, bounded contract** | `ml/incidents/{correlation,repository,investigation}.py`: alert seeds, shared sessions, explicit evidence chain, OPEN→REVIEWED→CLOSED | Per-capture, conservative grouping; no alert yields no incident; UI does not expose lifecycle transitions | I01/I02; administrative status is separate from review judgment |
| Observables — **COMPLETE, contextual candidate scope** | `ml/incidents/observables.py`: deduplicated values with all occurrences/provenance | Verified incident fields only; no malicious IOC verdict or reputation service | Reuse unchanged in I02 |
| Timeline — **COMPLETE, bounded contract** | `ml/incidents/timeline.py`: exact recorded times, open bounds, intervals, unknown/indeterminate ordering | Unverified capture clock; 256-entry ceiling; ordering is not causality | D01/I02 surface limits without silent truncation |
| Evidence analysis — **COMPLETE, FTP scope** | `ml/incidents/analysis.py`: cited facts/findings/hypotheses/unknowns | FTP-specific deterministic reasoning, not general breach determination | Reuse; A01 preserves visible limits |
| Guarded AI — **PARTIAL overall; deterministic path works** | `ml/incidents/ai_analysis.py`, `ai_artifact.py`: provider-neutral request/guard/persistence, unavailable/rejected states | Current provider is deterministic, explicitly not an actual LLM; no remote transport/configuration | External provider optional P2, not required for this release |
| ATT&CK — **COMPLETE, curated candidate scope** | `attack_mapping.py`, `knowledge/attack-demo-v1.json` | Only T1110.001; confirmation disabled for current evidence | Preserve candidate wording; no full-catalog requirement |
| Review/recommendations — **COMPLETE for trusted local caller** | `analyst_review.py`, `response_recommendations.py`: exact-target, append-only judgments; three preservation/investigation proposals | Reviewer self-attributed; no action execution or response approval authority | S02/A01; no autonomous blocking |
| Reports — **COMPLETE, bounded contract** | `reporting.py`: validated JSON/Markdown, source and latest-review binding | Derived snapshots deliberately become stale; exports span multiple writes | S02/A01 |
| End-to-end orchestration — **PARTIAL for new sources** | `ml/integration/offline_soc.py`, `ml/demo/service.py` compose existing stages | CLI runner and web detail require exactly one incident; fixed web fixture | I01/I02 |
| Dashboard/product shell — **WORKING BUT NEEDS HARDENING** | `ml/demo/static/`: navigation, evidence drawer, Local/disabled Live, dark/light, responsive views, loading/error/reconnect states | Selected-run/one-incident scope; no live feed, arbitrary upload, users or devices | I02/Q01/Q02; preserve current visual design |
| Persistence/jobs — **WORKING BUT NEEDS HARDENING** | Directory stores, immutable repository revisions, atomic job-file replacement, in-process RLock and one worker | Single-process assumptions; absolute evidence paths; default `/tmp`; no transactional multi-step recovery | S01/S02 |
| Remote access/basic authorization — **MISSING for independent browser viewers** | HTTP Host/Origin checks and shared mutation token exist in `ml/demo/server.py` | Bound to 127.0.0.1; token is not user authentication | A01; shared-screen showing already possible |
| Packaging/preflight/logs/backup — **PARTIAL** | Public launcher, runtime pin, guides and HTTP/job errors exist | No service/backup/config deployment package, disk/port preflight or restore drill | R01/O01/S02 |
| HA, enterprise SOAR, autonomous response — **NOT REQUIRED FOR TARGET** | No implementation claimed | Outside controlled single-instance scope | Explicitly excluded |

**Research-complete** applies to the recorded experiments, **demo-complete** to the existing fixture workflow, and **operationally usable** currently to a trusted local operator within that workflow. **Deployment-ready for the requested fresh-traffic/ten-viewer target has not been established.**

## 4. Real-network readiness

There is real capture capability in a **standalone laboratory utility**, not a supported general interface selector or a continuous capture service. `capture_localhost_ftp.py:35` runs tcpdump with full snap length and stops bounded scenarios; its filter is `tcp and host 127.0.0.1 and port 21`, and interface is `lo0`/`lo`. It checks tcpdump presence but does not acquire privileges. Capture-device permission is required; binding its FTP server to port 21 can also require elevated permission on some systems. Keep the HTTP process unprivileged. Do not run the whole application as root to solve capture access.

Use the existing **tcpdump → completed PCAP → offline pipeline** pattern. C01 should add a small explicit adapter/CLI with interface, narrowly scoped authorized BPF, time/packet/byte bounds, subprocess readiness/termination, drop counters, link type, timestamps, tcpdump version, source command, digest and completion status. This is a proposed implementation, not current capability. Reject incomplete output; a file's existence is not capture completion. No general capture daemon is necessary.

Existing `ml.pipeline.offline.run(pcap, output)` can consume a newly captured supported file today; the web service cannot register it. Reassembly handles current FTP controls with explicit gap/ambiguity exclusions. Five qualifying rejections in a 60-second window can produce existing rule alerts; the session-count rule uses session-end proxies, while the paired-attempt rule uses captured reply completion. Neither establishes malicious intent. Slow attempts, missing openings/replies, fragments, TCP sequence wrap, encryption and unsupported protocols remain declared limitations. No new detector is required for the bounded demonstration.

The FTP reader uses Scapy; native ML extraction is a **separate contract**. Native DLT support is Ethernet 1/Linux cooked 113, whereas a Darwin loopback capture may be DLT_NULL. Do not infer ML feature compatibility from successful FTP parsing. Validate the selected interface/link type before a future native feature run; unsupported input must remain explicit, without changing native v1.

Fresh capture and replay must feed the same existing `nids-evidence-v1` envelope: capture digest/packet ordinals → sessions/observations → rule alerts, with observed facts kept separate from predictions and judgments. Acquisition metadata can be an immutable hash-bound source sidecar; do not change evidence identities casually or create a second security pipeline. C01/I01 must make source registration idempotent and distinguish repeated analysis runs from independent captures. Bounded traffic can therefore support a genuine **rule/evidence demonstration while ML stays blocked**.

## 5. ML readiness and practical future insertion

The historical 78-feature RF and CICFlowMeter path are not an operational pairing. `compatibility.py:49` rejects PCAP use; `detect.py` is benchmark-only. Preserve the existing model, dataset, thresholds, results and experimental modules. Many historical scripts read/fit at import and must not enter server imports or indiscriminate test discovery.

Native v1 does have a pinned, reproducible nine-feature contract: ordered `duration_seconds`, `fwd_packets`, `bwd_packets`, `fwd_ip_bytes`, `bwd_ip_bytes`, `fwd_payload_bytes`, `bwd_payload_bytes`, `fwd_tcp_flag_or`, `bwd_tcp_flag_or`. Bytes are IPv4 total length or decoded transport payload, direction is first observed, duration is seconds, flags are low-eight-bit OR; UDP flags are zero by definition. Windows end at 90-second active / 240-second idle bounds or EOF, not FIN/RST session proof. IDs, IPs, ports, absolute time, protocol and labels are metadata, not predictors.

**WITHHELD remains the governing disposition.** Saved final results are 218/1,615 attack recall (**13.4985%**) and 33/869 Benign false positives (**3.7975%**). All 1,397 misses are publisher C&C; 1,395 occupy a bidirectional-payload region represented only by Benign training rows. Malicious training has two exact vectors. The diagnosis establishes inadequate support and specific cross-label collisions, not a proven feature-order defect or a justified cap/threshold change.

The old release manifest's `READY FOR PCAP INTEGRATION` is a historical technical-parity statement, superseded for operational use by the diagnosis and v2 plan. Do not edit the frozen manifest to conceal this history. The standalone `IntegrationInferenceEngine` can still load v1 and returns operational=false; it does **not** enforce the later WITHHELD disposition as a constructor ban. Current operational protection is its absence from the SOC plus `pipeline/schema.py:87`–99, which rejects prediction categories and requires the blocked ML event. Future operational loading needs a separate explicit release allowlist/promotion decision.

M01 must satisfy the existing twelve-item v2 gate without weakening it: authoritative packet-backed labels; two new independent C&C training origins; separate validation and fresh holdout; comparable bidirectional Benign controls; supported behavioral diversity; semantics/quality/collision/leakage checks; deterministic manifests; intended-use performance targets; subsequent training authorization. In particular, each qualifying training origin needs at least 100 critical C&C and 100 critical Benign rows, with the plan's supported-vector/control floors. More Capture-9 rows cannot create missing behavior. Capture-34 stays diagnostic-only; Capture-49 remains a metadata-only provisional holdout, untouched by this audit.

Current screening is **BLOCKED**: G01/05/06/09 PARTIAL; G02/03/04/10/12 BLOCKED; G07/08 NOT YET TESTED; G11 PASS for the recorded preservation/namespace scope. CTU-13 Scenario 5's later assessment is **DEFER**, not the older screening report's next acquisition instruction: three current annotation artifacts agree on 24 explicit C&C records, the historical 206 remains unexplained, full-payload Benign controls are unresolved, and packet linkage is unverified. No new download is recommended by this audit. The cited publisher access-policy clarification is recorded; lack of private permission alone is not the current data-gate conclusion.

Only after a separately approved v2 fit/evaluation/release should M02 add a **versioned native inference hook**: verified native flow + source/packet references → strict feature batch → allowlisted artifact/contract → distinct prediction event with uncalibrated score, model/schema versions and full evidence links. Current evidence validation intentionally disallows this, so use an explicit new event-contract version/validator and migration boundary; never flip the old blocked flag. Reuse downstream incident/report abstractions with explicit tests for ML-origin records; FTP-specific analysis and ATT&CK rules must not be applied blindly to RF predictions. A new classifier, automated retraining service or SOC rewrite is unnecessary.

## 6. Backend and persistence readiness

The directory architecture is adequate for this target if controlled: raw PCAP + records + completion manifest, immutable incident revisions and derived sidecars, per-run job metadata and exports. Hash/link checks are substantive; repeated completed integration runs verify rather than append duplicate reviews. Service starts create separate analysis-run UUIDs while core evidence identities stay stable. This is not yet a shared, cross-run incident database.

`DirectoryStore.save` creates the final directory before copying/writing and writes its manifest last (`store.py:29`–55). Incomplete writes fail closed but have no resume/quarantine procedure. Incident revisions fsync file content and publish without overwrite using hard links (`repository.py:67`); that is useful single-writer protection, not an atomic transaction across review, recommendation, job and report writes. Job-file replacement lacks fsync. Disk exhaustion/termination can leave partially completed operations requiring explicit reconciliation.

Repositories bind absolute evidence paths (`repository.py:50,60,115`); backup restoration must initially preserve the original path. Source/code/knowledge hashes deliberately invalidate stale outputs after upgrades. Preserve originals and define versioned rebuild/recovery rather than silently editing bindings. Default `/tmp/peelsight-workspace` is convenient for tests, not a retention plan; a durable path is already configurable.

## 7. Dashboard readiness

The existing dark/light PeelSight UI covers the main investigation chain with evidence inspection, uncertainty, unavailable states, review confirmation, stale-target handling, exports and reconnect behavior. Local is active and Live disabled; severity/confidence remain Not assessed where null. No invented devices, live counters or RF confidence are needed. Keep the current product identity and design.

Remaining UI work is **integration**, not redesign: make accepted fresh captures available; select an incident explicitly; show no-supported-traffic/no-alert outcomes honestly; show bounded-stage failures without hiding retained evidence; expose viewer versus operator permissions if independently accessed. The repository lifecycle API exists, but lifecycle controls need not become a new UI feature for a demonstration centered on analyst review. Browser smoke already exists for desktop/mobile, themes and the complete fixture workflow; multi-source and ten-viewer scenarios are not covered by it yet.

## 8. Deployment readiness

Current local launch (existing behavior):

```bash
venv/bin/python -B -m ml.peelsight.server --workspace /tmp/peelsight-workspace --port 8766
```

URL: `http://127.0.0.1:8766`. `ml.peelsight.server` reuses the internal `ml.demo` implementation; no rename or framework migration is required. A durable `--workspace` may already be supplied. No app credentials or environment variables are required for the deterministic runtime; external AI credentials/configuration do not exist. Optional browser-test URL/CDP variables are test configuration, not runtime requirements.

The audited host has Python 3.14.7, Scapy 2.7.0, pyftpdlib 2.2.0, NumPy 2.5.3, pandas 3.0.6, scikit-learn 1.9.1 and tcpdump. This is an observed environment, not a portable dependency guarantee. `ml/demo/requirements.txt` installs only Scapy; the optional capture driver separately needs pyftpdlib/tcpdump and permissions. Model contracts pin their own research runtime. Do not install all research packages just to serve the dashboard.

For the target release, package the intended source revision/static assets, pinned minimal runtime and optional capture dependencies, configuration, authorized source manifest, durable workspace path, startup/stop commands, log location and restore instructions. Check port occupancy before mutating workspace metadata; no unattended restart loop may repeatedly rewrite jobs. The fixed fixture is ignored by Git and must be supplied explicitly by digest. Shipping the 30+ GB external research inventory is not required to demonstrate the rule/SOC runtime.

## 9. Reliability risks

| ID | Observed mechanism / practical risk | Minimum treatment; current claim boundary |
|---|---|---|
| R01 | `DemoService.__init__` marks running jobs interrupted before HTTP bind. A second process using the same workspace can alter the first process's active metadata even if its port bind fails | Acquire process lock before recovery; S01. No cross-process safety today |
| R02 | One malformed `job.json` can interrupt startup/history because all jobs are read without per-job isolation | Preserve bad bytes, isolate/display failure; S01 |
| R03 | Temporary workspace, absolute evidence paths and ignored assets can cause missing state or broken relocation | Durable path + source preflight + restore-to-original-path drill; S01/S02/R01 |
| R04 | Multi-file review/recommendation/report writes can stop between stages; manifest-last evidence can remain incomplete | Forced-stop/disk-failure tests and explicit recovery/reconciliation; S02. No silent overwrite |
| R05 | Each investigation rehashes raw evidence/recomputes correlation; derived presentation repeats checks under a global service lock | Measure ten readers/one writer; Q01. Cache only verified immutable results if measurement requires it |
| R06 | One worker rejects simultaneous starts; ThreadingHTTPServer has no application request timeout/rate limit; run history grows unbounded | Bound traffic/history for the event; Q01/O01. No claimed load capacity |
| R07 | 16 MiB/100k/4 MiB and 256 timeline limits differ; a valid input can exceed a later stage | Validate supported envelope, preserve evidence and expose unavailable stage; D01/I02 |
| R08 | Scapy operational reader is not the strict native container validator; truncated input may not receive equivalent completeness checks | Validate capture completion/container separately; D01. Native rejection behavior cannot be attributed to the FTP path |
| R09 | Missing packets, reordering/gaps, encrypted/unsupported protocols and partial sessions limit FTP findings; native link types differ | Explicit exclusion/support metadata, packet-grounded supported-source checks; C01/D01 |
| R10 | Source/code/knowledge/review changes invalidate derived artifacts; UI assumes one incident and populated derived sections | Explicit stale/rebuild and zero/multi/partial API/UI tests; I02/S02/Q02 |
| R11 | Provider errors are sanitized, but remote timeouts are delegated to a future provider; current provider is local deterministic | Keep local path; test unavailable/rejected states. No remote availability claim |
| R12 | Client disconnect can leave a completed review uncertain to the user; HTTP latest-review preconditions reject stale resubmission, but target digests alone do not deduplicate repository-level repeated reviews; multi-write failure remains | Fetch authoritative current review/report before retry; Q02/S02 |
| R13 | No disk-reserve/retention policy or backup scheduler exists; evidence is copied per run | Preflight free space, bounded event budget, manual verified backup; O01/S02 |
| R14 | Early training/partition docs and release manifest retain earlier readiness language | Current disposition index/runbook must point to completed diagnosis/v2 gate; R01/M02. Do not rewrite historical results |

## 10. Security risks for the small deployment

Current positive controls include fixed assets/catalog, source hashes, strict body size and JSON validation, Host/Origin checks, shared per-process mutation token, CSP, safe DOM text insertion and no execution endpoint (`server.py:32`–77; `static/app.js:11`–19). They are suitable local safeguards, not authenticated user/role controls. Any allowed local client can obtain the bootstrap token; reports/read APIs are not user-authenticated, and reviewer names are self-asserted.

Do not bind this server broadly as the deployment solution. For a shared display, retain loopback and one trusted operator. For independent browsers, A01 must define a protected local access route, explicit Host/Origin behavior, appropriate transport protection and a read-only viewer boundary; only the operator may start analyses/review/generate reports. A small gateway or equivalent single-host access arrangement is sufficient; enterprise RBAC is unnecessary.

Use only owned/authorized lab traffic, disposable FTP credentials and a narrow capture filter; ordinary production FTP credentials must not be captured for a showing. Restrict raw-evidence workspace/backups to the operator account, record retention and avoid exposing filesystem paths/raw payloads unnecessarily. Digests cannot authenticate a maliciously rewritten whole store. Keep model deserialization restricted to trusted hash-pinned artifacts; never accept uploaded joblib/pickle files. Capture privileges belong to the capture process, not the web process. No external LLM transmission, secret configuration or autonomous network action is needed.

## 11. Complete remaining-work backlog

These are **proposed tasks**, not capabilities implemented by this audit. Difficulty is implementation complexity, not a time promise. P0 ML work is a separate required branch for the final ML objective; it does not block an honestly labelled rule/SOC release.

| ID / area / priority / difficulty | Objective and current state | Files / dependencies | Acceptance criteria |
|---|---|---|---|
| C01 Capture · P0 · MEDIUM | Add bounded authorized-interface acquisition/source manifest; current utility is loopback lab-only | `capture_localhost_ftp.py`, new small adapter beside it; existing hashing; no prerequisite beyond agreed lab/interface | Interface/BPF/time/packet/byte limits, full snaplen, start/stop/drop/error/link/time/version/hash metadata; permission failure and cancellation preserve explicit incomplete status; web never privileged |
| I01 Intake · P0 · MEDIUM | Register completed local captures instead of one fixed fixture; no arbitrary upload | `ml/demo/service.py`, `server.py`, pipeline/store; C01, D01, S01 | Operator selects an allowlisted source, digest verified, immutable source reference retained; repeated registration does not create independent evidence; existing fixture still works |
| D01 Flow/detection · P0 · MEDIUM | Validate capture completeness, session/exclusion/support envelope and downstream bounds; reuse both FTP rules | `inspect_ftp_pcap.py`, `ftp_*rule.py`, `pipeline/offline.py`, native readiness tooling; C01 | Supported fresh capture produces traceable observations/rules; no-alert/unsupported/incomplete capture distinguishable; 16 MiB/100k/4 MiB/256 limits fail explicitly; no ML inference or silent loss |
| I02 Incidents/UI · P0 · MEDIUM | Handle zero/one/multiple incidents and partial derived stages; current view requires one | `ml/demo/{service,server}.py`, `static/app.js`, `ml/incidents/`; I01, D01 | Incident selector and empty states use actual IDs; no incident for no alert; selected evidence/report never crosses incidents; existing one-incident workflow preserved |
| S01 Persistence · P0 · MEDIUM | Durable configured workspace, process lock before recovery, per-job corruption isolation; existing lock is process-local | `ml/demo/{service,server}.py`, existing stores; none; parallel with C01 | Second process cannot mutate active workspace; port failure leaves state intact; restart retains complete runs; malformed job isolated with original bytes retained |
| S02 Evidence/recovery · P0 · MEDIUM | Make interrupted multi-write operations inspectable/recoverable; add basic backup/restore runbook | `pipeline/store.py`, `incidents/repository.py`, review/report sidecars, service; S01 | Kill/disk-failure cases never publish false ready; reconciliation avoids duplicate judgments; stopped-writer backup restores at original absolute path with all hashes/IDs verified; no automatic evidence rewriting |
| A01 Access · P0 conditional · MEDIUM | Support chosen viewing model; current endpoint loopback-only, no authenticated roles | `ml/demo/server.py`, service/UI, small deployment configuration; S01; before remote exposure | Shared-display mode explicitly limited to trusted operator, or independent browsers have protected access with viewer mutations denied; operator review works; Host/Origin protections retained; no root server |
| M01 ML data gate · P0 ML branch · HIGH | Obtain/validate only defensible v2 critical C&C and overlapping Benign groups; current gate BLOCKED | v2 plan/screening/reservation, existing native/annotation/linkage/freezing helpers; authoritative new evidence required | All G01–G11 evidence-backed PASS, fresh protected H, unchanged Capture-34 diagnostic role; fixed targets and subsequent G12 authorization before fitting. No speculative capture download or threshold relaxation |
| M02 ML release/hook · P0 ML branch · HIGH | Later separately authorized RF v2 fit/evaluation/promotion and schema hook; v1 remains withheld | separate v2 namespace, strict inference patterns, `pipeline/schema.py`, correlation/investigation/report boundaries; M01 + later explicit authorization | Locked RF/contract/score policy, independent evaluation targets passed, source-to-inference parity, release allowlist, versioned prediction events; failed release withheld; old evidence and historical block still validate |
| R01 Release/config · P1 · MEDIUM | Reproducible minimal install/start/stop/preflight and complete source release; current working files mostly untracked | README/guides, requirements, launcher, new small run/config files; S01; C01 for capture add-on | Intended sources packaged; raw data remains ignored; clean environment installs pinned runtime; source digest, writable durable path, port/disk/permissions checked; current ML disposition unambiguous; secrets not required |
| O01 Operations · P1 · LOW | Basic bounded logs, failure diagnostics, retention/free-space checks; current HTTP/job errors only | server/service/acquisition and run guide; S01, C01 | Run/capture IDs connect stage failures to retained artifacts without credentials; bounded storage/event budget and stop instructions; full disk stops cleanly; no heavy telemetry stack |
| Q01 Capacity · P1 · MEDIUM | Measure and bound one operator plus up to nine readers; no load proof exists | server/service and focused integration/load controls; I02, A01 | Ten-reader test with one writer has correct IDs, no lost/duplicate decisions or 500s; record latency/RSS/disk. Proposed budgets: p95 status ≤2 s, detail ≤10 s, report ≤30 s, supported analysis ≤60 s on designated host; failures block release pending bounded fixes |
| Q02 UI/workflow · P1 · MEDIUM | Extend browser/API regression to actual accepted sources and failure states; existing smoke is fixture-only | `test_demo.py`, `browser_smoke.mjs`, theme tests, UI; I02, S02, A01 | Fresh-source evidence→report works in both themes/desktop/mobile; no/failed/multi incidents, disconnect/stale review, disabled Live and blocked ML remain honest; no console/runtime errors |
| Q03 Regression/failure · P1 · MEDIUM | Freeze repeatable target regression commands including capture/restore controls | existing pipeline/incidents/inference/integration/FTP tests and capture tests; C01–S02 | Source and raw-copy digests match; deterministic IDs/replay; permission/malformed/truncated/oversize/stop/restart/disk/stale failures explicit; no historical experiment reruns; invariants preserved |
| R02 Demo/runbook · P1 · LOW | Rehearse owned-network controls with expected rule outcomes and limitations; existing guide uses prepared fixture | product/integration/run guides; R01, Q01–Q03 | One operator follows setup→capture→review→report and restore/restart without developer edits; viewers see actual current run and blocked ML; fallback replay labelled as replay |
| P201 UI convenience · P2 · LOW | Optional run search/pagination or durable drafts only if measured history use warrants | existing service/static UI; I02 | Bounded history stays usable; no new data or risk metrics manufactured |
| P202 External LLM · P2 · MEDIUM | Optional real provider behind existing guard; current provider is deterministic | `ai_analysis.py` provider interface; privacy/timeout policy and explicit separate scope | Credentials kept server-side, timeout/failure/rejection preserved, baseline authoritative; never required to call the current demonstration complete |
| P203 Broader rules/mappings · P2 · MEDIUM | Optional additional protocol evidence and curated techniques after bounded target | current rules/analysis/knowledge; new independently testable evidence requirements | Each new claim has explicit packet-grounded support/version/tests; no full-catalog or generalized threat-coverage claim |
| P301 Continuous monitoring · P3 · HIGH | Rotation/session continuity, sensor lifecycle and true Live UI | future capture architecture; current bounded release first | Excluded from this release; never enable Live as a cosmetic substitute |
| P302 Enterprise/response · P3 · HIGH | HA/Kubernetes/distributed processing/enterprise identity/SOAR/autonomous containment | none required for target | Explicitly excluded, no implementation scheduled |

## 12. P0 / P1 / P2 / P3 classification

- **P0 core:** C01, I01, D01, I02, S01, S02; A01 is required before independent-browser exposure. A screen-shared ten-person showing does not require remote browser access but is not ten independent client validation.
- **P0 final ML branch:** M01 → M02. Required to claim real-network ML, currently evidence-blocked; no training is authorized by this audit.
- **P1 release quality:** R01, O01, Q01, Q02, Q03, R02. These make the bounded system installable, testable and rehearsed rather than broaden detection scope.
- **P2 optional:** P201–P203. Do not delay the supported demonstration for them.
- **P3 excluded:** P301–P302 and section 17.

## 13. Dependencies

```text
C01 → D01 → I01 → I02 ───────────────┐
S01 → I01; S01 → S02 ────────────────┤
S01 → A01 (before independent access)├→ Q01/Q02/Q03 → R02 → bounded rule/SOC release
S01 + C01 → R01/O01 ────────────────┘

M01 (new evidence + all data gates) → separate training authorization
 → M02 (v2 fit/evaluate/promote/hook) → repeat Q02/Q03 → conditional ML release
```

C01 and S01 can begin in parallel. Data screening can continue independently with small metadata-first validation; it cannot borrow Capture-34/49 to optimize the model. Packaging can start once durable configuration is fixed. No SOC implementation task needs a new model to produce rule evidence. M02 must wait for M01 and explicit authorization, not merely a functioning capture button.

## 14. Proposed execution sequence

Seven major engineering stages remain for the bounded rule/SOC release; an eighth, separately gated ML branch remains necessary for the full ML objective. These are dependency milestones, not calendar estimates.

| Stage | Tasks | Depends on / parallel work | Exit criterion |
|---|---|---|---|
| 0 Audit/freeze — this task | Current-state map and protected artifact inventory | No implementation | Two audit documents and honest baseline; no behavior changed |
| 1 Bounded real-network ingestion | C01, D01 | S01 can run in parallel | Complete authorized capture yields supported replayable evidence; ML blocked |
| 2 Durable single instance | S01, S02 | May start with stage 1 | Second-process/restart/interruption/backup controls pass |
| 3 Source-to-dashboard integration | I01, I02 | Stages 1/2; reuse all SOC stages | Fresh source and zero/one/multi incident outcomes visible through existing UI |
| 4 Controlled access/configuration | A01, R01, O01 | Stage 2; packaging parallel with stage 3 | Viewing model secure, runtime reproducible, privileges/logs/storage bounded |
| 5 Workflow/capacity regression | Q01, Q02, Q03 | Stages 3/4 | Measured reader/writer, browser, evidence, failure and restore checks pass |
| 6 Packaging and operator rehearsal | R02, final R01 check | Stage 5 | Repeatable event package and rehearsal without developer intervention |
| 7 Final bounded demonstration | Execute section 15 and record actual results | Stage 6 | Fresh network→reviewed evidence report shown with supported-scope statement |
| M Separate ML milestone | M01 then later M02 | May screen metadata in parallel; fitting waits on gate/authorization | Qualified independent evaluation + explicit promotion; repeat application regression before any ML claim |

## 15. End-to-end demonstration plan

**Today:** the pinned `data/pcap/bruteforce.pcap` can demonstrate the complete Local investigation workflow. Existing regressions verify two rule alerts, five incident sessions, 16 observables and 22 timeline entries, a candidate T1110.001 association, analyst review, three non-executing proposals and valid exports. These are fixture-specific outputs, not predicted results for a new capture. Lower-level processing/replays exist for saved real loopback controls, but fresh acquisition is not a supported web workflow today.

**Target rehearsal after P0/P1:**

1. Use one managed host and a disposable FTP server/client on an owned local link or supported loopback setup; verify the interface's link type and privilege arrangement. Install minimal runtime plus capture add-on; choose durable workspace and free port. No external network attack is part of the showing.
2. Start the unprivileged PeelSight process; operator access is separate from viewers. Verify source/disk/capture permission preflight. Show Local active and Live unavailable.
3. Capture a short successful-login/few-mistake control and a separate rapid rejected-login exercise using disposable credentials. Bound capture below existing pipeline limits, start before connections, stop gracefully, record actual packet/drop statistics and SHA-256. The lab exercise describes actions, not authoritative ML attack labels.
4. Register each complete source through I01; use the identical event contract for capture and replay. Do not modify the pinned fixture or historical data. Run the existing FTP rules at their unchanged thresholds.
5. Persist observations/alerts and their raw-PCAP references. If the control has no alerts, show that outcome without claiming benignness or creating an incident. If capture quality fails, show the failure and repeat with a new source, preserving the failed original.
6. Select the rule-seeded incident from the rapid-rejection source; inspect original sessions, paired observations, endpoints, packet ordinals and capture digest. Do not call the exercise a confirmed compromise.
7. Inspect contextual observables and the timeline; show session-bound timestamps and indeterminate ordering where present. Do not turn endpoint addresses into malicious IOCs.
8. Show deterministic evidence-grounded analysis and guarded baseline selections; identify external LLM as unconfigured. ATT&CK may show the existing Password Guessing **candidate** only when its evidence predicate is met; no forced candidate.
9. The operator records an exact-target judgment with rationale. Preserve NEEDS_REVIEW source alerts and uncertainty. Recommendations stay preservation/log-collection/further-investigation proposals, not executed actions.
10. Generate JSON/Markdown report; trace one claim back to event→session→packet→retained PCAP digest. Check reload and the viewer's current selected run. Display `pcap_unvalidated`, no RF predictions/scores and no automated response.
11. Stop/restart and reopen the same report; verify saved IDs/digests. Demonstrate the tested restore procedure separately. If network capture is unavailable on the day, replay a previously acquired hash-pinned lab capture and explicitly identify it as replay.

No model training, malware execution, label invention, lowered rule/ML threshold or external AI service is needed for this defensible demonstration. It proves supported rule/evidence investigation, not operational ML detection or continuous monitoring.

## 16. Definition of deployment-ready

For this project, release readiness requires a designated single-host environment with reproducible install and explicit viewing model; a bounded authorized fresh capture supported by the documented parser; actual rule evidence traceable to retained bytes; correct zero/one/multi incident handling; all existing investigation/review/report invariants; durable restart, writer isolation and tested restore; bounded storage/errors/logging; and passing targeted regression, browser and measured viewer tests. Capture privilege stays outside the server; raw evidence is access-restricted. Unsupported traffic and unavailable stages are explicit.

The rule/SOC release must say exactly that ML is blocked, AI is deterministic, mappings are candidates and recommendations are unexecuted. It is **not** the full real-network ML release. That additional claim requires the unchanged v2 gate, subsequent training authorization, qualified evaluation and explicit release promotion/inference parity. Unknown prerequisites mean BLOCKED, not a deadline-driven exception.

## 17. Explicitly out of scope

Enterprise HA, Kubernetes, multiple regions, distributed processing, production-scale throughput, enterprise RBAC/tenancy, enterprise SOC connectors, autonomous blocking, advanced SOAR, full ATT&CK coverage, threat-intelligence enrichment, arbitrary public uploads, continuous live capture, external AI configuration, deep learning, extra classifiers/anomaly detectors, automated retraining deployment, a frontend/backend framework rewrite and a heavy monitoring stack are not required for the bounded release. CLAUDE.md's broad anomaly ambition does not authorize a new detector contrary to the current user's constrained ML plan.

## 18. Final recommendation, baseline validation and preservation

**First implementation task after this audit: C01 — add the bounded capture-source adapter/manifest around the existing tcpdump pattern**, using an owned FTP control scenario and existing hashing. Its first exit is a complete immutable PCAP plus provenance that `ml.pipeline.offline.run` can consume with ML still blocked. It should not implement a monitoring daemon or frontend capture controls. S01 can proceed in parallel before any shared deployment. Then follow the dependency order in sections 13–14.

Current baseline testing and preservation results are recorded in the [JSON companion](project_readiness_audit.json). No new runtime/test infrastructure is necessary for documentation-only changes. Existing test fixtures may fit disposable tiny forests inside feature-contract tests; **no project RF was trained or retrained**, no source capture was re-extracted for dataset validation, and no operational model was enabled. Historical experiments were not imported or rerun.

Validation results: **368 distinct Python tests and 10 JavaScript theme tests passed; 17/17 session controls and 7/7 saved-capture replays passed.** The broad Python command ran 356 tests in 259.888 seconds: 353 passed and three HTTP tests hit sandbox socket restrictions; those same three passed in 20.652 seconds with localhost permission. The additional 12 Python tests are the FTP unit suite. No test skips or code failures remained. JavaScript syntax checks and product-launcher help also passed. `git diff --check` and 112 new-document consistency/provenance/whitespace checks passed; the preservation comparison found zero changes to the 1,094 pre-existing files. This environment restriction is recorded separately from code failures. Browser smoke and ten-client load/capture-privilege testing are not claimed by this audit; they remain explicit release acceptance work.

Preservation compares a pre-task inventory of 1,094 existing files: complete SHA-256 for 815 files including all source/model/history outputs, historical ML datasets, frozen subset records and partition artifacts; size/mtime for the remaining external data. Frozen record hashes are `868200a3…61e01d` (Capture-9), `2afc7174…12a7d8d` (Capture-3), `16afd2f8…3b678` (Capture-34). The v1 model hash is `085514c8…39a3`, historical RF `0d3712af…f16`; full hashes are in the companion. Capture-49 reservation is included in the protected source/documentation inventory.

Only these two files are created by this task: `documentation/project_readiness/project_readiness_audit.md` and `.json`. All pre-existing user modifications remain in place. No roadmap feature is implemented.
