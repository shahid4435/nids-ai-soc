# PeelSight architecture and maintenance entry point

Inspected **23 October 2026**, release **0.1.2**. This package describes the current
checkout, not the earlier intended architecture. No runtime code is changed by
this documentation. Deployment is **conditionally validated**; operational PCAP
ML remains **`pcap_unvalidated`**.

Read [status](project_status.md) for the evidence and limits, then use:

| Document | Purpose |
| --- | --- |
| [Developer/operator guide](developer_guide.md) | Installation, commands, tests, troubleshooting and safe changes |
| [Module reference](module_reference.md) | Responsibilities, interfaces, invariants, dependencies and failure points |
| [ML architecture](ml_architecture.md) | Frozen research, native integration model, diagnosis and v2 boundary |
| [Remaining work](remaining_work.md) | Prioritized tasks with prerequisites and acceptance checks |
| [Learning path](learning_path.md) | Twenty steps through the actual implementation |
| [Invariants](invariants.md) | Rules changes must preserve |

The [deployment runbook](../project_readiness/deployment_runbook.md) is the detailed
operator procedure. This package explains its implementation rather than replacing
the runbook or rewriting historical audits. The 20 October readiness/multi-user
audits predate later fixes. Use code, the latest
[supervised rehearsal](../project_readiness/supervised_remote_rehearsal.md), and
[backup validation](../project_readiness/backup_restore_validation.md) when assessing
today's state. An old future-tense comment is not evidence a stage is still missing.

## System and deployment shape

PeelSight is a single-instance Python network-evidence investigation application.
One unprivileged HTTP server and serialized SOC worker use a private local
filesystem workspace. A separate bounded tcpdump CLI may acquire traffic into
that workspace. The browser presents the same persisted evidence and workflows;
there is no parallel frontend security pipeline, SQL service, task broker or
external AI service required by the deployed application.

```mermaid
flowchart TD
  N[Authorized interface] --> C[Bounded tcpdump adapter]
  C --> S[Immutable PCAP and source provenance]
  S --> H[Authenticated existing HTTP intake]
  F[Optional hash-pinned saved FTP fixture] --> H
  H --> W[One SOC worker]
  W --> E[FTP session reconstruction and paired observations]
  E --> A[Existing rule alerts and versioned evidence store]
  A --> I[Alert-seeded incident repository]
  I --> Q[Verified investigation]
  Q --> O[Contextual observables and uncertain timeline]
  O --> D[Deterministic grounded analysis]
  D --> G[Guarded deterministic analysis adapter]
  D --> M[Versioned ATT&CK candidates]
  M --> R[Authenticated analyst review]
  R --> P[Non-executing recommendations]
  P --> T[Validated JSON and Markdown reports]
  UI[Bundled browser UI] <--> H
  H <--> I
  H <--> T
  S -. separate research path .-> X[Native nine-feature extraction and label linkage]
  X --> RF[Evaluated integration RF v1: WITHHELD]
```

**Operational preprocessing is FTP reconstruction, not RF feature extraction.**
The nine-feature native extractor and historical CICFlowMeter path are separate
research/integration tools. Neither is called to score a live or saved capture by
the SOC worker. The `pcap_unvalidated` event explicitly records this boundary.
Only plaintext FTP/TCP21 currently has operational detection rules; unsupported
traffic and absence of alerts are not Benign classifications.

## Repository map

| Location | Actual contents |
| --- | --- |
| `pyproject.toml` | Package 0.1.2, console scripts, bundled static assets/ATT&CK knowledge; Scapy 2.7.0 sole SOC dependency |
| `ml/peelsight/` | Product launcher, accounts, limits, capture/intake, packaging/preflight, backup and native supervision |
| `ml/demo/` | Actual reused HTTP/service implementation and static HTML/CSS/JS; historical internal name, not a second application |
| `ml/pipeline/` | Evidence schema, offline orchestration, directory store, atomic writes and workspace locks |
| `ml/detection/` | FTP capture parsing, session/attempt rules, controls/replays; strict historical detection entry point separately |
| `ml/incidents/` | Correlation, repository, investigation, observables, timeline, analysis, ATT&CK, review, recommendations, reports |
| `ml/integration/` | Single-incident offline composition/audit CLI and integration tests; HTTP orchestration supports 0/many incidents separately |
| `ml/inference/` | Strict historical/native model interfaces and fail-closed historical PCAP compatibility assessment |
| `ml/preprocessing/`, `ml/training/` | Dataset/extractor/linkage tools and frozen-method research/training/diagnostic scripts |
| `ml/data/`, `ml/results/`, `ml/models/` | Ignored local historical data/results and separately versioned integration RF release |
| `data/pcap/`, `data/external/` | Optional FTP fixture, UNSW-NB15/IoT-23/CTU-13 sources, metadata, validations, frozen subsets/partitions |
| `documentation/` | Historical research, compatibility, integration-model, product and deployment evidence; this knowledge package |
| `venv/`, `build/`, `peelsight.egg-info/` | Local environment/build outputs; not authoritative source or durable evidence |

There are **no `backend/`, `frontend/` or `docs/` directories** in this checkout.
Many operational sources/docs are currently untracked; do not assume a bare Git
clone contains this working tree. Large raw data/models/results are intentionally
ignored and excluded from the runtime wheel. The root `conn.log.labeled` has no
operational role; use scenario-pinned manifests rather than its filename as authority.

## Subsystem contracts: input → processing → output

| Subsystem | Input → processing → output | State and validating tests |
| --- | --- | --- |
| Configuration/startup | Absolute private workspace + port + optional account file → read-only preflight → existing service startup/recovery, then loopback HTTP | Workspace policy/accounts; `ml/peelsight/test_deployment.py`, `test_server.py` |
| Capture | Authorized interface/BPF/finite limits → tcpdump readiness and bounded stop → complete immutable PCAP, provenance or explicit failure | `captures/<source-id>/`; `test_capture.py`, `test_capture_intake.py`, `test_capture_http.py` |
| Intake | Verified source + authenticated identity → workspace match, owner checks, storage admission → asynchronous run | `<run-id>/job.json`, source receipt; `ml/demo/test_intake.py`, `test_capture_http.py` |
| Evidence | PCAP → bounded TCP/FTP reassembly, observations, two rules → validated events/session/packet references and blocked-ML status | `<run>/evidence/`; `ml/pipeline/test_offline.py`, FTP unit/controls/replay |
| Incidents/investigation | Verified evidence → alert/session connected components and full evidence chain → 0/1/many incidents and bounded queries | `<run>/incidents/revision-*`; `test_incidents.py` |
| Observables/timeline | Verified incident members → typed deduplication and partial temporal order → candidates/occurrences and evidence-linked time entries | Versioned sidecars; `test_observables.py`, `test_timeline.py` |
| Analysis/AI | Verified sources → deterministic claim/context generation → constrained provider paraphrase or explicit unavailable/error | Analysis sidecar and AI audit artifact; `test_analysis.py`, `test_ai_analysis.py` |
| ATT&CK | Supported findings + pinned local knowledge → conservative selection → T1110.001 candidate or no candidate | Mapping sidecar; `test_attack_mapping.py` |
| Review/recommendations | Exact current target digest + authenticated judgment → chained review and conservative proposals → never execution | Review chain/recommendation sidecars; `test_analyst_review.py`, access/intake tests |
| Reporting | Verified stages/latest review → presentation model and cross-stage audit → JSON/Markdown snapshots/exports | Incident report sidecar, `<run>/reports/`, navigation metadata; `test_reporting.py`, `test_offline_soc.py` |
| Dashboard | Authenticated bootstrap/run APIs → render only verified returned data → investigation and explicit review/report requests | Static assets, volatile browser state; `test_demo.py`, browser/theme suites |
| Operations | Stopped healthy workspace → full hash inventory/copy/validation → cold snapshot/new restored workspace; LaunchAgent wraps same server | Private backup/control directories outside workspace; `test_backup.py`, `test_supervision.py` |

Incident tests above are under `ml/incidents/`; operational tests under
`ml/peelsight/` unless a path is explicit. See the module reference for details.

## Lifecycle, requests and identity

`peelsight serve` runs preflight then `ml.demo.server.main`. `DemoService` acquires
the server workspace lock, validates committed records, marks interrupted jobs
explicitly and creates `ThreadPoolExecutor(max_workers=1)`. Only then does the
loopback `ThreadingHTTPServer` accept requests. SIGINT/SIGTERM closes the listener,
waits for worker shutdown and releases the writer lock. Root service operation is
not part of the supported deployment. The GUI-user LaunchAgent starts the installed
CLI, restarts unsuccessful exits and retains private stdout/stderr; it adds no
authentication or evidence shortcut.

Host and origin checks apply before dispatch. The sign-in form, its assets and
login endpoint precede authentication. Protected routes accept Basic credentials
or a browser session validated against the current account.
Passwords are PBKDF2-SHA256 hashes in a private account file; initial setup also
creates a private local operator credential file. Browser sessions expire after 15 minutes. Bootstrap returns an account/configuration-bound,
process-local CSRF token for mutations. Restart/credential changes require refresh.
Admin sees all; analyst/viewer sees owned runs/sources; viewer cannot mutate.
Unassigned legacy resources are admin-only. HTTP never trusts a reviewer or owner
because a client supplied its name. A review payload's reviewer must match the
authenticated account; stale target/history fails rather than overwriting judgment.

Public HTTP surface is deliberately small:

- GET `/signin`, `/signin.js`, `/signin.css` and POST `/api/auth/login` support browser access.

| Route | Behavior |
| --- | --- |
| `GET /`, `/app.js`, `/style.css`, `/theme.js` | Authenticated allowlisted assets, no directory serving |
| `GET /api/bootstrap` | Current user/token and authorized source/run catalog |
| `POST /api/runs` | Accept `capture_id` and `ai_mode`; admit one asynchronous analysis |
| `GET /api/runs/<run>` | Verified capture/incident presentation; optional authorized `incident_id` |
| `GET /api/runs/<run>/status` | Authorized job progress/failure |
| `POST /api/runs/<run>/review` | Exact fields, authenticated reviewer, current target/history |
| `POST /api/runs/<run>/report` | Generate audited selected-incident report after review |
| `GET /api/runs/<run>/report?format=json` or `markdown` | Authorized attachment from a verified report |

Network run views and HTTP status responses omit local capture and report
paths. Run access checks also apply to downloads. JSON and Markdown downloads
for network incidents carry a path-redaction notice. Their report ID and
digests identify the private source report and its artifacts. They cannot
verify the downloaded bytes. The private workspace retains the original
capture provenance and report snapshot for verification.

No arbitrary path, workspace selection, raw PCAP download, upload, capture launch,
OS command, response execution or external-provider configuration endpoint exists.
Evidence is returned through the authorized run view, not a filesystem URL.
The host capture CLI requires trusted OS/interface access in addition to an
application account. Standalone local incident APIs/CLIs have a trusted-caller
boundary, not HTTP authentication; do not expose them directly to users.

## Workspace, provenance and recovery

```text
<private-workspace>/                    # service-owned 0700
  .peelsight-users.json                 # hashed accounts, private
  .peelsight-local-credentials.json      # bootstrap convenience secret, private
  .peelsight-storage.json               # aggregate admission policy
  .peelsight-*.lock / .peelsight-reservations/
  captures/<source-uuid>/
    capture.pcap                       # published source, read-only
    manifest.json / owner.json / tcpdump.stderr.log
    # failed source instead retains partial/failure diagnostics
  <run-uuid>/
    job.json / source-manifest.json     # progress/owner, immutable source receipt
    evidence/{capture.pcap,records.json,manifest.json}
    incidents/revision-*.json           # chained repository revisions
    incidents/<versioned sidecars>      # observations/timeline/analysis/etc.
    reports/[<incident-digest>/]incident-report.{json,md}
```

Source IDs and run IDs are random 32-hex navigation identities, not evidence
digests. The raw capture identity is `capture:sha256:<digest>`. Canonical record
content produces stable event/incident/derived IDs; code/schema/provenance changes
can intentionally change them. Creation/review timestamps are administrative
metadata and need not match across fresh workspaces.

The shared `atomic_write` helper flushes/fsyncs bytes before replace/no-replace
publication, then fsyncs the parent. Evidence manifests are written last. Incident
revisions/sidecars use fsynced temporary files and no-overwrite hard links; the
service syncs the incident directory at completion/review/report boundaries. This
is not a universal per-sidecar power-loss transaction guarantee. These artifacts
bind parents, policies and source hashes; loaders revalidate them. SHA-256 detects
inconsistency, **not hostile rewriting of an entire trusted store**. Raw captures
remain sensitive even when credentials are omitted from JSON.

Server and capture own separate nonblocking POSIX locks; both may coexist. A shared
directory maintenance lock lets cold backup exclude cooperating writers; budget
and account writes use named locks. These are advisory local-process controls,
not distributed transactions. HTTP state operations use an RLock; one analysis
runs at a time. Never unlink an active lock inode. Process death releases its
descriptors, except a surviving tcpdump child can retain the capture lock.

Startup validates every committed ready run and its evidence/derived/report state.
Running jobs become `interrupted`, retaining bytes; failed/partial captures are
unavailable for intake. Corrupt committed records and orphan run directories
refuse startup, without silent repair/deletion. Multi-file review/report commit
sequences are **not a transaction journal**: certain crashes can require offline
inspection/whole-backup restoration. Standalone mutating incident CLIs are not
coordinated with the active HTTP writer. These are retained limitations.

Cold backup includes private state/evidence and checks a full relative hash inventory,
pinned runtime and source consistency. Restore validates before atomic no-replace
publication into a nonexistent path. Reuse the same wheel/Python patch/Scapy and
layout; cross-version migration is not implemented. Preserve the separate manifest
receipt and protect/encrypt backup media under operator policy. No automatic
evidence deletion, retention scheduler or cloud backup is present.

Key persisted schema names are contracts, not branding to clean up:

| Artifact | Version |
| --- | --- |
| Acquired source / run job | `peelsight-capture-source-v1` / `nids-demo-workspace-v1` |
| Evidence / pipeline | `nids-evidence-v1` / `offline-ftp-evidence-v1` |
| Incident / observables / timeline | `nids-incident-v1` / `nids-observables-v1` / `nids-timeline-v1` |
| Analysis / guarded output / AI audit | `nids-analysis-v1` / `nids-ai-analysis-v1` / `nids-ai-artifact-v1` |
| Mapping / review / recommendations | `nids-attack-mapping-v1` / `nids-analyst-review-v1` / `nids-response-recommendation-v1` |
| Report / backup | `nids-incident-report-v1` / `peelsight-workspace-backup-v1` |

Remote deployment keeps HTTP at `127.0.0.1`; restricted, host-key-verified OpenSSH
forwarding carries browser traffic. The application still authenticates each user.
Host accounts/keys/firewall and GUI-session availability are operator prerequisites.
Same-host encrypted transport was tested; second-machine reachability remains an
explicit validation gap. RF remains unavailable regardless of source or transport.

## Network evidence and platform history

The offline pipeline preserves source identity, timestamps and packet references
through FTP observations and rule alerts. Correlation groups related evidence
into incidents. Analysts can review network incidents and generate reports.
ATT&CK mappings remain candidates. Only supported network observations enter
this path, including PCAP from completed bounded acquisition.

Standalone replay validates the entire classic PCAP before saving evidence.
It rejects incomplete headers, truncated packets, invalid timestamp fractions
and stray trailing bytes. Replay preserves file order even when timestamps
move backwards. Bounded acquisition rejects backwards timestamps.

New FTP evidence records the PCAP's microsecond or nanosecond resolution.
Packet records retain integer epoch nanoseconds and exact decimal seconds.
Both burst rules include observations exactly 60 seconds apart and exclude
those 1 ns farther apart. Packet ordinals preserve capture order, but tied
command and reply times leave direction ordering ambiguous, so pairing
excludes that session. Older bundles without `timestamp_resolution` replay
through the original FTP adapters without inferring missing precision.

From the repository root, check container validation, timing and replay with
the prepared Python environment. Use verbose output to see which saved
capture checks skip when local fixtures are absent.

```sh
./venv/bin/python -B -m unittest -v ml.pipeline.test_offline ml.pipeline.test_exact_time
```

### Standalone port-scan verification (N03)

[N03](../../ml/detection/network_rules/port_scan.py) counts distinct destination
ports in an inclusive time window for each capture, source IP, destination IP
and protocol. Eligible packets are UDP or TCP SYN with ACK, RST and FIN clear.
The first crossing yields a review candidate. Operational alerting remains pending.

The held synthetic evaluation at four ports in one second scored 75% precision
and recall on eight labeled units. Three positives and three negatives were
correct. Authorized activity triggered a candidate and an interrupted scan
was missed. Two units lacked eligible evidence. These results establish
neither production thresholds nor real-world accuracy.

The rule checks reference syntax and consistency within a batch. The provider
must isolate each authorized workspace and run, resolve every packet ordinal
against the retained capture and reject missing or contradictory evidence.
Integer epoch nanoseconds must match both the packet and the capture resolution.

### Retained PCAP observations (NET-01)

Use the [adapter](../../ml/pipeline/network_observations.py) from a source
checkout. The current [wheel configuration](../../pyproject.toml) omits
`ml.detection.network_rules`. Include that package before installed use.
The caller must authorize the run and hold the workspace lock while loading
its N02 bundle and reading the retained evidence.

```python
from ml.pipeline.network_observations import load_observations

batch = load_observations(workspace, run_id, bundle=bundle)
if batch.observations:
    batch.verify(batch.observations[:1], workspace=workspace, run_id=run_id)
    ref, = batch.observations[0].evidence_refs
    packet = batch.resolve(ref, workspace=workspace, run_id=run_id)
```

The adapter checks the manifest, canonical records and raw capture under
`<workspace>/<run_id>/evidence/`. It decodes the complete classic PCAP once.
Limits are 16 MiB per capture, 100,000 packets and 4 MiB of FTP payload.
Invalid framing, missing files, conflicting FTP packet facts or inconsistent
timestamps reject the whole batch. Legacy time fields are checked against
the retained bytes without rewriting the store. Login records are ineligible.

`batch.observations` contains immutable [network-observation-v1](../../ml/detection/network_rules/contracts.py)
packets in file order. Each preserves integer epoch nanoseconds, source
resolution (1 or 1000 ns), captured frame length, observed ports and packet
direction. IPv4-mapped IPv6 addresses normalize to IPv4. TCP retains all
nine flag bits. UDP has no TCP flags.

- Ethernet and Linux cooked v1/v2 support up to two VLAN tags. NULL and LOOP
  are also supported. Only direct outer IPv4 or IPv6 TCP and UDP qualify.
  `batch.exclusions` counts unsupported, fragmented, malformed and incomplete
  records. There is no checksum verification, reassembly, tunnel traversal
  or IPv6 extension parsing.
- References use `capture:sha256:<digest>#packet=<ordinal>`. One-based
  ordinals include gaps. Only eligible packets resolve. Observation IDs
  bind the ordinal to the workspace device and inode and the run ID.
  Replay is deterministic within this scope. Reload after changes or
  relocation. Verification rejects duplicate, foreign and altered rows.
- Synthetic tests pass these packets directly to port-scan, DoS-like and
  host-sweep rules. Connection rate requires confirmed starts. A SYN alone
  cannot establish initiation. Future streaming adapters can reuse the packet
  semantics. NET-01 runs no live stream or operational rules and writes no alerts.

Run the focused synthetic checks from the checkout root with
`./venv/bin/python -B -m unittest ml.pipeline.test_network_observations`.

### Standalone packet concentration (N04)

[N04](../../ml/detection/network_rules/dos_like.py) counts distinct original
packet ordinals by capture, destination IP and protocol, including responses.
It reports the first crossing in an inclusive event-time window. Another
batch starts fresh. Only the evidence provider can verify the packet facts,
bound input size and isolate runs. Preserve NET-01's run scope on replay.

The [synthetic evaluation](../../ml/detection/network_rules/EVALUATION.md)
used eight packets in 1,000,000,000 ns. Of ten held scenarios, eight were
evaluable. Two authorized or routine transfers crossed and two scripted
workloads were missed. One lacked ordinals and one supplied only ICMP.
Packet concentration alone establishes neither service disruption nor intent.
These experimental settings carry no operational accuracy claim.

### Experimental network rule execution (NET-02)

Call [execute](../../ml/pipeline/network_detection.py) explicitly from the
source checkout with the same authorization and lock as NET-01. It validates
settings before evidence access, loads one retained batch, verifies its rows
and runs the enabled local rules against that snapshot. `execute` installs no
defaults of its own. The local service supplies them: see *Service integration*
below. This example uses the
[synthetic evaluation](../../ml/detection/network_rules/EVALUATION.md)
settings solely for replay.

```python
from ml.pipeline.network_detection import execute

def enabled(**minimum):
    return dict(rule_version="1", enabled=True, window_ns=1_000_000_000, **minimum)

config = dict(
    schema_version="network-detection-config-v1",
    experimental=True,
    rules={
        "N03": enabled(min_ports=4),
        "N04": enabled(min_packets=8),
        "HOST_SWEEP": enabled(min_hosts=5),
        "CONNECTION_RATE": enabled(min_connections=4),
    },
)
result = execute(workspace, run_id, bundle=bundle, config=config)
for outcome in result.outcomes.values():
    for candidate in outcome.candidates:
        for ref in candidate.evidence_refs:
            packet = result.batch.resolve(ref, workspace=workspace, run_id=run_id)
```

Supply a dictionary with exactly these four rule IDs. To disable one,
replace its settings with `dict(rule_version="1", enabled=False)`.
Enabled rules require the named minimum and an inclusive window of 1 through
2⁶³−1 ns. Minima range from 1 to the packet cap (100,000), with a lower cap
of 65,536 for ports. Only integers qualify. Invalid settings raise
`ValueError`. Inconsistent retained evidence aborts execution before dispatch.
`parse_config(config)` returns immutable settings. Its `config_id` is the
SHA-256 digest of the canonical sorted JSON, independent of key order.
Keep the settings, run ID, capture ID, source resolution and code revision
together for replay. Windows and first crossings reset on each call.

N03 counts distinct destination ports per source and destination. HOST_SWEEP
counts distinct eligible destination IPs per source. Both separate protocols,
use opening SYNs for TCP and can include UDP replies. N04 measures packet
concentration as described above. CONNECTION_RATE requires explicit confirmed
TCP starts. NET-01 supplies none, so TCP packets yield `insufficient_evidence`
and UDP alone yields `unsupported`.

Each outcome accounts for every original record in `evaluated_count` and
`excluded_count`. Review `limitations` and `result.batch.exclusions` alongside it.

| Status | Interpretation |
|---|---|
| `evaluated` | All records evaluated. An empty candidate tuple means no crossing. |
| `partial` | Some records evaluated, others excluded by the adapter or rule. |
| `insufficient_evidence` | No eligible evidence, including an empty capture. |
| `unsupported` | Traffic outside supported input. |
| `disabled` | Explicitly off. |
| `failed` | Rule raised or returned inconsistent output. No coverage credit or candidates for that rule. |

#### Configuration version 2

`network-detection-config-v2` is version 1 plus three TCP rules, and it requires
exactly those seven rule IDs. `SYN_FLOOD` (`min_requests`) counts connection
requests toward a destination. `STEALTH_SCAN` (`min_ports`, at most 65,536)
counts distinct destination ports probed with NULL, FIN-only or Xmas packets per
source and destination. `LOGIN_PORT_BURST` (`min_requests`) counts connection
requests to ports 22, 23 or 3389 per source and destination. A version 1
configuration still means exactly the original four rules, with the same
identifiers and stored bytes.

#### Service integration

After the supported analysis of a PCAP run, [the local service](../../ml/demo/service.py)
calls NET-03 `publish` with `NETWORK_RULES`, a version 2 configuration, and
stores `network-review-v1.json` beside the run. It passes its own writer lock,
because the kernel refuses a second lock from the same process. A view returns
the review as `network_review` only after `load` replayed it from the retained
capture. A replay reads every packet, so the running service keeps the review it
last verified for a run and shows it again only while the evidence, the settings
and the stored bytes (`fingerprint`) are all unchanged. Any difference, and
every restart, replays it:

| `network_review` | Meaning |
|---|---|
| `null` | The run finished before the rules were connected. |
| `status: verified` | The stored review equals a fresh replay. `review` holds it. |
| `status: unavailable` | The rules could not run on this capture. |
| `status: unverified` | The stored review is missing or no longer equals the replay. Nothing is shown. |

The Alerts page lists the candidates and what each rule checked. None of the
last three states is a clean result, and the page says so. A failure here never
fails the supported analysis. The candidates are not alerts or incidents: alert
conversion, incident grouping, analyst decisions and reports for them are still
NET-03 to NET-06 work. `NETWORK_RULES` holds starting thresholds that were chosen
to stay quiet on short ordinary captures. They are not tuned on real traffic.

Only evaluated or partial outcomes can contain `network-candidate-v1`
findings. Each stays `NEEDS_REVIEW` with unset severity. The executor checks
accounting, references, grouping, timing and represented counts. The fixed
local rules own eligibility and detection semantics. Streaming would need
explicit window state across batches. NET-03 still requires independent
evidence binding, deduplication and alert conversion. No candidates are
persisted and no incidents or response actions are created.

Run `./venv/bin/python -B -m unittest ml.pipeline.test_network_detection`
for isolated synthetic regressions.

### Platform authentication history

`BrowserAuth.login` verifies accounts and may record outcomes in a private,
bounded audit journal. Even with `--web-auth-session`, sealing the journal returns
the user to the overview. It supplies no selectable capture, new run, alert,
incident, ATT&CK candidate or report. Keep journals private because usernames,
endpoint metadata and times can identify users.

`DemoService` and the versioned store and incident adapters recover saved
`auth:` runs as explicitly labeled historical platform audit. The dashboard
excludes them from automatic selection. Authorized readers can open them
explicitly and export existing JSON and Markdown reports. New reviews,
recommendation publication and report generation are forbidden, including
direct legacy review writes. Replay checks the known original serializer
digest against provenance and rejects unknown digests. Preserve the files
in place. A local integrity digest provides no external signature.
