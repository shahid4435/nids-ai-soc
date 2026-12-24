# Current project status and evidence limits

**24 December 2026 · PeelSight 0.1.2 · controlled single-instance target.**
**Conditionally validated; final rollout acceptance is not closed.** The implemented
product is a bounded, authenticated rule/evidence-to-report SOC application. It is
not a validated general-purpose real-network ML detector or continuously monitoring
service. These knowledge documents make no implementation changes.

Status meanings:

- **Implemented / validated:** code exists and relevant tests/evidence demonstrate
  its stated bounded contract; this is not a security certification.
- **Conditionally validated:** software evidence exists but specified host/network
  acceptance checks or operational prerequisites remain.
- **Blocked:** explicitly unavailable for operational use despite supporting work.
- **Research-only / future:** saved experiments or proposed capability, respectively;
  neither is an operational feature.

## Status matrix

| Area | Status | What works | Remaining limitation |
| --- | --- | --- | --- |
| Capture/intake | Implemented, software validated; fresh-incident repetition conditional | Real bounded tcpdump, immutable classic-PCAP/provenance/hash, authenticated automatic intake; 0/1/many outcomes | OS/interface and FTP test-listener permissions; fresh latest run 0 packets/0 incidents; no continuous capture/upload/PCAPNG |
| FTP evidence/rules | Implemented / validated | Packet/session reconstruction, conservative paired attempts and separate session-co-occurrence rule; 5-in-60 policies, versioned provenance | Plaintext TCP21 only; strict exclusions/finite parser limits; no-alert not Benign and rule hit not intent |
| Incidents | Implemented / validated | Deterministic per-capture alert/session grouping, stable IDs and revision lifecycle | No cross-capture or temporal-only inference; lifecycle CLI only, not approval |
| Investigation | Implemented / validated | Incident→event→session/packet→capture/digest queries, complete related evidence and restored resolution | Incident members only, narrow parser/evidence scope; no raw filesystem HTTP API |
| Observables | Implemented / validated | Normalized deduplicated contextual values, all occurrences/lineage | IOC candidates only; no maliciousness/reputation/domain guessing |
| Timeline | Implemented / validated | Exact capture timestamps, bounds/intervals/unknowns, partial ordering and linked provenance | Clock/original timezone unverified; 256-entry bound; session timings are not exact event times |
| AI analysis | Implemented / validated within deterministic-provider scope | Grounded deterministic claims/context plus guarded audited provider-neutral output and failure states | Current provider deterministic, no actual external LLM/network configuration or demonstrated external-model quality |
| ATT&CK | Implemented / validated, curated subset | Versioned T1110.001 candidate mapping when supported | Not complete ATT&CK/reputation/attribution; confirmation disabled, human review required |
| Analyst review | Implemented / validated | Authenticated HTTP reviewer, exact target/latest-history guards, immutable chained approved/rejected/needs-more-evidence | Decision is not proof of maliciousness or execution approval; standalone trusted CLI reviewer is caller-attributed |
| Response recommendations | Implemented / validated | Three conservative review-bound preservation/log/session-investigation proposals | Requires separate analyst approval, no automatic action/containment/execution |
| Reporting | Implemented / validated | Verified stage inventory, latest review, cross-stage audit, JSON/Markdown artifacts/attachments | Source/review changes invalidate current report navigation; no automatic rewrite/migration, no PDF exporter |
| Dashboard | Implemented / validated | Existing HTML/CSS/JS, scoped 0/many incident workflow, evidence drawer, status, responsive Light/Dark, persisted theme | Local active/Live disabled; no fabricated devices/activity/metrics or arbitrary ingestion/provider controls |
| Authentication/authorization | Implemented / validated | Browser sessions and Basic/PBKDF2, private accounts, admin/analyst/viewer ownership/roles, account CSRF, reviewer binding and protected assets/exports | Loopback/SSH transport and trusted host required; max 32 accounts, browser-managed Basic credentials; no enterprise identity or distinct host-account provisioning automation |
| HTTP/storage bounds | Implemented / validated | Finite connections/body/timeouts/rate/response and aggregate byte/count/reservation guards | Not OS disk quotas or measured sustained ten-user capacity; analysis serialized |
| Persistence/recovery | Implemented / validated within existing format | Atomic fsync publication, process/maintenance locks, interrupted-state recording, committed corruption refusal | Multi-file review/report crash sequences not fully transactional; standalone mutating CLIs require server stopped |
| Packaging | Implemented / validated | 0.1.2 wheel, explicit console commands, Scapy-only runtime/assets/knowledge, clean environment outside checkout | Many current source files untracked; ignored datasets/fixture not shipped; archive exact wheel for existing evidence |
| Preflight | Implemented / validated | Read-only dependency/path/account/storage/assets/config checks; startup then validates committed state | Preflight alone does not verify evidence, port availability or OS capture delivery |
| Supervision | Implemented / host validated | Native macOS GUI-user LaunchAgent, private logs/status, successful clean stop, failure restart and duplicate rejection | Logged-in GUI user required; autoload/login/reboot/headless availability not rehearsed; no Linux native unit supplied |
| Remote access | Implemented procedure, conditionally validated deployment | Real pinned-key restricted SSH forwarding and browser/account security tested on same host | Second-machine route/firewall and distinct forwarding-only OS accounts not validated; no automatic host SSH/TLS gateway setup |
| Backup/restore | Implemented / host validated | Cold full inventory/hash verification, clean atomic no-replace restore, account/evidence/review/report consistency, restart | Stopped healthy workspace and matching wheel/Python patch/Scapy/layout; encryption/off-host retention/scheduling/operator drills remain manual |
| Historical ML research | Completed saved research, not operational | CICIDS RF, adaptive/fixed/sample-size/multiseed work, shift controls, grouped retention/leakage and exploratory candidate gate | Offline mixtures/oracle labels/shared-capture caveats, no live drift/retraining service or zero-day claim |
| Native integration RF v1 | Evaluated, WITHHELD | Nine-feature contract/parity, frozen labelled subsets/partitions, saved fit/predictions/diagnosis | 13.4985% retained-test attack recall, narrow Malicious support and C&C misses; technical parity is insufficient |
| Operational ML inference | **Blocked: `pcap_unvalidated`** | Explicit unavailable status/events and strict fail-closed interfaces | No operational scoring/model loading; historical 78-feature semantics unresolved and native v1 inadequate |
| V2 ML/data gate | Proposed/screened, **blocked** | Requirements, source screening, reserved unacquired H candidate and strict reusable validation tools | No accepted independent C&C development/validation/final groups, controls/contract/performance targets/gate pass/training authorization |
| Deployment readiness | **Conditionally validated** | Clean install→supervision→encrypted browser→retained real capture→report→backup→restore→restart | Fresh FTP-incident repetition, second-machine access, reviewed source release and operating-envelope confirmation remain |

## Phase 1 verification

On 24 December 2026 Tester and Security Reviewer independently accepted N01a
and N01 on `a7df036` plus reviewed uncommitted changes. The scoped regression
passed 146 unique Python and 13 frontend tests (159 total, zero failures,
errors or skips). Three rejected mutations left all 23 historical files unchanged
by hash and modification time. Restart succeeded and an unknown serializer
digest was rejected. Authorized historical exports and network reviews and
reports worked. The FTP control produced 30 sessions, 30 attempts and one each
of `FTP_LOGIN_SESSION_BURST_V1` and `FTP_PASS_FAILURE_BURST_V1`.

Earlier Chrome automation passed on the unchanged dashboard and was omitted
from the final run. These results cover the reviewed paths only. Cross-run
isolation awaits N02. Port-scan and DoS coverage await N03 and N04.
See the [acceptance log](../../CHANGELOG.md) for earlier failures and scope.

## Demonstrated versus pending

The [22 October acquisition comparison](../project_readiness/lo0_acquisition_comparison.md)
records actual direct/adapter `lo0` captures of **136 packets**, each replaying to
six sessions/six attempts/two alerts/one incident. No application fix was necessary;
the earlier empty-PCAP cause was not proven. Do not rewrite that history as either
universal success or a demonstrated ongoing parser bug.

The [23 October supervised rehearsal](../project_readiness/supervised_remote_rehearsal.md)
used a newly installed wheel and clean private workspace. It demonstrated native
SIGINT clean stop, SIGTERM bootout, two unexpected restart checks, duplicate-writer
rejection, real pinned-key same-host SSH restrictions, source/account browser suites
with **120 layout/theme checks and zero errors**, review/report and cold restore.
Final state had **6 runs, 4 incidents, 2 reviews, 6 recommendations and 2 reports**;
all **88 files** retained bytes/modes/mtimes after restore/restart.

Those six runs included a fresh two-second empty capture, replay of the prior real
FTP source and explicitly synthetic controls. The real replay produced six sessions,
six attempts/two alerts/one incident; it was **not a fresh FTP acquisition**.
Fresh listener bind on 127.0.0.1:21 returned permission denied, and cached sudo
authorization was unavailable. Second-machine SSH/firewall access was not exercised.
These are explicit **environmental validation gaps**, not proven implementation bugs.
No root HTTP server or host-permission bypass was used; rehearsal jobs were unloaded.

## Knowledge-package validation

The final post-documentation run passed **700 Python tests, 47 modules,
0 failures, 0 errors, 0 skips**, **393.964 seconds** (396.937 seconds including
loading). It covers operational, access,
concurrency, recovery, capture/intake, backup/supervision, incident/report and
inference/dataset validation tests. The import-time-training historical
`ml/training/test_ddos_generalization.py` was intentionally excluded. This is the
full unit/regression inventory, not a rerun of historical experiments. Existing
temporary toy-model fixtures do not train/modify project model releases.

Theme unit/contrast tests: **10 passed**. Relative Markdown links/local anchors,
new-file whitespace and `git diff --check` pass. All **1,157 preexisting baseline
entries** are unchanged: SHA-256 for small ML/docs/config files, size/mtime for
large/external files. Additional complete hashes of both RF models and all three
frozen Capture-9/3/34 subset record files match their release pins. Only the eight
new knowledge Markdown documents were added; no code, old documentation, partition,
data, model or result was changed. CLI help was checked for deployment, native
service config, capture intake and incident commands. Actual native/SSH/Chrome rehearsal facts
above are inspected **existing evidence**, not fresh host/browser tests in this
documentation task. No new capture, acquisition, model fit or threshold selection
was performed. See [testing commands](developer_guide.md#testing) for reproduction.

## Known prerequisites and evidence gaps

Inspection covered repository inventory, Python structure/syntax, critical runtime
and domain implementations, tests/configuration, schemas/CLI help and saved
data/model/deployment manifests and reports. It did not re-analyze all raw packets,
rerun full extraction/linkage graphs or repeat frozen experiments. Those claims
are supported by their inspected saved artifacts, with limitations retained.

- Authorized interface/BPF access, disposable loopback FTP listener and approved
  traffic generation; readiness/record counts rather than filter counters.
- Approved remote OS identities/keys/host key/firewall, stable GUI-user session,
  same-port client loopback forwarding and individual application accounts.
- Durable private local disk, storage capacity, protected logs and encrypted/off-host
  backups; exact retained installation/release and operator response/revocation plan.
- No sustained ten-user workload, headless boot/login/reboot autoload, Linux service,
  broad-network detector quality, external-AI quality, or third-party security
  certification is established. Current safeguards do not prove those properties.
- Original historical RF fit lineage/generator revision remains unknown; v2 source
  suitability, CTU historical 206 taxonomy and packet membership for deferred sources
  remain unresolved. Capture-49 has no acquired PCAP/annotation hashes and is not an
  accepted holdout. Do not fill these gaps from project descriptions or filenames.
- Raw files and some old rehearsal tools/receipts live in ignored or temporary
  paths and may not be available on another machine. Recorded hashes/counts remain
  historical evidence; release reproduction needs explicit artifact provisioning.
- Git currently omits many working operational sources; no claim is made that the
  latest committed tree alone reproduces the installed application.
- No complete pinned research-environment lock or top-level project license file
  was found. Runtime packaging pins and dataset-specific publisher policies do not
  establish exact historical experiment reproducibility or blanket distribution
  rights; retain environments/source attributions and review release policy explicitly.

The [roadmap](remaining_work.md) provides acceptance tests for each remaining item.
Future live monitoring, arbitrary upload, external AI configuration, autonomous
response and operational RF remain intentionally outside the current release.
