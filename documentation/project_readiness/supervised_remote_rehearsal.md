# Supervised operation and controlled remote-access rehearsal

**23 October 2026 · PeelSight 0.1.2 · macOS · Python 3.14.7 · Scapy 2.7.0**

**Software rehearsal PASS; rollout acceptance remains conditional.** Native
supervision, real encrypted SSH forwarding, authenticated browser investigation,
reporting and cold backup/restore/restart were demonstrated on this host. A fresh
live FTP-incident acquisition and access from a second machine were **not**
demonstrated in this rehearsal. No public/LAN HTTP service was enabled. This is
not an assertion of unattended/headless availability or ten-user load capacity.

The supported commands, SSH restrictions and operator responsibilities are in the
[deployment runbook](deployment_runbook.md). Machine-readable results are in
[supervised_remote_rehearsal.json](supervised_remote_rehearsal.json).

## Implementation boundary

`peelsight service-config` creates a private macOS GUI-user LaunchAgent plist and
private logs, after existing read-only preflight. It wraps the installed
`peelsight serve`; it does not install/load services, edit system SSH policy or
change authentication, authorization, storage, capture or SOC semantics.
`service-status` exposes only a bounded supervisor summary. Existing workspace
locks reject duplicate writers. Explicit SIGINT handling now supplements SIGTERM,
including when a noninteractive parent originally ignored SIGINT. The foreground
and legacy module launchers remain usable.

The plist uses RunAtLoad, unsuccessful-exit KeepAlive, 10-second restart throttling,
120-second shutdown grace, private umask and explicit absolute paths. A clean stop
is not auto-restarted. An invalid configuration can repeatedly fail until an
operator unloads the job; status/logs do not silently repair it. No root server,
login persistence installation or host reboot was used in validation.

## Rehearsal evidence

An offline-built wheel was installed into a **new** environment, outside the
checkout. Fresh setup/preflight generated private account/policy state; launchd
then ran that installation as UID 501. The control files, SSH test keys, browser
profile and receipts were kept outside the evidence workspace and source control.

- Wheel: `/tmp/peelsight-service-wheels/peelsight-0.1.2-py3-none-any.whl`.
- Wheel SHA-256: `8cf4afb1c0e9df4ddae4ba2c6a48d066152dcc17ea89265b3c8084399585741a`.
- Installed CLI: `/tmp/peelsight-service-env/bin/peelsight`.
- Private rehearsal root:
  `/private/var/folders/ld/h1j32_j93mv84ljn16tsq2h80000gn/T/peelsight-supervised-rehearsal-g3ugmval`.
- Source `workspace/`, `backup/`, `restored/`, service logs and private
  `rehearsal-result.json` remain under that root. This temporary location is for
  validation, **not durable deployment or backup retention**.

| Stage | Observed result |
| --- | --- |
| Clean install/setup/preflight | Installed 0.1.2 + pinned Scapy; actual authenticated HTTP startup outside checkout |
| Native supervision | `gui/501/org.peelsight.rehearsal.20261023` started the installed server on IPv4 loopback port 8768 |
| SIGINT | Exit 0, then explicit kickstart successfully served the workspace |
| Unexpected exit | SIGKILL caused automatic restart with a different PID and authenticated HTTP readiness |
| Duplicate job | Separate label/port using the same workspace exited 2 with `Workspace writer already active`; original PID unchanged |
| Graceful stop | launchctl bootout produced clean stop logs, released the workspace and allowed cold backup; restored service also stopped/restarted |
| Committed-state crash/restart | Second unexpected restart retained all committed file bytes/modes/mtimes, reports and account isolation |
| SSH transport | Actual isolated unprivileged sshd, pinned Ed25519 host key, public-key authentication; IPv6 client-loopback listener forwarded to IPv4 backend |
| SSH denials | Wrong identity key, wrong host key, shell session, reverse forwarding and destination port 8769 rejected |
| Tunnel dependency | Closing SSH made the forced IPv6 client connection fail; reopening restored authenticated access |
| HTTP security through tunnel | Missing auth and forwarded-user spoof returned 401; bad Host/Origin 403; account ownership and reviewer spoof tests passed |
| Browser through tunnel | Source/incident and account-switch suites passed; 120 theme/layout checks; zero page/console errors and external requests |
| Investigation workflow | Evidence integrity, timeline/observables, deterministic analysis, versioned ATT&CK candidates, review, recommendations and report verified |
| Backup/verify/restore | Complete cold snapshot verified and restored into a new path; 88 files byte/mode/mtime identical |
| Restored supervision | Restored workspace served through the same tunnel, then bootout/bootstrap and full persisted-state recheck passed |

The SSH test daemon bound **only loopback port 22876**, used the current OS user
because creating host accounts requires administration, and disabled shell sessions
and nonapproved forwarding. It did not change system Remote Login, host PAM policy,
firewall or SSH keys. Application-level Alice/Bob identities were distinct. This
validates the transport restrictions and application isolation, **not** separate
remote OS-account provisioning or a second-machine network route. Test jobs,
tunnels, sshd and headless Chrome were stopped afterward; no permanent host service
was installed.

### Capture results: fresh acquisition versus replay

| Source | Nature | Result |
| --- | --- | --- |
| Fresh two-second `lo0`, TCP/127.0.0.1/21 | Actual bounded acquisition, no listener/traffic | Complete PCAP with **0 packets**, automatic intake, **0 incidents**; no benign verdict |
| Retained authorized real FTP capture | Copied immutable source from the 22 October acquisition; original rehashed unchanged | **6 sessions, 6 attempts, 2 rule alerts, 1 incident**; review and report through SSH |
| Successful FTP control | Existing synthetic fixture | **0 incidents**, evidence still available |
| Unsupported UDP control | Existing synthetic fixture | **0 incidents**, supported-coverage limitation retained |
| Two independent FTP contexts | Existing synthetic fixture | **2 incidents**; selection, isolated drafts, review and scoped report passed |
| Alice-owned FTP source | Existing synthetic fixture | **1 incident**; Alice sees one run, Bob sees none and direct foreign ID returns 404 |

The retained real PCAP SHA-256 is
`b7981e89a0806e4ca0bb3188c74f1e8d6ac49f98c7ea89c0d055586f03156796`.
Fresh source/run identifiers and replay run identifiers are retained in the JSON
companion. No fixture is represented as an independently labelled attack or a
freshly acquired operational detection. Rule alerts and ATT&CK candidates still
require analyst review; no response was executed.

After the browser workflows, the workspace contained **6 ready runs, 4 incidents,
2 reviews, 6 recommendations and 2 generated reports**. Authenticated queries
verified every incident's evidence integrity and each saved report's cross-stage
audit. Alice's ownership, Bob's lack of access, unchanged accounts/reviewer identity,
capture hashes and these aggregate counts survived crash/restart and restore.

The cold backup manifest SHA-256 was
`2cc6873ea2af2f29f65c6abf39a13152629d10432d3bba2fd1153ed95b1d1d23`.
All 88 source/restored files retained bytes, modes and modification times, including
private account configuration and bootstrap credentials. Backup and restored-server
operation did not modify the original workspace. Backup corruption, incomplete
state, overwrite refusal and interrupted-publication cases also passed the existing
backup/recovery regression suites; no new backup format or recovery logic was added.

## Tests and preservation

- **700 Python tests / 47 modules passed** in 398.564 s; 0 failures/errors/skips.
  Includes auth/isolation/concurrency, capture/intake, recovery/locks, backup/restore,
  pipeline/incidents, strict inference and dataset-validation tests. The historical
  `ml/training/test_ddos_generalization.py` is an import-time training experiment,
  not a unit-test module, and was deliberately excluded to avoid retraining.
- Focused supervision/server/deployment group: **23 passed**; includes **10 new
  supervision tests** for safe configuration, duplicate publication, log protection,
  preflight, platform/root guards, status redaction, CLI dispatch and signals.
- Theme unit/contrast tests: **10 passed**. Actual Chrome source/isolation suites
  passed through SSH, including desktop/mobile Light/Dark and disabled Live mode.
- `git diff --check` and new-file whitespace/JSON checks passed.
- Compared 1,152 preexisting baseline entries. Only the intended server signal
  handling, CLI dispatch, release version and deployment runbook changed. Frozen
  data, model artifacts, historical ML and operational SOC processing are unchanged.
  PCAP ML remains **`pcap_unvalidated`**, with no RF loading/training/tuning.

## Remaining operator prerequisites and acceptance

1. **Fresh live-incident repetition:** capture access on `lo0` worked, but binding
   the disposable test listener to `127.0.0.1:21` returned `PermissionError: [Errno
   13] Permission denied`; `sudo -n -v` reported a password is required. No privilege
   or listener-port bypass was attempted. An administrator must arrange that
   loopback-only test listener under approved policy, preferably dropping privilege
   after bind. Follow the existing
   [owned-loopback traffic procedure](bounded_capture_intake.md#reproducible-owned-loopback-traffic)
   with the installed `peelsight-capture`, wait for **Capture ready**, generate six
   rejection sessions, and verify actual packets → evidence → incident → report.
   The previous day's real capture is retained evidence, not this missing repetition.
2. **Remote rollout:** approve/provision forwarding-only OS identities, verified
   host/client keys, SSH service and firewall reachability. Repeat the tunneled
   browser and foreign-resource denial check from a second approved machine.
   The same-host encrypted test does not prove these host/network controls.
3. **Availability/operations:** logged-in GUI service owner, durable private paths,
   compatible pinned runtime, operator log rotation, off-host protected backups,
   monitoring/revocation and restore drills. Reboot/login autoload and sustained
   ten-user load were not exercised. Analysis remains serialized and bounded.
   Existing multi-file review crash limitations/standalone CLI coordination remain
   deferred; corruption continues to fail closed. No HA/enterprise infrastructure.

The software portions of supervision, restricted SSH transport, authenticated
workflows and backup/restore are verified. **Do not mark deployment rollout READY
until the fresh-incident and second-machine host prerequisites are satisfied.**
