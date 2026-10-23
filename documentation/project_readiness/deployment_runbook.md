# PeelSight single-instance operator runbook

Supported startup: the installed **`peelsight serve`** command. It runs the existing
HTTP service and SOC worker; there is no second backend. Target: approximately ten
controlled users, one unprivileged service OS account, one local filesystem workspace,
one server and at most one bounded capture writer. Analysis is serialized; requests
can return busy responses. This is not a ten-job parallel processing service.

## Prerequisites and installation

- Python 3.10–3.14, `venv` and pip. **Validated here: Python 3.14.7 on macOS.**
  POSIX locks/modes/directory fsync are required. Windows and network/shared
  filesystems are unsupported; Linux and other Python versions are not host-tested
  by this milestone. Use a modern browser with `fetch` and `dialog` support.
- Scapy **2.7.0** is the sole third-party SOC runtime dependency. No Node/build
  toolchain, scikit-learn, pandas, model artifact or external AI SDK is needed.
- Live acquisition additionally requires `tcpdump` and authorized OS/interface
  capture permission. It is not installed or granted by setup. The HTTP server
  must never run as root. Follow the existing
  [real-interface procedure](live_dashboard_validation.md) for the authorized host.
- Use a durable local disk with space for the configured admission budget,
  conservative operation reservations and backups. `/tmp` is for validation only.

Build a release once from a reviewed source checkout. Build isolation pins
`setuptools==80.9.0`; runtime resolution pins `scapy==2.7.0` in `pyproject.toml`.
The checkout need not be the current directory:

```sh
python3 -m venv /absolute/build-env
/absolute/build-env/bin/python -m pip wheel \
  --wheel-dir /absolute/release /absolute/PeelSight-checkout
```

Archive the generated PeelSight wheel, Scapy wheel and their SHA-256 checksums in a
trusted release location. Verify checksums before installation/restore. The wheels
contain code, dashboard assets and pinned ATT&CK knowledge; **no raw captures,
datasets, models, credentials or historical experiment outputs** are included.
Preserve the exact installed wheel when retaining evidence: source hashes are
part of provenance, and upgrades can make old derived artifacts fail validation.
No automatic evidence migration/recomputation is performed.

Install into a new environment owned by the service account (do not use sudo pip):

```sh
python3 -m venv /absolute/peelsight-env
/absolute/peelsight-env/bin/python -m pip install --no-index \
  --find-links /absolute/release peelsight==0.1.2
/absolute/peelsight-env/bin/python -m pip check
```

The installed commands work outside the checkout. Keep the environment at its
installed path; virtual environments are not portable by moving directories.
No repository `PYTHONPATH`, developer virtualenv or shell activation is needed.

## Setup, configuration and startup

Choose an absolute, durable, private workspace. Existing roots must be owned by
the service account with mode 0700; symlink roots and unsafe permissions are
rejected. Inspect an old directory before changing its permissions yourself.
Setup never silently chmods, repairs or replaces existing evidence/accounts.

```sh
/absolute/peelsight-env/bin/peelsight setup \
  --workspace /absolute/peelsight-workspace --port 8766
/absolute/peelsight-env/bin/peelsight preflight \
  --workspace /absolute/peelsight-workspace --port 8766
/absolute/peelsight-env/bin/peelsight serve \
  --workspace /absolute/peelsight-workspace --port 8766
```

Open **http://127.0.0.1:8766**. First setup provisions the existing random `operator`
administrator and private `.peelsight-users.json`, `.peelsight-local-credentials.json`,
storage policy, lock and reservation metadata. Inspect the credentials file only
locally to enter the browser's native Basic sign-in prompt. Never paste it into
logs, command arguments, Git or chat. Repeated setup preserves existing accounts
and records. Setup owns the same writer lock and performs existing recovery;
stop the server before repeating setup. It starts no listener.

For externally managed hashed accounts, provide the same **absolute**
`--users-file /private/path/users.json` to setup, preflight and serve. It must already
exist, be service-owned mode 0600, have the existing schema and an enabled admin.
Setup does not generate a local convenience password for external accounts.

Create individual accounts through the existing password-prompting tool:

```sh
/absolute/peelsight-env/bin/peelsight-account \
  --users-file /absolute/peelsight-workspace/.peelsight-users.json \
  --username alice --role analyst
```

Roles, ownership, revocation and private CLI credential handling are unchanged;
see [controlled access](controlled_access_hardening.md). Accounts support at most
32 entries. Administrators see all workspace runs; analysts see their own;
viewers cannot mutate. Do not give HTTP users the service OS account/filesystem.

The private `.peelsight-storage.json` is the configuration for existing aggregate
limits: default 2 GiB, 256 MiB free-space floor, 100 runs, 100 captures and 256 MiB
run reservation. Stop **both** writers before editing this policy. Keep its exact
schema/keys and finite integer values; a run reservation plus metadata must fit
the workspace budget. Preflight rejects incompatible policy/capacity, unsafe
entries and private-file permissions. Count and reservation admission is checked
again per operation. These are software guards, not physical disk quotas.

## Supervised operation on macOS

Release **0.1.2** supports the native **user LaunchAgent** in the service owner's
logged-in GUI session. It launches the same installed `peelsight serve`; no second
backend, root daemon or embedded supervisor is introduced. A graphical login
session is required. This is not an unattended boot-before-login service: logout,
sleep and host reboot affect availability. Linux service supervision is not supplied
or host-tested. Keep the existing foreground command for local maintenance.

After setup/preflight, generate a private configuration outside the workspace:

```sh
/absolute/peelsight-env/bin/peelsight service-config \
  --workspace /absolute/peelsight-workspace \
  --directory /absolute/peelsight-service --port 8766
launchctl bootstrap gui/$(id -u) \
  /absolute/peelsight-service/org.peelsight.server.plist
/absolute/peelsight-env/bin/peelsight service-status
```

Use absolute paths. The installed executable in the current environment is used
by default; `--executable /absolute/peelsight-env/bin/peelsight` selects it explicitly.
If configured, pass the same absolute `--users-file` as setup. A custom
`--label org.peelsight.NAME` must also be supplied to `service-status` and used in
all launchctl commands. Config generation rejects existing plists, unsafe logs,
root operation, failed preflight and a control directory inside/above the workspace.
It does not edit `~/Library`, load a job or change OS permissions.

The agent starts immediately and restarts **unsuccessful exits** with launchd's
10-second throttle. A normal SIGINT/SIGTERM exits successfully and does not trigger
KeepAlive. Startup failures, including a second writer, exit nonzero; inspect
logs and unload a repeatedly failing job before correcting it. The existing
workspace lock and HTTP port bind remain authoritative duplicate protections;
do not create several labels for one workspace or delete its lock files.

For an explicit stop and restart:

```sh
launchctl bootout gui/$(id -u)/org.peelsight.server
# Wait for the old PID/listener to disappear and active work to finish.
launchctl bootstrap gui/$(id -u) \
  /absolute/peelsight-service/org.peelsight.server.plist
```

`bootout` removes the job and sends SIGTERM; the server closes admission and waits
for active workers before releasing its lock. launchd allows 120 seconds before
forced termination. If that limit is exceeded, the existing next-start recovery
rules apply; incomplete work is never promoted to ready. Do not use
`launchctl kickstart -k` for routine restart. A loaded job stopped by a clean
signal can instead be started with `launchctl kickstart gui/$(id -u)/org.peelsight.server`.
Use bootout before backup/restore, upgrades, account/policy maintenance or edits to
the plist, and stop the separate capture writer too. Never rely only on killing a
process while an auto-restarting job remains loaded.

The control directory holds private mode-0600 `org.peelsight.server.stdout.log`
and `.stderr.log`. Status exposes only label/domain/state/PID/last exit code, not
launchctl's raw environment. It is supervisor status, **not HTTP health**; sign in
or request authenticated `/api/bootstrap` separately. Missing/unreadable job status
returns exit 1; config/status validation failure returns exit 2. There is no
automatic log rotation: stop the job and preserve/archive logs under an explicit
operator policy before replacing them. Never truncate evidence to free space.

For login persistence, an operator may install the generated, reviewed plist as
`~/Library/LaunchAgents/org.peelsight.server.plist` (mode 0600, owned by that user),
then bootstrap that path. Keep its absolute executable/workspace/log paths stable.
This task tested explicit bootstrap/bootout; login/logout/reboot autoload is not
rehearsed. Removing a plist alone does not unload an already loaded job.

## Controlled remote access through SSH

The supported remote path is **operator-managed OpenSSH local forwarding** to the
existing IPv4 loopback listener. No LAN/public HTTP binding or gateway header
trust is added. The SSH host must be approved, patched, host-key verified and
reachable only over the intended network/firewall rules. Expose the approved SSH
port, never TCP/8766. No automatic Remote Login enablement, firewall edit, system
SSH configuration change or key installation is performed by PeelSight.

Give remote users individual **forwarding-only OS identities**, separate from the
PeelSight service owner and its private filesystem. An operator should validate the
host's OpenSSH configuration with `sshd -t` before applying a scoped Match block.
The intended restrictions for those identities are:

```text
Match Group peelsight-forwarders
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:8766
    AllowStreamLocalForwarding no
    GatewayPorts no
    MaxSessions 0
    PermitTTY no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitUserRC no
```

This is an operator-reviewed configuration example, not an instruction to replace
the host's whole sshd configuration. Preserve required host/PAM policy and other
administrative access; check local OpenSSH support and effective settings. Group
creation, account restrictions, trusted public-key provisioning/revocation and
sshd service management remain host-administrator responsibilities. `MaxSessions 0`
denies shell/subsystem sessions while permitting forwarding. Permit only the exact
IPv4 destination above; reverse and arbitrary-destination forwarding must fail.

On each approved client, verify the server host-key fingerprint out of band and
provision its known_hosts entry first. Keep the private key outside Git. Then:

```sh
ssh -N -T -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -i /private/client/peelsight-key \
  -L 127.0.0.1:8766:127.0.0.1:8766 forwarding-user@APPROVED_SSH_HOST
```

Open **http://127.0.0.1:8766** on that client. Local and server ports must match the
configured service port to preserve existing Host/Origin checks. Bind the client
forward explicitly to loopback; never `0.0.0.0`, wildcard or `-g`. No public HTTP
URL or arbitrary reverse proxy is supported by this procedure. Plain HTTP travels
only on the endpoint loopbacks inside an authenticated encrypted SSH connection;
client/host OS accounts remain trusted boundaries. Other local host users must
still pass PeelSight authentication. Use the application's individual account
in the browser: SSH identity/forwarded headers confer no application authority.
Administrator visibility, analyst ownership, viewer restrictions, CSRF and trusted
reviewer identity continue unchanged. Closing the tunnel removes remote access;
an SSH process that remains alive is not proof the application is healthy.

The rehearsal used an isolated unprivileged sshd on this host's loopback with pinned
keys and an IPv6 client-loopback forward to the IPv4 backend. This exercised real
encryption, authentication and restrictions without changing host Remote Login.
It does **not** establish reachability/firewall policy from a second machine.
Before remote rollout, repeat browser/account isolation on an approved client
through the deployed host's forwarding-only identities. Do not ship rehearsal keys
or assume the test daemon is an installed production service.

## Diagnostics and logs

`peelsight preflight ... --json` emits `peelsight-preflight-v1` with **PASS/WARN/FAIL**;
exit 0 means no FAIL, exit 2 means configuration/environment failure. No password,
hash, token, request body or evidence contents are printed. Checks cover Python,
POSIX, Scapy version/import, absolute/private/writable workspace, port range,
account schema/enabled admin, policy/capacity/free space, dashboard assets, pinned
knowledge and `tcpdump` discovery. `--require-capture` makes missing tcpdump FAIL.
Finding tcpdump **does not prove** OS capture permission or packet delivery.

Preflight is read-only and does not take the server writer lock or validate all
committed records. Its recovery WARN states this limit. `serve` repeats checks,
then the existing service owns its lock, validates committed records and applies
deterministic interrupted-run recovery **before accepting traffic**. Actual port
availability is checked at bind; collision/configuration errors exit cleanly.
There is no unauthenticated health endpoint: successful browser sign-in or an
authenticated `/api/bootstrap` request verifies HTTP health. Do not put passwords
in shell command arguments for health probes.

Startup prints the local URL and mode; stderr contains JSON event lines with UTC
time and bounded context. Events cover server start/stop, configuration/setup
failure, workspace refusal, interrupted recovery, intake completion/failure and
HTTP response status. HTTP logs deliberately omit targets/query strings, headers,
bodies, reviewer rationale and evidence. Auth failures appear as 401, throttling
as 429; valid authentication uses the existing account-bound CSRF token for
mutations. Error events identify the category/exception class, not arbitrary
exception contents. Inspect preserved local job/source diagnostics for details.
The capture CLI retains its existing JSON result/error contract and readiness
message; its source directory retains tcpdump diagnostics. Protect/rotate operator
logs outside the evidence workspace; log rotation is an operator responsibility.

## Normal acquisition and investigation

Run capture as the authorized, unprivileged service account while the server is
running, using the same workspace and URL:

```sh
/absolute/peelsight-env/bin/peelsight-capture \
  --workspace /absolute/peelsight-workspace --server http://127.0.0.1:8766 \
  --interface AUTHORIZED_INTERFACE --duration 30 --filter 'tcp port 21'
```

Use an explicitly authorized filter. Defaults remain bounded to 100,000 packets,
16 MiB and at most 300 seconds; existing reconstruction limits apply. Generate
test traffic only after the CLI confirms listening. The CLI authenticates before
capture, publishes immutable capture/provenance and automatically submits intake.
It returns a run/dashboard reference while processing may still be running.
Use the dashboard status to verify completion. Zero incidents is a supported
result, not a benign classification; rule alerts still require analyst review.
No unsupported traffic is converted into invented evidence.

For individual CLI identities use a private 0600 `--credentials-file` as described
in controlled access. After uncertain submission, inspect the run first and use
`--submit SOURCE_ID` to reuse a completed source; do not blindly create new jobs.
The optional repository FTP fixture is **not shipped in the wheel** and may appear
unavailable on a fresh installation. Actual acquired sources populate the existing
catalog; no synthetic capture or substitute is generated by setup.

Investigation → evidence/timeline/observables → deterministic analysis → versioned
ATT&CK candidates → authenticated review → recommendations/report uses the same
existing workflow. PCAP RF remains `pcap_unvalidated`, response execution and
continuous monitoring remain unavailable. The Live UI control stays disabled.

## Shutdown, restart, backups and recovery

1. Stop admission and let current work finish where possible. Stop a bounded
   capture with its normal terminal interrupt; inspect its preserved receipt/status.
2. Ctrl+C or **SIGTERM** the foreground server; it closes the listener and waits
   for active analysis before releasing its lock. Do not use SIGKILL normally.
3. Restart with the **same release**, account configuration, workspace and port.
   Committed records/reviews/reports and ownership are validated and preserved.
   Running jobs left by process death become `interrupted`; they are not promoted
   to ready or resumed through unverified partial output.

The supported cold snapshot commands are available starting with **0.1.1**. Stop
the server, capture (including child tcpdump), account CLI and any other trusted
mutating CLI first. The backup operation excludes cooperating writers with a
directory maintenance lock and also checks existing named writer locks (including
an inherited capture lock). It reads the original workspace without starting
recovery there. New writers fail cleanly during maintenance. Normal server and
capture writers can still coexist outside maintenance. Upgrade all participating
commands to the same release; stop older/uncoordinated tools yourself.

Create an existing private backup parent owned by the service account, outside the
workspace; **the selected snapshot destination must not already exist**:

```sh
mkdir -m 700 /absolute/peelsight-backups
/absolute/peelsight-env/bin/peelsight backup \
  --workspace /absolute/peelsight-workspace \
  --output /absolute/peelsight-backups/snapshot-001
/absolute/peelsight-env/bin/peelsight verify-backup \
  --backup /absolute/peelsight-backups/snapshot-001
```

Use `--users-file /private/path/users.json` on **backup** if that is the server's
configured account file; this configuration is not inferred. The authoritative
external file is included privately and is restored byte-identically as
`<new-workspace>/.peelsight-users.json`, so normal startup uses the same identities
without an external path dependency. If a different local default account file
would be shadowed, backup refuses the ambiguous configuration. Resolve it explicitly
while stopped; no automatic merging, credential rotation or overwriting occurs.
An external credential convenience file is not implicitly discovered/copied; retain
known account passwords/private CLI credentials separately as needed. All files
already inside the workspace, including its bootstrap credentials, are copied.

Backup produces a private directory containing `workspace/`, `manifest.json`,
`manifest.sha256` and, only when applicable, `users.json`. The manifest records
relative paths, exact file sizes/SHA-256/mtime, directory/file modes, counts, schema,
Python/Scapy and runtime code/asset hashes. It contains **no credential values,
password hashes, tokens, raw evidence contents or original absolute workspace path**.
Snapshot file payloads are mode 0400 beneath private directories; original modes
are reapplied only to restored copies. The payload still contains sensitive raw
evidence and credentials: encryption/access restrictions are your responsibility.

Backup validates a staged copy with existing preflight, capture, recovery,
incident/review/recommendation/report and digest validators; it checks the original
inventory again before atomic no-replace publication. Verify independently checks
the complete inventory, every file hash/size/mtime, manifest checksum and matching
runtime, read-only. It does not start a service on the backup. Retain the command's
`manifest_sha256` receipt **separately** and compare it when recovering from other
media (for example with `shasum -a 256 snapshot-001/manifest.json`). Co-located
hashes detect damage, not hostile rewriting of the whole backup; no signature or
encryption service is supplied. Do not copy just reports or just `job.json`.

Restore with the matching release, exact Python patch version and Scapy version,
into a **nonexistent** path under an existing private parent (even an existing
empty workspace is refused). Never run setup on that destination first:

Keep the same installation layout and external reference availability as well.
Saved report audits can include historical compatibility-assessment diagnostics;
a research checkout and a packaged runtime may expose different reference assets.
This workflow validates restoration within the same deployment layout, not migration
between those layouts. Incompatible replay fails closed without rewriting reports.

```sh
/absolute/peelsight-env/bin/peelsight restore \
  --backup /absolute/peelsight-backups/snapshot-001 \
  --workspace /absolute/peelsight-restored
/absolute/peelsight-env/bin/peelsight preflight \
  --workspace /absolute/peelsight-restored --port 8766
/absolute/peelsight-env/bin/peelsight serve \
  --workspace /absolute/peelsight-restored --port 8766
```

Restore verifies the backup, stages a full copy, preserves bytes/modes/mtimes,
revalidates application state and the backup, then publishes the whole workspace
using an atomic no-replace rename. A destination appearing concurrently is refused,
including an empty directory; nothing is replaced. macOS `renamex_np(RENAME_EXCL)`
is host-tested; Linux `renameat2(RENAME_NOREPLACE)` is implemented but not host-tested.
Other platforms/filesystems without that primitive fail; there is no unsafe fallback.
At least the copy size plus 64 MiB free headroom is required, in addition to normal
workspace preflight limits. Operations stream files; 100,000 entries and a 32 MiB
manifest are the current snapshot bounds. No compression/deduplication is provided.

After startup, sign in with the same accounts, check another account cannot see an
owned run, open saved incidents/evidence/timeline/reviews/recommendations, and export
a saved report. Restart once and repeat these checks before exposing the instance.
Current-run evidence is resolved from its restored sibling store, with both original
records and PCAP digests verified; it never falls back to a corrupt/missing local
copy's old absolute source. Recorded absolute provenance/report references remain
unchanged historical references. Recovery permits only the workspace prefix of
report export locations to change; actual restored exports and all other audit
fields remain validated. Existing evidence/incident/analysis/report JSON is not
rewritten to relocate it. Browser tokens refresh after process restart; passwords,
roles, ownership and persisted reviewer identities remain unchanged.

Healthy snapshots intentionally **refuse** non-ready jobs, pending reservations,
unpublished `.atomic-*` or incident revision/sidecar/review temporary files,
incomplete/failed captures, corrupt committed state,
unreadable files, symlinks, hard links or special entries. They do not silently
discard or repair that evidence. Preserve an offline whole-filesystem copy and
investigate retained partial state rather than deleting it to obtain a green backup.
Failed/interrupted backup/restore leaves hidden `.peelsight-backup-*` or
`.peelsight-restore-*` staging beside the intended destination; an incomplete
destination is never published. Inspect/quarantine these private directories
manually; never serve them, blindly retry over them or delete live evidence. A
crash after successful publication can leave a valid destination despite an
uncertain CLI result: verify it before choosing a new destination. OS access times
may change on reads; protected bytes, modes, mtimes and evidence records do not.

Scheduling, encryption/key custody, off-host copies, retention and restore drills
remain operator responsibilities. Keep multiple known-good generations and a
pre-upgrade snapshot plus its matching release; verify after copying to backup
media and rehearse restore periodically. Establish retention appropriate for the
sensitivity/volume of network evidence. Only retire older backups after a newer
generation is verified/restored and an operator explicitly approves retention;
there is **no automated deletion** or cloud/enterprise backup agent.

See [backup/restore validation](backup_restore_validation.md) for demonstrated
results and retained limitations.

Never delete lock files to bypass an active writer. Never silently repair committed
records or delete evidence to regain capacity. Retain failed/unpublished files for
inspection. Corrupt committed records, orphan run directories and inconsistent
multi-file review/report state fail closed; restore a verified complete backup or
investigate offline. A retained tcpdump child can still hold its capture lock.
Use one service as the active incident writer; standalone mutating incident CLIs
are not coordinated with it.

## Common failures and supported boundaries

| Symptom | Required operator action |
| --- | --- |
| Missing/wrong Scapy or missing asset/knowledge | Reinstall the verified wheel set into the intended virtualenv; do not install research dependencies to mask it. |
| Workspace/private-file FAIL | Check ownership, absolute paths, mode 0700/0600 and symlinks. Inspect before explicitly correcting permissions. |
| Writer already active / address in use | Use the existing server, stop it cleanly, or choose a different workspace/port. Never remove its lock inode. |
| No enabled admin / malformed accounts | Restore/inspect the private account configuration offline; don't disable authentication. |
| 401 / 403 / 404 | Check individual credentials/role/ownership; unauthorized IDs remain hidden. Reload after credential or role changes. |
| 409 / 429 / 503 | Wait for current analysis, rate window or request capacity; refresh stale review context. Do not bypass serialization. |
| 507 / storage FAIL | Stop new acquisition, inspect capacity/policy/reservations and arrange supervised archival or larger storage. No automatic evidence deletion. |
| Capture permission/filter/interface error | Inspect source diagnostics and the authorized OS capture setup. Do not run the HTTP server as root. |
| PCAP has zero packets | Inspect PCAP record count and tcpdump listening/traffic timing; received-by-filter counters are not PCAP packet counts. |
| Recovery refuses corruption | Preserve all bytes; inspect offline or restore a whole verified backup with the matching release. |

Remote controlled users require the forwarding-only SSH path above; keep the
backend on loopback and preserve Host/Origin and authorization checks. Native user
LaunchAgent configuration/status is supported; host account/login/SSH policy,
strict disk quotas, log rotation, backup automation and host patching remain
operator work. TLS reverse-proxy deployment is not configured or validated here.
No public/LAN plaintext service, HA, shared multi-host storage, arbitrary uploads,
external AI configuration or operational RF capability is claimed. Multi-file
review crash recovery and coordination of trusted standalone mutating CLIs remain
the previously documented deferred issues; this packaging milestone does not solve
them or migrate evidence schemas.

Legacy repository launch remains compatible:
`python -B -m ml.peelsight.server --workspace /absolute/workspace --port 8766`.
The supported installed path above adds read-only preflight before this same
implementation; it is the deployment path to use for new operators.

See [supervision/remote rehearsal](supervised_remote_rehearsal.md) for the actual
0.1.2 results. Fresh capture with no qualifying activity and retained real-traffic
replay are distinguished there. A fresh FTP incident requires an authorized local
FTP test listener on port 21; this host refused an unprivileged bind and had no
cached administrator authorization. Use the approved
[real-interface procedure](live_dashboard_validation.md), start its disposable
loopback-only listener under operator control, then generate six failed sessions
only after capture readiness. Keep the HTTP service unprivileged. No SSH encryption
test or retained replay substitutes for that fresh live-incident validation.
