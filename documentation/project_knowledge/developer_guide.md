# Developer and operator guide

Use [architecture](architecture.md) first and the
[deployment runbook](../project_readiness/deployment_runbook.md) for full host,
SSH and backup details. Commands below match release **0.1.2**. Paths beginning
`/absolute/` and uppercase IDs/interface names are placeholders to replace locally.
Run trusted commands as the service OS owner; never run the web server as root.

## Clean installation and setup

The SOC runtime requires Python **3.10–3.14** and Scapy **2.7.0**. Actual host
validation used **macOS/Python 3.14.7**. POSIX filesystem locks/private modes/fsync
are required; Windows/shared network storage are unsupported. Linux operation and
supervision are not host-validated. Research dependencies are separate.

From reviewed source, create and retain a release wheel set:

```sh
python3 -m venv /absolute/build-env
/absolute/build-env/bin/python -m pip wheel \
  --wheel-dir /absolute/release /absolute/PeelSight-checkout
python3 -m venv /absolute/peelsight-env
/absolute/peelsight-env/bin/python -m pip install --no-index \
  --find-links /absolute/release peelsight==0.1.2
/absolute/peelsight-env/bin/python -m pip check
/absolute/peelsight-env/bin/peelsight setup \
  --workspace /absolute/peelsight-workspace --port 8766
/absolute/peelsight-env/bin/peelsight preflight \
  --workspace /absolute/peelsight-workspace --port 8766 --json
```

Build isolation pins setuptools 80.9.0. Download/build dependencies only from an
approved source, verify/archive wheel hashes, and keep that exact environment path.
The wheel includes application/static/knowledge code, not research models/data or
the optional FTP fixture. It can operate outside the checkout. Build from this
actual reviewed working tree: many current source files are not yet tracked in Git.
Do not mistake old ignored `build/` output for the current release.

Choose durable local storage, not `/tmp`, for deployment. Setup creates mode-0700
workspace/private accounts and policy, takes the writer lock and validates existing
state without starting HTTP. It refuses unsafe existing permissions rather than
silently changing them. Repeated setup preserves state; stop the server first.
Preflight is read-only, exit 0 for no FAIL or 2 for failure; warnings are not hidden.
It does not prove full committed-state integrity, bind availability, OS capture
permission or packets. Server startup performs recovery validation separately.
`--require-capture` only upgrades missing tcpdump to failure.

For the remaining examples, `peelsight`, `peelsight-capture` and `peelsight-account`
mean the commands in `/absolute/peelsight-env/bin/` (use their absolute paths or
explicitly add that trusted directory to PATH).

## Authentication and local startup

```sh
peelsight serve --workspace /absolute/peelsight-workspace --port 8766
```

Open **http://127.0.0.1:8766**. Setup initially creates private
`.peelsight-users.json` (hashes/roles) and `.peelsight-local-credentials.json`
(random `operator` password). Inspect the latter **locally**, enter the native
browser Basic-auth prompt and never paste its contents into chat/logs/Git or command
arguments. There is no application login/logout service; browser Basic credentials
are browser-managed. Use separate browser profiles for accounts when appropriate.

Provision individual accounts with interactive password prompts:

```sh
peelsight-account --users-file /absolute/peelsight-workspace/.peelsight-users.json \
  --username alice --role analyst
peelsight-account --users-file /absolute/peelsight-workspace/.peelsight-users.json \
  --username alice --disable
```

Available roles: admin (all resources), analyst (own resources, mutations), viewer
(own resources, no mutations); at most 32 accounts. Disabled users/changed hashes
or roles are checked on the next request. Retain an enabled admin; validate account
changes with preflight. HTTP users must not share the service OS account/filesystem.
Optional external `--users-file /absolute/private/users.json` must be the same
private hashed account file in setup, preflight, serve and service-config. Local
bootstrap passwords are not generated for that external mode.

The browser calls authenticated `/api/bootstrap` for its identity, catalog and
CSRF token. POST needs `X-PeelSight-Token` from that bootstrap, correct JSON/length,
Host/Origin and a permitted role. Token state is not persistent: refresh after
restart/account changes. Do not supply another user's reviewer name or bypass
ownership through a direct run/incident ID. There is no unauthenticated health API.

Repository launch remains compatible:

```sh
venv/bin/python -B -m ml.peelsight.server \
  --workspace /absolute/peelsight-workspace --port 8766
```

Prefer the installed CLI for preflight/deployment. `ml.demo.server` is its reused
implementation, not a separate server to run alongside it.

## Supervision and approved remote access

For a logged-in macOS GUI service owner:

```sh
peelsight service-config --workspace /absolute/peelsight-workspace \
  --directory /absolute/peelsight-service --port 8766
launchctl bootstrap gui/$(id -u) \
  /absolute/peelsight-service/org.peelsight.server.plist
peelsight service-status
```

Config generation does not load/install a host service. Plist/logs are private and
outside the workspace. Restart on unsuccessful exit is throttled to 10 seconds;
clean SIGINT/SIGTERM exits 0 and does not auto-restart. Status is not HTTP health.
Use `launchctl bootout gui/$(id -u)/org.peelsight.server`, wait for process/listener
shutdown, then bootstrap the same reviewed plist to restart. Never use routine
SIGKILL or `kickstart -k`, delete lock files, or leave an auto-restarting job loaded
during maintenance. Shutdown grace is 120 seconds, then normal interrupted-state
recovery applies. GUI login/sleep/reboot availability and optional login-persistence
installation remain operator responsibilities.

Only after an administrator establishes the runbook's **forwarding-only SSH
identities**, exact permitted destination, denied shell/reverse forwarding,
verified host keys and approved firewall route, connect from an approved client:

```sh
ssh -N -T -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -i /private/client/peelsight-key \
  -L 127.0.0.1:8766:127.0.0.1:8766 forwarding-user@APPROVED_SSH_HOST
```

Open **http://127.0.0.1:8766** on that client and still authenticate to PeelSight.
Keep client and server ports equal for existing Host/Origin checks. No wildcard
forward, direct public/LAN HTTP, proxy identity trust or root HTTP service.
Private keys stay outside the repository. Same-host SSH transport/isolation was
validated; second-machine/firewall and separate OS account provisioning are pending
environmental checks. No TLS reverse proxy configuration is shipped or validated.

## Bounded capture and intake

Keep the existing server running against the same workspace. List available
interfaces with `tcpdump -D`; obtain authorized OS access rather than changing
permissions broadly. Then:

```sh
peelsight-capture --workspace /absolute/peelsight-workspace \
  --server http://127.0.0.1:8766 --interface AUTHORIZED_INTERFACE \
  --duration 30 --packet-limit 10000 --byte-limit 8388608 \
  --filter 'tcp port 21'
```

For an approved macOS owned-loopback test, use `--interface lo0` and
`--filter 'tcp and host 127.0.0.1 and port 21'`. Wait for **Capture ready** before
traffic. Use the existing
[disposable FTP control](../project_readiness/bounded_capture_intake.md#reproducible-owned-loopback-traffic),
not a real user's password or a public service. An authorized listener on port 21
may need host administration; the recent rehearsal lacked that binding permission.
Do not change the rule/parser port or threshold to manufacture an incident.

The CLI authenticates/checks workspace identity first, captures to a fresh source,
validates a complete immutable PCAP/provenance, and submits to the existing server.
Its JSON contains source/run/digest/dashboard URL. Intake acceptance is asynchronous;
wait for dashboard `ready` or inspect explicit failure. No incidents is valid and
does not label traffic Benign. Multiple incidents require selecting the intended
incident. Captured evidence never implies broad protocol coverage or ML predictions.

After uncertain submission, inspect the returned run/catalog first. Reuse completed
sources without recapture:

```sh
peelsight-capture --workspace /absolute/peelsight-workspace \
  --server http://127.0.0.1:8766 --submit SOURCE_ID
```

Optional `--credentials-file /absolute/private/alice-credentials.json` is a
service-owned private JSON object containing `username` and `password`; never put
the values on the command line. Defaults use initial local operator credentials.
`--ai-mode mock` means the current deterministic provider; `unavailable` records
that explicit state. It does not select an external AI model. CLI targets loopback
HTTP, rejects redirects/proxies/workspace mismatch and preserves uncertain receipts.

## Investigation, analysis, review and reports

In the browser, select a source/run, wait for completion, then follow Alerts →
Incident → Evidence → Timeline/Observables → AI Analysis → ATT&CK → Analyst Review →
Recommendations → Report. Source refresh is **System → Check service & sources**.
Review packet/session references, scope and timing uncertainty before judgment.
The evidence inspector shows structured records, not a raw filesystem browser.

Analysis/guarded deterministic output and the local ATT&CK candidate are generated
by the same worker. No external provider configuration, calibrated ML confidence
or confirmed maliciousness is implied. A review checks the exact target/history,
binds your authenticated identity, and requires explicit rationale/confirmation.
Choose approved/rejected/needs-more-evidence according to evidence; even approved
does not authorize response execution. Recommendations are three conservative
preservation/investigation proposals. A report requires review, validates all
stages, then offers JSON/Markdown attachments. New review invalidates current report
navigation; prior immutable records remain. Zero-incident runs expose evidence and
coverage information rather than an invented investigation/report.

Trusted local read-only inspection, with actual IDs from the workspace:

```sh
python -B -m ml.incidents list --store /absolute/peelsight-workspace/RUN_ID/incidents
python -B -m ml.incidents show --store /absolute/peelsight-workspace/RUN_ID/incidents \
  --incident INCIDENT_ID
python -B -m ml.incidents timeline --store /absolute/peelsight-workspace/RUN_ID/incidents \
  --incident INCIDENT_ID --saved --text
python -B -m ml.incidents analysis --store /absolute/peelsight-workspace/RUN_ID/incidents \
  --incident INCIDENT_ID --saved
```

Use the installed environment's Python. Other supported incident commands are
`observables`, `ai-analysis`, `attack-mappings`, `review-target`, `reviews`,
`recommendations`, `report`, `status`; inspect `python -m ml.incidents COMMAND --help`
for exact selectors. Mutating standalone commands (`--persist`, `review`, `status`)
are trusted OS tools with caller-supplied identity and **must not run against an
active server workspace**. Use HTTP for authenticated review. Administrative
OPEN→REVIEWED→CLOSED lifecycle is distinct from analyst judgment and has no UI route.

For a separate offline store, `python -m ml.pipeline.offline --pcap FILE --output NEW`
creates evidence, then `python -m ml.incidents create --evidence NEW --output STORE`
correlates it. This does not register an arbitrary upload in the web catalog.
`ml.integration.offline_soc` composes a **single-incident** example with explicitly
supplied judgment; it is not the general 0/many-incident HTTP intake service.

## Backup, restore and restart

Stop capture/tcpdump and all mutating CLI processes. For supervised operation,
**bootout** the LaunchAgent, not just its current PID. Wait for shutdown/lock release.
Use a preexisting private backup parent outside the workspace:

```sh
mkdir -m 700 /absolute/peelsight-backups
peelsight backup --workspace /absolute/peelsight-workspace \
  --output /absolute/peelsight-backups/snapshot-001
peelsight verify-backup --backup /absolute/peelsight-backups/snapshot-001
peelsight restore --backup /absolute/peelsight-backups/snapshot-001 \
  --workspace /absolute/peelsight-restored
peelsight preflight --workspace /absolute/peelsight-restored --port 8766
```

Snapshot/destination must not exist; even an empty restore destination is refused.
Do not run setup on the restore destination first. Preserve matching release,
exact Python patch/Scapy and installation layout. Supply the authoritative external
`--users-file` to **backup** if configured; it is restored privately as the new
workspace's default accounts. Passwords/known external convenience credentials
must still be available to the operator.

Retain the returned manifest SHA-256 separately; verify after copying media.
Backups contain sensitive evidence/accounts even though manifest/logs omit secrets.
Encryption, off-host storage, retention/rotation and periodic drills are operator
responsibilities. No automatic deletion. Healthy snapshots reject non-ready jobs,
failed/incomplete captures, stale reservations, orphan temporary files and corruption.
If refused, preserve an offline whole-filesystem copy and investigate, never delete
partials just to make backup green.

Generate a **new** service configuration pointing to the restored workspace, then
bootstrap only that instance; do not overwrite the old config or run both on one
port. Sign in, verify ownership, capture/evidence hashes, saved reviews,
recommendations/reports, then restart once and repeat. Bytes/provenance remain
historical; supported restoration changes only resolved workspace prefixes, not
saved claims or original source paths. Interrupted jobs become explicit
`interrupted`; corrupt committed state refuses startup. Preserve bytes and restore
a whole verified snapshot or investigate offline, never silently recompute evidence.

## Testing

From repository root, use the existing research-capable `venv` for all tests. The
runtime wheel's Scapy-only environment is not the complete ML test environment.
Focused examples:

```sh
venv/bin/python -B -m unittest ml.peelsight.test_supervision ml.peelsight.test_backup
venv/bin/python -B -m unittest ml.peelsight.test_access ml.peelsight.test_recovery
venv/bin/python -B -m unittest ml.peelsight.test_capture_http ml.demo.test_intake
venv/bin/python -B -m unittest discover -s ml/incidents -p 'test_*.py'
node --test ml/demo/test_theme.mjs
```

Full existing unit/regression inventory, deliberately excluding the historical
import-time training experiment:

```sh
venv/bin/python -B - <<'PY'
from pathlib import Path
import sys, unittest
sys.path.insert(0, str(Path('ml/detection').resolve()))  # legacy sibling imports
modules = ['.'.join(p.with_suffix('').parts)
           for p in sorted(Path('ml').rglob('test_*.py'))
           if p.name != 'test_ddos_generalization.py']
result = unittest.TextTestRunner(verbosity=1).run(
    unittest.TestLoader().loadTestsFromNames(modules))
raise SystemExit(not result.wasSuccessful())
PY
git diff --check
```

`test_ddos_generalization.py` trains at import and has no unit tests. Never use
indiscriminate discovery/import of research scripts. Some legitimate unit tests
fit tiny temporary toy forests; they do not train/overwrite the project RF.
Ignored local artifacts are needed by some tests; inspect any skips rather than
calling a fixture-free run complete. The current checkout passes **700/47 modules**
with **zero skips**. Full run takes several minutes. Socket tests require permitted
localhost networking. No expensive full-capture/linkage/retraining rerun is needed.

The installed wheel has its own check. After the installation commands at the top
of this guide, run it with the installed environment's Python from outside the
checkout:

```sh
cd /tmp && /absolute/peelsight-env/bin/python \
  /absolute/PeelSight-checkout/tools/ci/check_install.py
```

It imports every packaged module, compares every packaged file with the checkout,
runs the three commands, then setup, preflight and one loopback start and stop on a
temporary workspace. Packaged research tools that cannot be imported from an
installed copy are listed with the reason in `tools/ci/expected_install_gaps.txt`.

For browser changes, use existing `browser_smoke.mjs`, `browser_sources_smoke.mjs`
and `browser_access_smoke.mjs`, with a disposable server/Chrome CDP profile and
explicit `PEELSIGHT_URL`, `PEELSIGHT_CDP_URL`, private credentials and prepared
source/account fixture inputs as described in `ml/demo/README.md` and scripts.
They are integration harnesses, not standalone Node unit tests. The main smoke
requires the optional checkout FTP fixture; source/access smokes require their
respective prepared run files. Keep receipts outside the backed-up workspace.
No production browser remote-debugging endpoint should be exposed. Earlier actual
tunneled Chrome evidence is recorded separately from today's documentation tests.

## Troubleshooting

| Symptom | Check/action |
| --- | --- |
| 401 | Correct enabled account; native browser prompt; no shared bootstrap password |
| 403 | Role/reviewer/CSRF/Host/Origin; refresh after restart or account edit |
| Foreign run/incident 404 | Confirm authenticated ownership and incident belongs to that run; do not bypass the boundary |
| 409/429/503 | Active worker, stale review, request/rate/lock capacity; wait and refresh, no automatic mutation retry |
| 507/storage FAIL | Budget/reservations/free disk; stop acquisition and arrange operator archival/capacity; no deletion |
| Startup/recovery refuses records | Preserve all files, inspect exact run and matching release or restore whole snapshot |
| Capture permission/interface/filter error | Authorized tcpdump setup and retained source stderr; HTTP stays unprivileged |
| Empty PCAP with received-by-filter > 0 | Count actual records, inspect listening/traffic timing; filter counters are not saved packets; do not change rules |
| No incident | Check supported plaintext TCP21 coverage and observation/exclusion reasons; absence is not Benign |
| Service retry loop | `service-status` + private logs, bootout before correcting paths/accounts/port; never delete locks |
| SSH unavailable | Approved host keys/OS identities/firewall/GUI service health and equal forward/service ports |
| Backup mismatch/refusal | Exact release/Python/Scapy/layout, complete ready state and private stopped workspace; no silent repair |
| ML blocked | Expected policy; consult diagnosis/v2 gate, not a switch to enable |

## Safe development

1. Record `git status` and a pre-change source/artifact inventory; preserve existing
   user edits/untracked work. Read the module, callers, schema and tests before changes.
2. Reuse pipeline/repository/Investigator/validators and the existing service/API.
   Put a domain change in its domain layer; presentation must not invent detections
   or duplicate evidence logic. Never expose standalone trusted APIs directly.
3. Every new HTTP operation must authenticate, authorize the parent run/source and
   selected incident, enforce role/CSRF/input/response bounds, and use existing
   serialization/storage reservation. Test Alice/Bob, viewer/admin, spoof/stale IDs.
4. Treat persistence/schema/source hash changes as compatibility changes. Define
   versioning, no-overwrite publication, atomic/fsync order, crash behavior and
   backup/restore effects first. No automatic migration/recomputation of saved
   reports or evidence. Source changes can invalidate old provenance; retain releases.
5. Keep raw evidence and original labels immutable; code hash/manifest drift is a
   reason to review lineage, not to edit pins until loaders accept it. Test failures,
   interruption, malformed/corrupt state and repeated execution as well as success.
6. For UI work, retain text-safe rendering, uncertainty, explicit Local/disabled
   Live, theme tokens/contrast, responsive layouts, in-memory draft isolation and
   stale-request guards. Browser state is not security authorization or persistence.
7. Run focused tests, then relevant/full regressions. Check `git diff --check` plus
   new-file whitespace/links. Capture/API tests need no real attack traffic. Real
   host/network claims require separate authorized validation and honest evidence.
8. Compare protected file hashes before/after: `ml/training/`, `ml/data/`,
   `ml/results/`, `ml/models/`, compatibility pins, and frozen external subsets/
   partitions. For large sources record metadata and verify release-manifest hashes
   before release, without expensive re-extraction. Hash trusted model files with
   `shasum -a 256`; expected model pins are in [ML architecture](ml_architecture.md).
   Do not assume `git diff` covers ignored/untracked artifacts.
9. Review the exact diff; record commands/results/limitations and update only
   affected knowledge/runbook/status documents. Do not train, tune, download bulk
   data or alter frozen methods as a side effect of unrelated maintenance.

See [invariants](invariants.md) for the complete preservation checklist and
[remaining work](remaining_work.md) before choosing another milestone.
