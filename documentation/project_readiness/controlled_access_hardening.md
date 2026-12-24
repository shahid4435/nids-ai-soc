# P0 controlled-access hardening

22 October 2026. Extends the existing loopback server, service and directory store;
no separate SOC pipeline, authentication service or database was introduced.
The [multi-user audit](controlled_multi_user_readiness.md) remains a historical
baseline. This document records the implemented controls and their scope.

## Accounts and transport

Protected pages, assets and APIs require Basic authentication or a valid browser
session. The sign-in page, scripts, stylesheet and login endpoint are accessible
before authentication. Passwords
are individually salted PBKDF2-HMAC-SHA256 hashes (600,000 iterations). A private
account file supports up to 32 accounts, intended for approximately 10 users.
Each account gets a distinct mutation/CSRF token, bound to its current credential
and role record. A token from another account is rejected. Password changes,
disablement and role changes apply at the next request authentication; already
authorized in-flight operations may finish. Validated-credential caching is
bounded and keyed to the current account record, not a stored plaintext password.

The server **still binds only 127.0.0.1**. Basic credentials are not encrypted by
HTTP itself. Use a dedicated host/service account, and an encrypted SSH tunnel for
remote users, or an explicitly configured TLS/authenticated gateway. No public
listener, forwarded-identity trust or TLS gateway is installed here. Do not relax
Host/Origin checks or publish plaintext Basic authentication on a LAN/Internet.
Basic clients can use the native prompt. The separate `/signin` form uses a
login CSRF token, origin checks and shared throttling. Session cookies use
HttpOnly and SameSite=Strict with a 900-second lifetime. The server limits
sessions to 64 and rechecks the account fingerprint and enabled state.
Browser outcomes remain platform audit data even in teacher mode.
Ordinary HTTP users must not receive the service account's shell/filesystem access
or generated operator credential file. SSH access should be forwarding-only with
separate OS identities, or use an approved gateway; sharing the service OS account
would bypass the application boundary.

Start normally, as the unprivileged account owning a new private workspace:

```bash
venv/bin/python -B -m ml.peelsight.server \
  --workspace /tmp/peelsight-workspace --port 8766
```

First start provisions an unpredictable `operator` administrator password in
`<workspace>/.peelsight-local-credentials.json` (0600), plus the hashed account
configuration `<workspace>/.peelsight-users.json` (0600). Inspect the credentials
**locally**, not in shared logs or chat, then enter them at the browser prompt.
The server never prints the password. This private plaintext convenience file is
for the trusted OS operator/CLI only; it is not downloadable over HTTP. Use
`--users-file /private/path/users.json` to supply an existing private account file
instead of provisioning a local operator. No unauthenticated compatibility mode exists.

Add an individual analyst with the existing service still running:

```bash
venv/bin/python -B -m ml.peelsight.access \
  --users-file /tmp/peelsight-workspace/.peelsight-users.json \
  --username alice --role analyst
```

The CLI prompts twice for a password (at least 12 characters); passwords are not
command arguments. Supported roles: `analyst`, `viewer`, `admin`. To revoke:

```bash
venv/bin/python -B -m ml.peelsight.access \
  --users-file /tmp/peelsight-workspace/.peelsight-users.json \
  --username alice --disable
```

Repeating account creation rotates the password/role. If rotating `operator`, its
old local credentials file is intentionally not rewritten with a supplied secret;
update a private CLI credentials file explicitly. Basic authentication has no
application logout cookie: close the browser session/profile to clear browser-held
credentials; disabling/rotating an account revokes subsequent server access.

## Authorization and reviewer identity

- New HTTP-created runs have server-assigned owner metadata in `job.json`.
  Acquired-source ownership is stored separately in a private `owner.json`; PCAPs,
  acquisition manifests and evidence schemas/digests are unchanged.
- Analysts can enumerate, investigate, review, generate reports and export **only
  their own runs/sources**. Every incident, analysis, observable, timeline,
  recommendation and report view remains behind that run authorization check.
  Selecting another valid ID is insufficient; unauthorized records return 404.
- Viewers can read their own authorized records but cannot analyze, review or
  generate reports. Administrators are explicitly authorized across the workspace.
  No implicit sharing/team grants are added. Role downgrade can make an existing
  owner read-only; ownership is not inferred from endpoint names or evidence.
- Existing unassigned runs and sources are **administrator-only**. They are not
  silently assigned, rewritten or exposed to newly created analysts. For historical
  work, continue with the operator/admin account. Corrupt ownership metadata fails
  validation instead of making records public.
- Review payload names must equal the authenticated account. The UI displays that
  name read-only and submits the authenticated name. Supplying another reviewer
  name is rejected, even for administrators. Existing append-only review records,
  target hashes and judgment/response semantics remain unchanged. Historical CLI
  reviews retain their original caller-attributed semantics.
- Browser drafts, selection and evidence caches are cleared if a different account
  or role is adopted on reconnect. Drafts are never a server authorization source.

## Capture intake and evidence protection

The standard capture command still uses the running server. It automatically uses
the private local operator credentials unless `--credentials-file` selects a
different private JSON file containing `username` and `password`. Do not pass
passwords on the command line. The CLI checks the authenticated identity before
capture; a new source is assigned to that account. The viewer role cannot capture
through this workflow. Legacy unassigned `--submit` sources require an administrator.

```bash
venv/bin/python -B -m ml.peelsight.capture_intake \
  --workspace /tmp/peelsight-workspace --server http://127.0.0.1:8766 \
  --credentials-file /private/path/alice-credentials.json \
  --interface lo0 --duration 30 --filter 'tcp and host 127.0.0.1 and port 21'
```

The HTTP surface still has no arbitrary uploads, filesystem paths, raw-PCAP
download, workspace selection, shell or capture-start endpoint. Four allowlisted
assets and existing SOC routes remain. Redirects/proxies cannot carry CLI
credentials elsewhere: intake is direct loopback only and does not follow redirects.

New workspace/run/evidence directories are 0700; copied raw evidence PCAPs and
mutable records/exports are 0600. Acquisition files retain existing read-only
publication inside their private source directory. Symlink or incorrectly owned/
group-readable existing workspace roots are refused, **not silently chmodded**.
An operator must inspect an old workspace before explicitly restricting its root
to 0700. Existing protected datasets/evidence are not rewritten by startup.
Anyone controlling the service OS account can still edit local files or run
trusted library code; HTTP accounts must not receive that filesystem privilege.

## Finite request and storage guards

| Guard | Default behavior |
| --- | --- |
| Connections | 16 request threads maximum; overload returns JSON 503 with Retry-After. |
| Input | 10-second absolute input deadline plus socket timeout, including incomplete/slow headers or bodies. No partial JSON is accepted. |
| Service lock wait | At most 15 seconds before 503. Existing one-worker analysis admission still returns 409 when busy. No second writer is started. |
| Framing | Headers at most 16 KiB; one Content-Length for POST; JSON body at most 32 KiB; Transfer-Encoding and GET bodies rejected. |
| Request rates | 300 authenticated requests/account/minute; 30 failed logins/peer/minute. Bounded tracking; excess returns 429. A shared loopback peer can temporarily throttle failed sign-ins for all local clients. |
| Response | 32 MiB serialized response guard, returning explicit 503 on excess. No partial evidence is substituted. |
| Workspace policy | 2 GiB admission byte budget; 256 MiB free-space floor; 100 run directories and 100 capture directories, including failed/interrupted records. |
| Reservations | Conservative 256 MiB/run, 16 MiB/review, 32 MiB/report and capture byte-limit plus metadata reserve; server and capture share a short cross-process admission lock. |

The private `.peelsight-storage.json` records the actual policy. Stop writers and
inspect/change this file explicitly to adjust limits, keeping the validated key
set and finite nonnegative integer values. Writers pin the policy; changing it
during operation causes further budget checks to fail until restart. No HTTP
endpoint can increase limits or choose another workspace. Catalog size is bounded
by the run/capture count limits, rather than introducing another pagination API.

Storage admission refuses new work before its directory is created when counts,
reserved capacity or free space are insufficient (HTTP 507 / explicit CLI failure).
Byte/free-space checks run at capture polling and processing/mutation stage
boundaries. **This is a software admission/monitoring guard, not a kernel disk
quota:** an in-flight write/stage can exceed a byte threshold before the next
check. Its partial output is preserved and further processing/admission stops;
committed evidence is not pruned. Use an OS/filesystem quota if a strict physical
disk cap is required. Count caps and serialized admission are enforced before new
resources are created. Supervised retention, backups and free-space monitoring
remain deployment responsibilities; `/tmp` is only for validation.

Reservation recovery only clears admission metadata for the kind of writer whose
existing process lock has been acquired. It never deletes PCAPs, jobs, committed
records or partial evidence. Existing startup corruption checks remain fail-closed.

## Preserved boundaries and P1 items

No RF integration is enabled; status stays `pcap_unvalidated`. Models, frozen
datasets, experiments, rules/thresholds, correlation, investigation and AI/ATT&CK
engines are unchanged. Raw/record/receipt integrity and existing report semantics
remain authoritative; access metadata is not security evidence or a dataset label.

P1 remains: multi-file review/recommendation commit recovery (MU-05), coordination
of trusted standalone mutating CLIs (MU-06), and repository-wide report invalidation/
stale-page notifications (MU-07). Use one service as the active workspace's writer;
do not mutate its incident repository through a separate CLI. No distributed
storage, OAuth, multi-process workers, autonomous response or additional milestone
was introduced. No claim of sustained ten-user capacity or public-network
deployment certification follows solely from the focused concurrency tests.

## Verification

- Full automated suite: **660 tests passed in 271.247 seconds**, including
  authentication, account revocation/rotation, ownership, reviewer spoof rejection,
  protected paths, request bounds, storage limits, recovery, evidence, SOC/ML
  contracts and ten separately authenticated users. The historical
  `test_ddos_generalization.py` is an experiment that trains on full datasets at
  import and was deliberately excluded. The standalone FTP suite's existing
  `ml/detection` import path was provided. Existing ML unit fixtures remained
  temporary; no deployment/research model was retrained or replaced.
- Browser: two complete authenticated workflows, 40 page/theme checks; source
  regression with zero/multiple incidents, scoped review/report and 120 layout
  checks; separate Alice/Bob ownership, reviewer spoof and account-switch cache
  clearing checks. All passed with zero page exceptions. Theme suite: **10 passed**.
- A pre-hardening real-loopback evidence store and all saved sidecars still
  validated read-only: 6 sessions, 6 attempts, 2 alerts, 1 incident; all 11 files
  remained byte-identical. Acquisition was not repeated for this access-control task.
- The [machine-readable implementation record](controlled_access_hardening.json)
  contains exact changed paths and preservation results. `git diff --check`, new
  file whitespace, Python syntax and JavaScript syntax checks passed.

Run the full automated tests without importing the historical experiment:

```bash
PYTHONPATH=.:ml/detection venv/bin/python -B - <<'PY'
import unittest
from pathlib import Path
modules = ['.'.join(p.with_suffix('').parts)
           for p in sorted(Path('ml').rglob('test_*.py'))
           if p.name != 'test_ddos_generalization.py']
result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromNames(modules))
raise SystemExit(not result.wasSuccessful())
PY
```

Browser regression uses the existing Chrome/CDP procedure in `ml/demo/README.md`
with `PEELSIGHT_CREDENTIALS_FILE` pointing to a private credentials file. The
additional `browser_access_smoke.mjs` expects a disposable workspace containing
Alice/Bob credential files and `browser-runs.json` with an Alice-owned run, matching
the source regression's pre-created-fixture pattern. Set
`PEELSIGHT_ACCESS_WORKSPACE`, `PEELSIGHT_URL` and `PEELSIGHT_CDP_URL` as needed.

**Scope:** P0 controls are implemented for a controlled local/SSH deployment once
individual accounts, private durable storage and operating limits are configured.
This does not certify a public deployment or waive the stated P1/transport limits.
