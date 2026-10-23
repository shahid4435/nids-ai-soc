# P0-1 — bounded interface capture to PeelSight intake

2026-10-20 · `peelsight-bounded-capture-intake-v1`

**Implemented and covered by automated/API/browser checks. Actual packet acquisition on this host remains permission-blocked:** tcpdump cannot open `/dev/bpf0`, including outside the sandbox. No OS permissions were changed. A successful real-interface traffic-to-dashboard run is therefore **not claimed**; the procedure below is the remaining host-validation step.

## Implemented path

```text
authorized interface → bounded tcpdump subprocess → strict complete-PCAP check
 → read-only PCAP + acquisition manifest → POST to existing Local server
 → existing evidence store / FTP rules / correlation / investigation
 → existing dashboard (zero, one or multiple incidents)
```

`ml.peelsight.capture.run_capture` is a reusable adapter. It uses the existing
tcpdump pattern, Scapy-supported link types and `ml.pipeline.store.file_sha256`.
`ml.peelsight.capture_intake` is its CLI/Local-HTTP integration. It checks that the
server is using the same resolved workspace **before capture**, then submits the
completed source to the existing single-worker service. There is no second
DemoService, event store, detector, incident mapper or reporting implementation.

Capture is separate from the unprivileged web process. No HTTP endpoint starts a
privileged capture. Continuous monitoring, a Live-mode activation, arbitrary uploads,
workspace locking/backup redesign and multi-user deployment changes are not included.

## First real-network validation: exact commands

Run from the project root. Install the existing runtime (`ml/demo/requirements.txt`)
and ensure tcpdump is installed. An administrator must arrange capture-device
permission for the operator. Binding a disposable FTP server on TCP/21 may also need
host-specific permission. Do not run PeelSight's web server as root or grant public
access to capture devices. This task does not install privileged helpers or modify
OS permission policy.

Start one server, keeping this terminal running:

```bash
venv/bin/python -B -m ml.peelsight.server \
  --workspace /tmp/peelsight-live-validation --port 8766
```

Open **http://127.0.0.1:8766**. `/tmp` is for this validation, not a durable retention
policy. Both commands must use the same workspace. Do not start a second server
against an active workspace; the existing process-lock/recovery limitations remain.

List interfaces:

```bash
tcpdump -D
```

In another terminal, capture an **owned, authorized** interface. For a macOS
loopback FTP control use `lo0`; on Linux normally `lo`. For an owned LAN use the
actual listed name such as `en0`/`eth0` and an appropriately narrow host filter.

```bash
venv/bin/python -B -m ml.peelsight.capture_intake \
  --workspace /tmp/peelsight-live-validation \
  --server http://127.0.0.1:8766 \
  --interface lo0 --duration 30 \
  --packet-limit 10000 --byte-limit 8388608 \
  --filter 'tcp and host 127.0.0.1 and port 21'
```

Wait for **Capture ready** on stderr before generating traffic. Completion prints
JSON containing `source_id`, capture digest, `run_id`, submission state and the exact
`dashboard_url`. The SOC job is asynchronous: open that URL to watch progress, or
refresh/System → Check service & sources to discover the new run in an open tab.
A submission success means accepted intake, not that downstream analysis has already
completed. Pipeline failures remain visible on the run with artifacts preserved.

### Reproducible owned-loopback traffic

Use a disposable server with the existing optional `pyftpdlib` dependency
(audited version 2.2.0), a fresh empty directory, and no write permission. Run
before starting capture:

```bash
mkdir -p /tmp/peelsight-empty-ftp
venv/bin/python -B -m pyftpdlib \
  --interface 127.0.0.1 --port 21 --directory /tmp/peelsight-empty-ftp \
  --username peelsight_lab --password disposable_lab_only
```

After capture reports ready, run in a third terminal:

```bash
venv/bin/python -B - <<'PY'
from ftplib import FTP, error_perm
for attempt in range(6):
    with FTP() as client:
        client.connect('127.0.0.1', 21, timeout=5)
        try:
            client.login('peelsight_lab', 'deliberately_wrong_lab_password')
        except error_perm:
            pass
        else:
            raise RuntimeError('Unexpected login success; inspect the disposable server')
PY
```

These are deliberate authentication rejections, **not independent ML attack labels**.
The existing five-rejection/60-second rules should fire only if packet evidence and
pairing qualify. Do not force alerts or change thresholds if capture is incomplete.
For a separate no-alert control, acquire a new source and make one correct login
using the disposable credentials. Stop the disposable FTP server afterward.

Confirm the job becomes ready, inspect actual rule/session evidence, follow capture
digest and packet references, select the incident, then use existing analysis,
ATT&CK candidate, review and report actions. A no-alert run must show observations
without a benign verdict. Independently sourced endpoints may produce multiple
incidents; select each explicitly. No malicious IOC, confirmed technique or causal
claim follows automatically from a rule alert.

## Bounds, completion and integrity

- Duration is finite, greater than zero and at most **300 seconds**; default 15.
- Packet limit is **1–100,000**; default 100,000.
- Byte limit is **25–16,777,216**; default 16 MiB. The adapter requests an early
  graceful stop with a safety margin. If burst output overshoots, acquisition fails;
  it never truncates a PCAP or silently submits an oversized source. This is a
  monitored bound, not an OS disk quota.
- tcpdump uses full snaplen, immediate mode, unbuffered packet writes, an explicit
  BPF, no shell, a readiness deadline and bounded graceful-stop/kill handling.
  Duration/packet/byte stops are normal completion reasons; interruption, an early
  unexplained exit, dropped packets or a hung process are failures.
- This adapter accepts complete classic-PCAP microsecond/nanosecond encodings,
  either endianness, with Scapy link types **0/1/108/113/276**. PCAPNG and unsupported
  encodings are explicitly rejected. This does not extend the native RF extractor's
  more restrictive link contract.
- Validate the entire container, record lengths/counts, no snaplen-truncated packets,
  timestamp order/resolution, source hashes and read-only files. Recorded epochs are
  rendered as UTC; original timezone and clock accuracy remain unknown. Container
  completeness never proves session completeness or total visibility of traffic.
- Existing downstream limits stay **16 MiB / 100,000 packets / 4 MiB FTP payload**,
  plus the existing 256-entry timeline bound. An admitted acquisition may still fail
  a downstream scope limit; it remains a failed run with preserved evidence rather
  than a successful investigation. Only plaintext FTP/TCP21 has operational rules.

Every acquisition gets a fresh directory; no existing source is overwritten:

```text
<workspace>/captures/<source_id>/
  capture.pcap          # complete; mode 0444
  manifest.json         # complete marker; mode 0444
  tcpdump.stderr.log    # retained diagnostics/statistics

<workspace>/<run_id>/
  source-manifest.json  # byte-identical read-only receipt, SHA pinned by job
  job.json
  evidence/            # existing raw PCAP copy, records, integrity manifest
  incidents/           # existing revisions/derived sidecars
  reports/             # existing exports; subdirectory per incident for multi
```

Schema `peelsight-capture-source-v1` records source/capture identity, SHA-256/size,
wall start/end, interface/filter, tcpdump command/version, packet capture timestamps,
link type, limits/end reason, available capture/drop statistics and adapter version.
Missing statistics are null with provenance limitations, never invented zeros.
The service verifies source/manifest before and after evidence processing, retains
a manifest receipt, then checks receipt/job/source identity against its existing
stored raw PCAP on investigation/review/export. A completed investigation remains
usable after removing the original acquisition copy because verified evidence and
the receipt are retained. Read-only bits and hashes provide local integrity checks,
not signatures or protection against an owner rewriting all trusted artifacts.

Trace:

`dashboard incident → event/session → original packet ordinal → stored PCAP SHA`

`run → pinned acquisition receipt → interface/command/time/PCAP SHA`

## Incident/API compatibility and failure behavior

The existing catalog and `/api/runs` routes are reused. Capture catalog IDs are
`capture:<32-hex-source-id>`; arbitrary filesystem paths are not accepted. Existing
fixture IDs and default one-incident calls remain compatible. Bootstrap adds a
workspace fingerprint for CLI preflight. View returns a verified capture bundle,
incident list and selected incident. Optional `?incident_id=...` scopes detail,
review, report and export; foreign/unknown IDs fail rather than cross incident data.

Zero incidents produce null incident analysis/review fields and inspectable capture
evidence. Review/report actions are unavailable; no incident is manufactured. Multiple
incidents retain separate judgments and exports. The existing reporter pins the
whole repository inventory: **any new review invalidates report navigation for all
incidents in that run**, requiring explicit regeneration. Historical immutable report
snapshots are retained, not rewritten to hide staleness.

Unavailable interface, missing tcpdump, permission/filter failure, readiness/stop
timeout, interruption, bad paths/symlinks, changed source, packet drops and malformed
captures fail explicitly. Failed acquisitions preserve `failure.json`, diagnostics
and partial bytes where available, and never receive a ready manifest or SOC job.
Invalid paths/options may fail before a source directory exists. SIGINT/SIGTERM in
the CLI stop acquisition cleanly where possible. Uncatchable process/host termination
can leave a directory without a completion marker; the catalog rejects it.

If capture completed but the server was busy/disconnected, preserve its source ID:

```bash
venv/bin/python -B -m ml.peelsight.capture_intake \
  --workspace /tmp/peelsight-live-validation --server http://127.0.0.1:8766 \
  --submit SOURCE_ID_PRINTED_BY_THE_CAPTURE
```

This revalidates existing bytes and checks recorded runs before submitting; it does
not recapture or blindly repeat an uncertain POST. A matching ready/running run with
the same analysis mode is reused. Changed source provenance under an existing UUID
is rejected; acquire a new identity. A different explicit analysis mode creates a
new analysis, subject to the existing one-worker busy response. The CLI permits only
direct loopback HTTP, bypasses environment proxies and refuses redirects. A busy or
interrupted intake is explicit; it is not an indefinite background queue.

## Validation and remaining boundaries

The machine-readable [execution results](bounded_capture_intake.json) record exact
test commands/counts, code changes and preservation results. Baseline before this
change: 46 selected launcher/pipeline/compatibility tests passed. Final regression,
HTTP, capture, CLI, browser, FTP controls and replay results are recorded there.
**371 distinct Python tests passed**, including **52 new cases**, plus 10 theme
tests, 17/17 session controls and 7/7 capture replays. Overlapping focused reruns
are counted once. The original browser regression completed two workflows and 40
theme/page checks; the source browser regression passed zero/multi-incident handling
and 120 theme/layout checks. Both reported zero browser errors/external requests.
`git diff --check` passed. Preservation checked 1,096 pre-existing files (817 by
full SHA-256); only the seven intended integration/UI/documentation files changed.
Browser/source tests use explicitly synthetic disposable PCAP/manifest fixtures;
they are not evidence that this host captured real packets or supplied ML labels.

The real-device attempt on `lo0` was repeated outside the sandbox and failed with
`You don't have permission to capture on that device` / `/dev/bpf0: Permission denied`.
The original error/failed-source record is under `/tmp/peelsight-p0-1-real-check/`;
no completion manifest or incident was produced. Obtain operator capture permission,
then execute the procedure above to close **real-interface acceptance**.

RF inference remains `pcap_unvalidated`, v1 WITHHELD, with no model load/training in
this capture/intake path. No labels, thresholds, frozen subsets, historical results,
feature semantics or existing rule/correlation logic are changed. Continuous capture,
remote ten-user access, process locks, backups and persistence hardening remain later
milestones; this implementation keeps the existing single process/worker/loopback
architecture. Approximately ten-viewer load capacity is not certified by these tests.
