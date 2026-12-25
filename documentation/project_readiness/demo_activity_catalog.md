# PeelSight Demo Activity Catalog

Inspected and validated on macOS, 24 October 2026. Run commands from
the repository root in separate terminals. The existing operator
account is retained. **PeelSight and FTP were already running and were reused**;
do not start duplicate listeners. Startup commands below are for stopped services.

The [browser demo](teacher_demo.md) verifies access isolation. Failed web logins produce zero network alerts or incidents. The FTP activities below describe separate authorized network exercises.

## Supported activities

| Activity | Detected? | ATT&CK | Difficulty | Recommendation |
|---|---|---|---|---|
| Six failed FTP logins in separate connections | Two rule alerts, one correlated incident | T1110.001 candidate | Easy | FTP regression demo |
| Six failures interleaved with three successes in one connection | Attempt-burst alert, one incident | T1110.001 candidate | Easy | Second-best demo |
| Three failed logins in separate connections | Evidence only, no alert/incident | None | Easy | Threshold control |
| Two failures then success in one connection | Evidence only, no alert/incident | None | Easy | Recovery control |
| One successful FTP login | Evidence only, no alert/incident | None | Easy | Success control |
| Six FTP connections without authentication | Session evidence only, no alert/incident | None | Easy | Coverage control |
| Five failures spaced 18 seconds apart | Evidence only, no alert/incident | None | Slow | Optional; retained-PCAP replay verified |
| Local UDP datagram | Unsupported-traffic status, not a security detection | None | Easy | Optional coverage-boundary control |
| Port scans, service scans, multi-port reconnaissance, generic connection bursts | **NOT CURRENTLY SUPPORTED** as detections | None | — | Do not claim detection |
| FTP upload/download or unusual-command detection | **NOT CURRENTLY SUPPORTED** as detections | None | — | No transfer/command-semantic rules |
| Operational RF PCAP predictions, external LLM analysis, automatic containment | **NOT CURRENTLY SUPPORTED** | None | — | RF remains `pcap_unvalidated` |

Ordinary FTP replies can appear as numeric reply counts; that does not identify
a suspicious command, transferred file, scan, exfiltration, or compromise.

## Exact detection and SOC boundaries

Only plaintext FTP control traffic on **TCP port 21** enters the operational
parser. The general bounded acquisition filter can capture other packets, but
those packets do not become general-purpose flow/security detections.
The parser reads IPv4/IPv6 TCP; these live demonstrations use IPv4 loopback.

1. **`FTP_PASS_FAILURE_BURST_V1`:** at least five explicitly paired PASS/530
   rejections for the same client IP, server IP and server port in an inclusive
   60-second window, using reply-line completion timestamps. A successful login
   does not erase earlier failures. Attempts may share a connection or span
   connections. Missing SYNs, incomplete exchanges, ambiguous timing, conflicting
   TCP streams and security negotiation exclude the whole session from pairing.
2. **`FTP_LOGIN_SESSION_BURST_V1`:** at least five distinct qualifying sessions
   for the same client/server/service in an inclusive 60-second window, using
   session-end timestamps. Each session must contain PASS and 530, contain **no
   230 success**, and have no reported gap, ambiguous direction or missing opening
   SYN. This rule checks co-occurrence, not explicit command/reply pairing.

Each rule emits at most one first-crossing alert per endpoint context per capture.
There is no username-based guessing detector; usernames/passwords are not emitted
in evidence JSON. Raw PCAP retains original plaintext lab traffic.

**Correlation:** alerts join only within one capture, with matching client/server/
service/protocol and explicit shared session evidence. The two best-demo alerts
normally share five sessions and become one incident. Matching addresses or time
alone does not join events. No alerts means no incident. Cross-capture correlation
is not implemented. The sixth session can remain outside the bounded incident.

**ATT&CK:** the pinned knowledge contains only T1110.001, Password Guessing. The
mapper requires a supported repeated-rejection finding and independently checks
at least two actual paired PASS/530 failures in one endpoint context. A session
rule alert alone does not guarantee a candidate. Mappings remain candidates;
confirmation is disabled, including after analyst approval.

**Analysis/review/report:** deterministic evidence-grounded analysis and the
offline guarded provider are available. No external LLM is connected. After a
review, the three proposals are preserve evidence, collect additional logs and
investigate additional sessions. All remain unexecuted and require separate
approval. A new review requires report regeneration. Zero-incident controls have
capture evidence/status, but no incident analysis, ATT&CK candidate, review,
response recommendations or incident report.

Source: [pipeline](../../ml/pipeline/offline.py),
[attempt rule](../../ml/detection/ftp_attempt_rule.py),
[session rule](../../ml/detection/ftp_login_rule.py),
[parser](../../ml/detection/inspect_ftp_pcap.py),
[correlation](../../ml/incidents/correlation.py),
[mapping](../../ml/incidents/attack_mapping.py),
[knowledge](../../ml/incidents/knowledge/attack-demo-v1.json),
[analysis](../../ml/incidents/analysis.py),
[recommendations](../../ml/incidents/response_recommendations.py),
[reporting](../../ml/incidents/reporting.py).

## Shared startup: all live FTP activities

Keep Terminal 1 and Terminal 2 running between activities. Start a **new capture**
for each activity; do not mix a control with a previous failure burst in one PCAP.
Use only the owned loopback service. The existing FTP directory has no demo files
to upload/download and the listener's default permissions do not enable writes.

### Terminal 1 — PeelSight

```sh
# Start in the repository root
venv/bin/python -B -m ml.peelsight.server --workspace "$PWD/.peelsight-runtime/workspace" --port 8766
```

Reuse the existing server when the dashboard already opens. Keep the HTTP server
unprivileged. This virtualenv has no installed `peelsight` console script; the
repository module above is supported.

### Terminal 2 — Required local service

```sh
# Start in the repository root
sudo venv/bin/python -B -m pyftpdlib --interface 127.0.0.1 --port 21 --directory /tmp/peelsight-empty-ftp --username peelsight_lab --password disposable_lab_only
```

Reuse the currently verified FTP listener. `Address already in use` means another
listener already owns port 21; do not keep starting duplicates. If the disposable
directory was removed, recreate it with `mkdir -p /tmp/peelsight-empty-ftp` before
starting FTP. Sudo asks for the Mac login password, not the PeelSight password.

### Terminal 3 — Capture

```sh
# Start in the repository root
(
  sudo -v || exit 1
  trap 'sudo chown root:wheel /dev/bpf0' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  sudo chmod 600 /dev/bpf0 || exit 1
  sudo chown "$(id -un)" /dev/bpf0 || exit 1
  venv/bin/python -B -m ml.peelsight.capture_intake \
    --workspace "$PWD/.peelsight-runtime/workspace" \
    --server http://127.0.0.1:8766 \
    --interface lo0 --duration 30 \
    --packet-limit 10000 --byte-limit 8388608 \
    --filter 'tcp and host 127.0.0.1 and port 21'
)
```

This grants the ordinary capture user temporary access to **one** BPF device and
restores root ownership afterward. Keep mode 0600; never grant world access or run
the application as root. Do not run another tcpdump concurrently: if it occupies
bpf0, libpcap may try an inaccessible next device. `--tcpdump` takes an executable
path, not an interactive `sudo tcpdump` shell command.

### Wait for

```text
Capture ready on lo0; source <source-id>. Generate only the authorized scoped traffic now.
```

Only then run the selected trigger in Terminal 4. Start it promptly: the capture
ends 30 seconds after acquisition starts. The CLI then submits the capture;
processing can still be running when the CLI prints its result.

## 1. Best teacher demo — six rejected logins

This exercises both detection rules, evidence correlation, investigation, analysis,
ATT&CK, human judgment, recommendations and reporting with the simplest trigger.
Use the shared startup, capture and cleanup above/below.

### Terminal 4 — Generate activity

```sh
# Start in the repository root
venv/bin/python -B - <<'PY'
from ftplib import FTP, error_perm
for _ in range(6):
    with FTP() as client:
        client.connect('127.0.0.1', 21, timeout=5)
        try:
            client.login('peelsight_lab', 'deliberately_wrong_lab_password')
        except error_perm as exc:
            assert str(exc).startswith('530')
        else:
            raise RuntimeError('Unexpected successful login')
PY
```

Expected: six failed attempts in six sessions, both named rule alerts, one incident,
T1110.001 candidate. The bounded incident normally contains the five sessions
supporting the first threshold crossing. The full capture retains all six.

### Browser

```text
http://127.0.0.1:8766
```

Open the **exact `dashboard_url` printed by Terminal 3** to select that capture.
Sign in as `operator` with the current password. Wait for the run to finish.

**Investigations → Evidence → Analysis → ATT&CK → Decision & actions**.
Choose **Needs more evidence**, enter **Controlled local FTP test; malicious intent
is unknown**, then **Review & record judgment → Record judgment**. Inspect the
three recommended investigation actions. Click **Continue to report → Generate
reviewed report → Download Markdown** (or **Download JSON**).

## 2. Second-best — repeated failures survive successful logins

Use the same startup/capture. Run this trigger only after its readiness message:

```sh
venv/bin/python -B - <<'PY'
from ftplib import FTP, error_perm
with FTP() as client:
    client.connect('127.0.0.1', 21, timeout=5)
    for _ in range(3):
        for _ in range(2):
            try:
                client.login('peelsight_lab', 'deliberately_wrong_lab_password')
            except error_perm as exc:
                assert str(exc).startswith('530')
            else:
                raise RuntimeError('Unexpected successful login')
        client.login('peelsight_lab', 'disposable_lab_only')
PY
```

Expected: **one session, six failures, three successes, one attempt-burst alert,
one incident and T1110.001 candidate**. The session rule does not fire because
there is a 230 success in the session. Use the same complete dashboard/review/report
path as the best demo. Success is observed protocol evidence, not proof of compromise.

The standard FTP listener disconnects after three failed attempts; success resets
that server counter. Using two failures per success keeps this demonstration
runnable without modifying the server. Do not replace it with ten consecutive
wrong logins in one standard-server connection.

## Additional live evidence-only controls

For each control: keep the shared services, rerun Terminal 3, wait for readiness,
and run **one** trigger below from the project root. Open that capture's printed
URL, then **Overview → Inspect capture evidence**. Inspect session/authentication
event references and their JSON details. None of these creates an incident,
ATT&CK candidate, incident review, recommendations or incident report; zero alerts
is not a benign classification. Cleanup is shared below.

### 3. Three rejected logins below threshold

Use the best-demo trigger with `range(3)` instead of `range(6)`:

```sh
venv/bin/python -B - <<'PY'
from ftplib import FTP, error_perm
for _ in range(3):
    with FTP() as client:
        client.connect('127.0.0.1', 21, timeout=5)
        try:
            client.login('peelsight_lab', 'deliberately_wrong_lab_password')
        except error_perm as exc:
            assert str(exc).startswith('530')
        else:
            raise RuntimeError('Unexpected successful login')
PY
```

Expected: three sessions, three failure observations, zero alerts/incidents.

### 4. Two rejected logins then successful recovery

```sh
venv/bin/python -B - <<'PY'
from ftplib import FTP, error_perm
with FTP() as client:
    client.connect('127.0.0.1', 21, timeout=5)
    for _ in range(2):
        try:
            client.login('peelsight_lab', 'deliberately_wrong_lab_password')
        except error_perm as exc:
            assert str(exc).startswith('530')
        else:
            raise RuntimeError('Unexpected successful login')
    client.login('peelsight_lab', 'disposable_lab_only')
PY
```

Expected: one session, two failures, one success, zero alerts/incidents.

### 5. Successful authentication

```sh
venv/bin/python -B - <<'PY'
from ftplib import FTP
with FTP() as client:
    client.connect('127.0.0.1', 21, timeout=5)
    client.login('peelsight_lab', 'disposable_lab_only')
PY
```

Expected: one session, one PASS/230 success observation, zero alerts/incidents.

### 6. Repeated FTP connections without authentication

```sh
venv/bin/python -B - <<'PY'
from ftplib import FTP
for _ in range(6):
    with FTP() as client:
        client.connect('127.0.0.1', 21, timeout=5)
PY
```

Expected: six FTP session records, zero authentication observations/alerts/incidents.
This demonstrates session visibility, **not** a connection-burst or reconnaissance detector.

### 7. Optional slow-failure control

Use the shared capture command with **`--duration 120`** instead of 30, wait for
readiness, then run the command below. It takes about 87 seconds with this FTP
server's three-second rejection delay. The expected rule behavior is verified by
retained-PCAP replay and unit tests; this long live variant was not rerun for this catalog.

```sh
venv/bin/python -B - <<'PY'
from ftplib import FTP, error_perm
import time
for attempt in range(5):
    with FTP() as client:
        client.connect('127.0.0.1', 21, timeout=5)
        try:
            client.login('peelsight_lab', 'deliberately_wrong_lab_password')
        except error_perm as exc:
            assert str(exc).startswith('530')
        else:
            raise RuntimeError('Unexpected successful login')
    if attempt < 4:
        time.sleep(18)
PY
```

Expected: five failures in five sessions, but fewer than five in any 60-second
window, so zero alerts/incidents. This is a limitation demonstration, not slow-attack detection.

### 8. Unsupported-traffic boundary (UDP)

PeelSight is needed; FTP is unnecessary for this control. Use the shared capture
command, replacing its filter with **`--filter 'udp and host 127.0.0.1'`**. Wait for
readiness, then send one local datagram to an owned temporary UDP socket:

```sh
venv/bin/python -B - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    receiver.bind(('127.0.0.1', 0))
    sender.sendto(b'local demo', receiver.getsockname())
    receiver.settimeout(2)
    receiver.recvfrom(128)
PY
```

Expected: a real PCAP containing the datagram, `NO_SUPPORTED_FTP_CONTROL_TRAFFIC`
pipeline status, zero FTP sessions/attempts/alerts/incidents. Unsupported packets
are retained in the raw capture; they are not general-protocol packet/session
records in the FTP evidence JSON. Inspect **Overview → Inspect capture evidence**.

## Existing laboratory replay variants

The parser/rules also support ten consecutive failures in one connection and five
failures then success in one connection. Their saved real PCAPs passed replay
tests. The original lab driver deliberately raises its retry limit to 20; the
standard demo listener does not. Use the live interleaved-success activity above
for the teacher instead of changing the listener.

Set MULTIPLE_FAILURES_PCAP and FIVE_FAILURES_PCAP to the respective separately supplied, authorized capture paths before replay.

```sh
venv/bin/python -B -m ml.pipeline.offline --pcap "$MULTIPLE_FAILURES_PCAP" --output "$(mktemp -d /tmp/peelsight-replay.XXXXXX)/evidence"
venv/bin/python -B -m ml.pipeline.offline --pcap "$FIVE_FAILURES_PCAP" --output "$(mktemp -d /tmp/peelsight-replay.XXXXXX)/evidence"
```

Each produces one attempt-rule alert and no session-rule alert. These are offline
evidence outputs, not new dashboard submissions. No BPF grant, FTP service or
capture readiness wait is needed for read-only replay. Original files stay unchanged.

## Project startup/shutdown and common errors

- Starting: shared Terminals 1–3 above. Reuse existing services; do not repeat setup,
  install dependencies, reset credentials, delete locks or remove old evidence.
- Normal shutdown: wait for capture completion and BPF restoration, then Ctrl+C
  in the foreground FTP and PeelSight terminals. Closing Chrome does not stop them.
- The pre-existing background FTP process ignores SIGINT. When deliberately
  shutting down that specific loopback demo listener, use SIGTERM:

  ```sh
  sudo pkill -TERM -f '[p]yftpdlib --interface 127[.]0[.]0[.]1 --port 21( |$)'
  ```

- If the capture terminal was forcibly killed before cleanup:

  ```sh
  sudo chown root:wheel /dev/bpf0
  sudo chmod 600 /dev/bpf0
  ```

- BPF permission denied: use the shared capture grant/restore block; stop an old
  tcpdump that occupies bpf0 before retrying. Do not grant every BPF device access.
- HTTP 401: use the current operator credentials.
- Connection refused: the required local service must remain running.
- Address already in use: reuse the verified listener rather than starting another.
- A capture with no qualifying evidence can legitimately have zero incidents.
- Open the capture's printed URL; **System & sources → Check service & sources**
  also refreshes sources submitted by the CLI. Do not analyze the external FTP fixture
  and mistake it for your just-generated traffic.

## Validation status and remaining limitations

The separately retained validation record records each fresh capture's run/source IDs,
capture digest/counts, event counts, candidates, readiness and traffic timestamps.
Seven live scenarios were captured separately; every activity started after its
readiness timestamp. All had zero kernel drops and zero pairing exclusions.
The slow-failure and consecutive-single-connection variants were verified by
the existing retained-PCAP tests, not claimed as freshly generated activities.

Results: **145 unittest cases**, **17/17 session-rule controls**, **7/7 retained-PCAP
replays**, **7/7 fresh live captures**, and Chrome checks for both full alerting
workflows and all five evidence-only controls passed. Both generated reports
passed their cross-stage audits; Chrome reported zero errors. Deployment preflight
also passed. The legacy FTP unit test must be run with its documented discovery
command, not as `ml.detection.test_ftp_attempt_rule`; the initial aggregate invocation
hit that import-path error, and the corrected discovery run passed all 12 cases.

No application code, detection thresholds, authentication, data, ML or evidence
logic was changed for this catalog. The existing server/FTP listener were reused;
the temporary BPF grant was restored. Live verification creates real new capture
and incident records in the existing workspace; no existing evidence is overwritten.

Processing remains bounded (16 MiB PCAP, 100,000 packets, 4 MiB FTP TCP payload;
the demo capture uses the tighter 8 MiB/10,000 packet bounds). Encrypted FTP,
nonstandard FTP control ports, fragmentation, TCP sequence wrap and ambiguous or
incomplete pairing are unsupported. Capture clocks are not externally verified.
This is bounded capture plus offline processing, not continuous live monitoring.
Absence of an alert never establishes benign traffic. No operational RF prediction,
external LLM, confirmed ATT&CK technique or response execution is demonstrated.
