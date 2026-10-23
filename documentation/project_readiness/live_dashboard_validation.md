# P0-3 — bounded capture to dashboard verification

**Update — 22 October 2026:** actual `lo0` acquisition, evidence replay, CLI intake
and the incident dashboard have now succeeded under controlled readiness-gated
FTP traffic. Direct tcpdump and the unchanged adapter each captured 136 packets;
each replay produced 6 sessions, 6 attempts, 2 alerts and 1 incident. The actual
dashboard passed 40 page/theme/layout checks. See the
[acquisition comparison](lo0_acquisition_comparison.md) for timing, hashes and
the exact run. No application fix was needed; the earlier empty-capture cause
remains unproven. The previous blocked/pending results below are historical.

Validated 2026-10-20. **Software path verified; real-interface acceptance remains
blocked by host capture permissions.** No runtime or frontend changes were needed.

## Verified path

The existing bounded capture adapter, immutable source publication, HTTP intake,
evidence processing, incident correlation and dashboard are reused unchanged.
The capture-process seam exercises capture through automatic HTTP submission.
Separately, four explicitly synthetic sources were submitted to an actual running
unprivileged PeelSight server in `/tmp/peelsight-p0-3-validation`:

| Source control | Incidents | Result |
| --- | ---: | --- |
| Supported FTP authentication without qualifying alerts | 0 | Capture evidence available; no benign verdict or invented incident |
| Unsupported UDP traffic | 0 | Coverage limitation shown; no benign verdict |
| Qualifying FTP rejection evidence | 1 | Incident and retained capture digest visible |
| Two separate qualifying FTP endpoint contexts | 2 | Incident selection and separate review/report contexts work |

Every source retained a distinct source/run directory. PCAP and manifest SHA-256
values were checked after each subsequent submission and remained unchanged.
CLI intake success is asynchronous acceptance, not proof of completed analysis;
the returned dashboard URL polls the job and displays processing failures.
An existing open tab can discover external CLI submissions using **System →
Check service & sources**; opening the returned URL selects the submitted run.

The existing Chrome source regression passed both zero-incident controls,
multi-incident selection, draft isolation, stale-response protection, scoped
review/report, reload/provenance and 120 theme/layout checks. An additional browser
check opened the single-incident source and verified its evidence digest.
Both checks reported zero page exceptions. Synthetic fixtures are software tests,
not evidence of successful packet acquisition or independent attack labels.

RF remains `pcap_unvalidated`, with inference not attempted. No models, thresholds,
frozen datasets, SOC semantics or UI behavior were changed.

## Host-level result and minimal real-interface procedure

An actual two-second `lo0` acquisition was attempted outside the sandbox, without
root or OS permission changes. It exited 2 with:

```text
tcpdump: lo0: You don't have permission to capture on that device
((cannot open BPF device) /dev/bpf0: Permission denied)
```

Diagnostics were preserved under
`/tmp/peelsight-p0-3-validation/captures/a513c4a0dc80442ab609f7a0d71ec650/`.
There was no completion manifest or submitted SOC run for this failed acquisition.
An administrator must arrange authorized capture-device access for the operator;
the web server must remain unprivileged. No permissions were bypassed.

After permission is granted, start the server:

```bash
venv/bin/python -B -m ml.peelsight.server \
  --workspace /tmp/peelsight-live-validation --port 8766
```

Then, using an owned/authorized interface (macOS loopback shown):

```bash
venv/bin/python -B -m ml.peelsight.capture_intake \
  --workspace /tmp/peelsight-live-validation \
  --server http://127.0.0.1:8766 --interface lo0 --duration 30 \
  --packet-limit 10000 --byte-limit 8388608 \
  --filter 'tcp and host 127.0.0.1 and port 21'
```

Wait for `Capture ready`, then generate only authorized traffic. The existing
[owned-loopback FTP procedure](bounded_capture_intake.md#reproducible-owned-loopback-traffic)
provides rejection and successful-login controls without changing rule thresholds.
Open the printed `dashboard_url`, wait for `ready`, and verify source provenance,
digest and actual incident outcome. A capture without qualifying FTP evidence may
correctly yield zero incidents. A failed capture must remain unavailable for intake.
This successful real-interface run is still required to close host-level acceptance.

## Regression command

```bash
venv/bin/python -B -m unittest \
  ml.peelsight.test_recovery ml.peelsight.test_capture \
  ml.peelsight.test_capture_intake ml.demo.test_intake \
  ml.demo.test_demo.ServiceTests ml.peelsight.test_server \
  ml.pipeline.test_offline ml.integration.test_offline_soc \
  ml.demo.test_demo.HTTPTests ml.peelsight.test_capture_http
```

This includes P0-1/P0-2 atomic persistence, interruption/recovery, corrupt-state
rejection, concurrent writer controls and capture/intake failure handling.

Result: **118 tests passed in 231.333 seconds**. The existing
`ml/demo/browser_sources_smoke.mjs` passed against the running server and dedicated
headless Chrome. `git diff --check` and the new document's whitespace check passed.
Preservation comparison covered 1,096 pre-existing baseline files and found no
unexpected changes (the already-completed P0-2 edits were excluded).

**Disposition:** software verification complete; P0-3 real-interface acceptance
remains pending the authorized host-permission change and successful capture run.

## Final host-access check (2026-10-20)

The operator is UID 501 (`shahidfarooqmalik`). `/dev/bpf0` and `/dev/bpf1`
are owned by `root:wheel`, mode `0600`. A read-only administrator check outside
the sandbox (`sudo -n -l`) failed with **`sudo: a password is required`**.
This session cannot authenticate as an administrator. No device permissions or
ownership were changed; no new successful live acquisition is claimed.

An authorized administrator/operator must perform the following in a local
interactive terminal. Keep the server running normally using the command above.
This temporary setup grants only the named operator ownership of one BPF device;
it grants no group/world access and does not elevate Python or the web server.
BPF access itself is not interface-restricted: use only the authorized loopback
scope below. Check the device's initial state before proceeding; these restoration
values apply to the state verified on this host, not an arbitrary machine.

```bash
ls -l /dev/bpf0                 # must show root wheel and crw-------
(
  sudo -v || exit 1             # authenticate locally; never send the password to Codex
  trap 'sudo chown root:wheel /dev/bpf0' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  sudo chown shahidfarooqmalik /dev/bpf0 || exit 1
  venv/bin/python -B -m ml.peelsight.capture_intake \
    --workspace /tmp/peelsight-live-validation \
    --server http://127.0.0.1:8766 --interface lo0 --duration 30 \
    --packet-limit 10000 --byte-limit 8388608 \
    --filter 'tcp and host 127.0.0.1 and port 21'
)
ls -l /dev/bpf0                 # confirm restored root wheel, mode 0600
```

If the terminal is forcibly killed before cleanup, restore ownership manually:
`sudo chown root:wheel /dev/bpf0`. Do not change all BPF devices or use world-writable
permissions. If another process occupies this device or local policy refuses this
temporary change, stop and ask the administrator for approved capture access.
Do not expand permissions automatically. A successful setup is not yet verified.

Generate the documented harmless FTP control traffic in another terminal only
after `Capture ready`, and verify the resulting dashboard URL and evidence chain.
This remains the exact outstanding acceptance step.

Fresh software verification: **68 tests passed in 24.777 seconds** using recovery,
capture, capture-intake CLI, source intake and capture-HTTP suites (including
the bounded process seam and zero/one/multiple incident outcomes).
Only this validation document changed in this follow-up; application, RF, frozen
datasets and historical artifacts were not edited.
