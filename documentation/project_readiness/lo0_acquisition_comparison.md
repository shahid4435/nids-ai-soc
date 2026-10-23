# macOS lo0 acquisition comparison — 22 October 2026

**Both direct tcpdump and the unchanged PeelSight adapter succeeded.** The earlier
empty-PCAP failure did not reproduce under the controlled traffic schedule.
Neither a persistent host/libpcap fault nor a PeelSight subprocess defect is
established. No application fix is justified by this result.

## Controlled acquisition

Both ran sequentially as UID **501**, on `lo0`, using tcpdump **4.99.1 / Apple 158**
and libpcap **1.10.1**, with `LC_ALL=C`, `TZ=UTC`, and the same options:

```text
/usr/sbin/tcpdump --immediate-mode -n -s 0 -U -i lo0 -c 10000 \
  -w <distinct-output.pcap> 'tcp and host 127.0.0.1 and port 21'
```

Each capture ran for 30 seconds and stopped with SIGINT. The direct process used
ordinary child-session behavior. The adapter retained its existing
`start_new_session=True` and inherited acquisition-lock descriptor. Since both
worked, no subprocess-setting variations or changes to flags were necessary.
Only the disposable FTP listener required administrator startup; tcpdump, the
diagnostic runner and PeelSight ran as the normal user. No OS permissions were
changed by the diagnostic.

Six fresh FTP connections were generated **after each listening/readiness signal**.
Every connection returned `530 Authentication failed.`. Timestamped records include
readiness, connection tuples, each attempt/reply and capture completion.
The administrator-started external FTP server was used, not the runner's optional
in-process fixture. Its authentication delay was approximately three seconds as
observed by the client; the raw runner's initial `auth_failed_timeout=0.1` metadata
describes the unused fixture and is not external-server configuration evidence.

| Measurement | Direct tcpdump | Existing PeelSight adapter |
| --- | --- | --- |
| Listening, IST | 17:06:14.158777 | 17:06:44.233840 |
| Last 530 reply, IST | 17:06:32.705507 | 17:07:02.779868 |
| Completion, IST | 17:06:44.127615 | 17:07:14.188796 |
| Measured duration | 30.0195 s | 30.0306 s |
| PCAP size | 10,926 bytes | 10,926 bytes |
| Linktype | 0 / NULL | 0 / NULL |
| PCAP records / tcpdump captured | 136 / 136 | 136 / 136 |
| TCP/21 toward/from server | 68 / 68 | 68 / 68 |
| Received by filter | 600 | 636 |
| Reported kernel drops | 0 | 0 |

PCAP SHA-256 values:

- Direct: `8cc88e7ff1d808af6db253cdc76a2ec76323e87547d19c24279cb8025432ac27`
- Adapter: `b7981e89a0806e4ca0bb3188c74f1e8d6ac49f98c7ea89c0d055586f03156796`

The files have identical sizes/counts and TCP flag distributions, but different
bytes as expected for independent connections with new timestamps, ports and TCP
state. Both hashes remained unchanged through replay/intake. Different received
counters do not imply PCAP loss: this platform's receive statistic is not the
serialized packet count.

## Replay, intake and dashboard

Each PCAP was inspected directly **before submission**, then replayed through the
existing evidence pipeline and incident repository in separate output directories:
**6 sessions, 6 authentication attempts, 0 pairing exclusions, 2 rule alerts and
1 incident per capture**. Neither output overwrote the other or older runs.

After inspection, the adapter's real source was submitted using the existing CLI:

```bash
venv/bin/python -B -m ml.peelsight.capture_intake \
  --workspace /private/var/folders/ld/h1j32_j93mv84ljn16tsq2h80000gn/T/peelsight-acquisition-compare-12o019tx/adapter-workspace \
  --server http://127.0.0.1:8767 --submit 8aac0ea282d244f5bc00fbf4d92413c8
```

This intentionally separated acquisition and intake at the required inspection
point. It used `run_capture`, the actual acquisition implementation called by
`capture_intake`, followed by the real `capture_intake --submit` path. It was not
a process mock or a fabricated acquisition manifest.

Run `4f48e257441d4d6fb04bd9d0584fb21f` became `ready`; the unprivileged server
automatically processed evidence and created incident
`incident:eadef12b4dac11abb1ae67051d29bcffd4941f3e31c5eabe095b589be47dd6c5`.
Its bounded investigation includes the **five sessions supporting the threshold
alerts**; all six remain in the full capture evidence. This follows existing
correlation/rule semantics and is not a dropped-session defect.

Actual Chrome verification passed capture/incident counts, provenance and digest
inspection, 40 page/theme/layout checks, with zero page exceptions or external
page requests. Evidence is available at:

`http://127.0.0.1:8767/#page=overview&run=4f48e257441d4d6fb04bd9d0584fb21f`

RF remains `pcap_unvalidated`, with inference not attempted. Authentication-rule
alerts are controlled observations requiring review, not malicious ground truth.

## Evidence and disposition

Raw captures, manifests, stderr, complete timing logs, replay outputs, diagnostic
scripts and a dashboard screenshot are retained under:

`/private/var/folders/ld/h1j32_j93mv84ljn16tsq2h80000gn/T/peelsight-acquisition-compare-12o019tx/`

The [JSON assessment](lo0_acquisition_comparison.json) records exact commands,
timings, digests, replay and browser results. Raw PCAPs were not added to Git.

**No implementation changes.** The historical empty captures are still explained
only to the acquisition boundary; their exact cause remains unproven. The next
diagnostic evidence, if it recurs, must be a failing run with this same
readiness-gated traffic schedule, client/server timestamps, user/environment,
actual command and process lifetime, stderr, and original PCAP. Do not infer a
cause from the receive statistic or change capture flags based on speculation.

## Final checks

The existing capture/recovery/intake/pipeline/SOC/HTTP regression selection passed
**118 tests in 136.879 seconds**. Source/retained PCAP hashes, immutable source
validation, retained manifest receipt and all twelve attempt timing checks passed.
`git diff --check` passed. The 1,096-entry preservation baseline found no unexpected
changes, excluding the previously completed P0-2 edits. Historical ML, frozen data,
models and application code were not edited. Only this report, its JSON companion
and the summary in `live_dashboard_validation.md` changed in the repository.

The normal-user server was left running on port 8767 for inspection. Its exact
restart command, after stopping any existing server for that workspace, is:

```bash
venv/bin/python -B -m ml.peelsight.server \
  --workspace /private/var/folders/ld/h1j32_j93mv84ljn16tsq2h80000gn/T/peelsight-acquisition-compare-12o019tx/adapter-workspace \
  --port 8767
```

The administrator-started disposable FTP server is no longer needed and can be
stopped in its local terminal. Pre-existing BPF ownership was not changed by this
comparison. Temporary-directory evidence should be retained before host cleanup
if this validation needs a durable record.
