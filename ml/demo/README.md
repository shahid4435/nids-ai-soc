# PeelSight investigation workspace

The interface implements the [PeelSight UX specification](../../documentation/product/peelsight_ux_spec.md)
using the existing offline SOC APIs. It provides a dark application shell,
Overview, Alerts, tabbed Investigations, Reports, and System & sources. The Python
internal package paths remain compatible; security records and policies are
unchanged.

## Start and view

For a controlled installation, use the installed `peelsight setup`,
`peelsight preflight` and `peelsight serve` commands in the
[deployment runbook](../../documentation/project_readiness/deployment_runbook.md).
They work outside the repository and require only the pinned SOC runtime dependency.
The command below remains a compatible development launch.

From the repository root:

```bash
venv/bin/python -B -m ml.peelsight.server --workspace /tmp/peelsight-workspace --port 8766
```

Open **http://127.0.0.1:8766**. Restart an existing PeelSight server to activate
the access controls, then reload the browser; refreshing assets alone does not
update a running Python process.
Keep the terminal running; Ctrl+C stops the server after active offline work
finishes. Authentication is required for the page and every API. On first start,
a private random `operator` administrator account is provisioned; inspect
`<workspace>/.peelsight-local-credentials.json` locally to sign in through the
browser prompt. No password is printed by the server. No frontend build, Node
runtime or external identity service is needed. See the
[controlled-access setup](../../documentation/project_readiness/controlled_access_hardening.md)
for individual accounts, roles, capture credentials and storage limits.

If another process occupies 8766, choose an unused port and open that address.
Run only one server per workspace. A new workspace path
creates a fresh landing page without deleting earlier evidence.

The server now enforces a nonblocking workspace process lock before recovery;
one separate capture writer may coexist, while duplicate server/capture writers
are rejected. Locks release on process exit; do not delete lock files. An orphaned
tcpdump retains its acquisition lock until stopped, preventing a competing capture.
Restart marks running intake jobs interrupted and retains partial evidence. Corrupt
committed records or an orphan run without `job.json` stop startup for inspection;
they are never repaired, deleted or promoted automatically. Unfinished captures
remain unavailable. Writes publish flushed complete files atomically; unpublished
`.atomic-*` files are retained and ignored, never treated as completion markers.

For a new Python 3.10+ environment, install the runtime dependency while package
access is available:

```bash
python3 -m venv venv
venv/bin/python -m pip install -r ml/demo/requirements.txt
```

The original fixture catalog entry requires `data/pcap/bruteforce.pcap` with SHA-256
`d06135c0405803a0a6fbf0b595ba6e2b9264a9cbea4f012b6fbb9b6ee596e402`.
Raw captures are excluded from Git. Missing or changed source bytes fail explicitly;
the app does not download a substitute or generate evidence. Use a modern browser
with native `fetch` and `dialog` support.

For bounded capture from an authorized interface and automatic intake, see the
[capture-to-intake guide](../../documentation/project_readiness/bounded_capture_intake.md).
The CLI uses the running server and its workspace; it never starts a second writer.
Completed acquired sources join the existing catalog. Zero-incident captures retain
inspectable evidence; multi-incident captures provide an incident selector. RF stays
`pcap_unvalidated` and the Live control remains disabled for continuous monitoring.

## Operating modes

**Local** is the active operating mode. The header presents **Live — Unavailable**
as a disabled mode, with an accessible explanation that continuous monitoring is
not implemented. Local mode is intentional: it supports capture analysis, evidence
investigation and analyst judgment without suggesting a live network connection.
Capability details remain under **System & sources**.

`ml.peelsight.server` is the public launcher for the same HTTP server and service.
The older module path continues to work; internal schemas, session-token
compatibility and saved provider provenance are preserved. No evidence files are
moved. Pass an existing directory with `--workspace` to reopen it. The default is
`/tmp/peelsight-workspace`; choose a durable directory explicitly when retention
across operating-system temporary-file cleanup is required.

## Investigation walkthrough

### Appearance

Use the Sun/Moon **Dark / Light** control at the top-right beside the operating-mode
indicator. On mobile, open navigation and use **Appearance**. Dark is the fallback;
the system preference applies until you explicitly select a theme. Your choice
persists across reloads and takes precedence over system changes. If browser storage
is restricted, the control still works for the current session. Theme changes do
not change evidence, review input, pipeline results or report exports.

### Workflow

1. **Overview:** select the available capture and **Analyze capture**. Initial
   setup explains saved-capture coverage; no continuous network connection is
   implied. Progress uses actual completed stages rather than an estimated percentage.
2. **Alerts:** inspect rule conditions, endpoint roles, evidence and time basis.
   Severity stays **Not assessed** when absent. Alerts are scoped to the loaded
   capture; **Investigate** selects the incident containing that alert. The
   **Experimental network rules** panel below the alerts lists scan, sweep, flood
   and remote-login candidates for review. They are not alerts or incidents.
3. **Investigations:** explore **Summary**, **Evidence**, **Timeline**, **Analysis**,
   **ATT&CK**, and **Decision & actions**. The header keeps lifecycle, analyst
   judgment and evidence scope visible. Use the incident selector when more than
   one incident exists. Source references open an evidence drawer;
   supporting links reach sessions, original packet ordinals and the capture digest.
4. **Analysis:** question buttons navigate existing baseline claims, without calling
   an external provider. Facts, supported findings, hypotheses and unknowns remain
   separate. Timeline entries preserve recorded microsecond precision, open session
   bounds and indeterminate ordering.
5. **Decision & actions:** verify the read-only authenticated reviewer, enter a rationale, and choose a judgment,
   then inspect its confirmation before recording. Cancelling preserves text. A
   stale target/history requires **Refresh evidence** and explicit resubmission;
   rationale is retained. Recommendations remain unexecuted proposals.
6. **Reports:** after judgment, generate the existing report. Read supported findings,
   observables, timeline, technique candidates, decisions and recommendations;
   download original Markdown/JSON. A new judgment requires report regeneration.
7. **System & sources:** inspect actual source availability, selected-run evidence
   consistency, analysis mode and `pcap_unvalidated`. Unavailable capabilities have
   explanations, not enabled connection or execution controls.

The selected run, incident and section are addressable in the URL. Reloading revalidates that
selection. Mobile navigation uses the menu button. Incident tabs support
Left/Right/Home/End keys. Native evidence/confirmation dialogs support Escape.
Connection failure disables mutations; reconnect revalidates evidence while
retaining the review draft in the page. Drafts are not persisted across a full
browser reload.

The known capture produces 606 source packets, 30 capture sessions and 2 rule
alerts. Its bounded incident contains 5 sessions and 12 events, with 16 contextual
observables and 22 timeline entries. These are verified fixture observations,
not hard-coded interface results. Repeating analysis creates another run of the
same evidence, not an additional independent security incident.

## Architecture and operational boundaries

```text
Bundled HTML / CSS / JavaScript
  -> existing loopback HTTP adapter
  -> existing service: processing/navigation metadata
  -> offline PCAP pipeline -> DirectoryStore
  -> IncidentRepository / Investigator
  -> observables / timeline / deterministic analysis / guarded analysis artifact
  -> ATT&CK candidate -> exact-target review -> conservative recommendations
  -> IncidentReporter -> cross-stage audit -> Markdown / JSON
```

The interface uses the existing `/api/bootstrap`, `/api/runs`, run status/detail,
review and report routes. No endpoints, detection logic or security models were
added. `job.json` is processing/navigation metadata, not an alternate evidence or
review state system. Evidence and sidecars are loaded through existing validators.

- Analysis is deterministic; the configured offline provider selects baseline
  claims. No external language model is connected. Provider failure/unavailability
  remains explicit without suppressing baseline evidence analysis.
- Historical RF PCAP status remains **`pcap_unvalidated`**. No model is loaded or
  trained, no scores are invented, and no thresholds or frozen data are changed.
- Observables and ATT&CK associations remain contextual candidates. Reviewer
  approval does not establish maliciousness or authorize a response action.
- HTTP detail supports capture evidence with no incidents and selection among
  multiple incidents. Reviews and exports apply to the selected incident. Because
  report snapshots bind the repository inventory, a new review invalidates report
  navigation for that run; regenerate reports explicitly. General uploads, broader
  protocol coverage, continuous capture and response execution remain unavailable.
  Authenticated accounts and owner-scoped access protect this local service.
- The server binds to loopback. HTTP Basic accounts authenticate each request; per-account tokens protect
  mutations and roles/ownership control access. Remote use requires an encrypted
  SSH tunnel or TLS gateway; do not expose plaintext Basic authentication on a LAN.
  Local digests are not external signatures; retention/backups remain operator-managed.
- Failed/interrupted runs preserve artifacts and never become successful results.
  Start a new analysis rather than overwriting partial evidence. Corrupt evidence
  fails validation instead of being repaired silently.

All presentation uses text-safe DOM construction and bundled assets, including
local SVG icons. No analytics, third-party fonts, external scripts or network
visualizations with invented telemetry are included. The complete original
Markdown export is available inside a disclosure; its source terminology and
machine-readable provenance remain unchanged.

## Regression checks

```bash
node --check ml/demo/static/app.js
node --check ml/demo/static/theme.js
node --check ml/demo/browser_smoke.mjs
node --test ml/demo/test_theme.mjs
node tools/ci/run_frontend_tests.mjs
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/demo -p 'test_*.py'
```

The application/API suite needs permission to bind localhost. It exercises actual
capture-to-report processing, repeated runs/reloads, all review options, unavailable
AI, stale review submission, source integrity and unsafe HTTP inputs.

Run the existing pipeline, incident, integration, inference/audit, preprocessing
and FTP suites and controls described in the [integration guide](../integration/README.md).
Do not discover tests in `ml/training`: historical research can train at import.

For browser regression, start a dedicated Chrome process (adjust the executable
for your platform):

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --headless=new --disable-gpu --disable-background-networking --no-first-run \
  --user-data-dir=/tmp/peelsight-browser --remote-debugging-port=9222 about:blank
```

With the application running, execute the dependency-free Node 22+ check:

```bash
PEELSIGHT_CREDENTIALS_FILE=/tmp/peelsight-workspace/.peelsight-local-credentials.json node ml/demo/browser_smoke.mjs
```

Set `PEELSIGHT_URL` or `PEELSIGHT_CDP_URL` when using other loopback ports. This test
creates two real investigations with account-bound reviews and reports in its
workspace. It checks stable core IDs/fingerprints, navigation, evidence inspection,
review confirmation/cancellation, report downloads, recorded timestamp precision,
connection recovery and mobile page overflow. It checks all pages in both themes,
system preference, saved selections after reload, and responsive theme controls.
It also checks that Local remains
active, Live cannot activate or navigate, and visible product copy uses professional
terminology. The earlier environment variable names remain compatible. It saves screenshots to the paths
printed in its result. Chrome's debugging port is not needed for normal operation.
