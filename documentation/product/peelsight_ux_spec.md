# PeelSight — product UI/UX specification

**AI-Assisted Network Detection & Investigation**

**Peel the layers. See the evidence.**

19 October 2026 · Design specification v1 · Repository-grounded capability scope

This document specifies a product experience, not a claim that every proposed
screen has shipped. The present runtime is local and offline. This task changes
no application behavior, security policy, research artifact or stored evidence.

## 1. Product promise and UX principles

PeelSight helps a person answer five questions in sequence: **What happened?
What needs attention? Why? What evidence supports it? What should I do next?**

The primary experience is an investigation, not a collection of charts. Default
to a plain-language summary, one relevant next step and visible evidence links.
Technical detail is available one layer deeper without abandoning context.

1. **Lead with scope.** Say which capture and incident are being examined. Offline
   evidence is not continuous visibility of a connected network.
2. **Separate knowledge from judgment.** Observed facts, supported findings,
   hypotheses, unknowns, technique candidates and analyst decisions have distinct
   labels and components. Color never supplies missing certainty.
3. **Make evidence reachable.** A claim opens its source events, sessions and
   original packet references, ending at the retained capture and digest.
4. **Guide without deciding.** Next-step navigation uses recorded workflow state;
   it does not invent risk, rank incidents by inferred severity or make a verdict.
5. **Expose limits in context.** Place the relevant qualification beside a finding,
   time range, recommendation or unavailable capability, not only in a footer.
6. **Preserve provenance.** Friendly presentation never rewrites source labels,
   identities, timestamps, provider metadata or report semantics.

The interface should be calm and precise for a home-lab user, while allowing a
small organization's analyst to inspect the complete underlying record.

## 2. Verified implementation and design consequences

The review covered the current presentation service, HTTP routes, static UI,
pipeline and incident modules, inference gate, and relevant regression tests.
Source references below identify existing files and methods, not planned services.

| Existing implementation | What the UI may truthfully present |
|---|---|
| Presentation `server.py`, `service.py`; `static/index.html`, `app.js`, `style.css` | PeelSight dark product shell, capture catalog, asynchronous analysis, saved run history, evidence inspector, review and report actions. The public launcher is `ml.peelsight.server`; existing internal modules and saved records remain compatible. |
| `ml/pipeline/offline.py`, `schema.py`, `store.py` | Plaintext FTP/TCP port 21 session evidence, paired authentication observations, two existing rules, original packet references, retained capture, digest checks and explicit unsupported/excluded traffic. |
| `ml/incidents/correlation.py`, `repository.py`, `investigation.py` | Deterministic, alert-seeded grouping within a capture; bounded investigation; versioned incident records and evidence relationships. No cross-capture causal correlation. |
| `observables.py`, `timeline.py` in `ml/incidents/` | Deduplicated contextual candidates with provenance; exact recorded times, open session bounds, intervals, unknown timing and indeterminate ordering. |
| `analysis.py`, `ai_analysis.py`, `ai_artifact.py` | Deterministic baseline facts/findings/hypotheses/unknowns; guarded provider-neutral selection of baseline claims; persisted response validation. The configured offline provider is deterministic, not an external language model. |
| `attack_mapping.py`, local pinned knowledge | Evidence-supported ATT&CK candidates, currently including Password Guessing when its behavioral conditions hold. Confirmation is disabled for current evidence. |
| `analyst_review.py`, `response_recommendations.py` | Caller-attributed, append-only judgment on an exact analysis/candidate target. Conservative preservation/investigation proposals. No recommendation execution or action-approval endpoint. |
| `reporting.py`, `ml/integration/offline_soc.py` | Revalidated Markdown/JSON reports and cross-stage evidence audit. |
| `ml/inference/compatibility.py` | Historical model reference and explicit `pcap_unvalidated` status. No PCAP predictions or attack scores are produced. |

Important constraints verified in code:

- The HTTP catalog exposes the known fixture plus verified bounded acquisitions
  registered by the separate capture CLI. The web service does not accept arbitrary
  uploads or start interface capture. Continuous Live mode remains unavailable.
- A run completes asynchronously. Zero-incident captures retain inspectable evidence
  without a benign verdict; multi-incident captures provide explicit incident
  selection. Reviews/reports/drafts remain bound to that selection. The bounded
  capture-to-intake contract is documented in
  [P0-1](../project_readiness/bounded_capture_intake.md).
- Event `severity` and `confidence` are currently null. Recommendation priority,
  severity and confidence are also null. Display **Not assessed**, never an
  invented Low/Medium/High rating, risk score or percentage.
- The pipeline limits captures to 16 MiB, 100,000 packets and 4 MiB of FTP payload.
  It does not implement encrypted FTP inspection or general protocol detection.
- Original capture timezone and clock accuracy are unknown. Formatting a recorded
  instant as UTC does not establish the capture's original timezone or accuracy.
- The web server binds to loopback and authenticates individual HTTP Basic
  accounts. Account-bound request tokens, viewer/analyst/admin roles and run/source
  ownership protect access. Remote access requires SSH or an approved TLS gateway;
  this is not an enterprise identity or tenant platform.

Existing tests cover evidence integrity, uncertain timing, candidate qualification,
stale review targets, report validation, full workflow repetition and local HTTP.
Their presence is implementation evidence, not certification of production readiness.

## 3. Information architecture and application shell

Primary navigation:

```text
PeelSight
  Overview
  Alerts
  Investigations
    Selected incident
      Summary | Evidence | Timeline | Analysis | ATT&CK | Decision & actions
  Reports
  System
    Sources & setup | Capabilities & integrity
```

**Alerts** and **Investigations** are two views of the selected saved run, not
independent security databases. Reports remain bound to that run and its reviewed
incident. The first implementation must not imply an organization-wide queue.

Use a persistent 224 px sidebar, a 64 px context bar and a flexible content area.
The bar shows the selected workspace/capture and an operating-mode control:
**● Local** is active; **○ Live — Unavailable** is disabled. Local is a supported
operating mode, not a warning state. Selecting Local opens System details without
changing mode. Live has no route or activation action; its accessible description
explains that continuous monitoring is not implemented. Detailed capability limits
remain in System and relevant analysis/evidence context rather than repeated
global notices. No account avatar, organization switcher,
notification count, role badge or connected-sensor indicator without corresponding
backend state.

Use stable, addressable view state for the selected run and incident tab. Preserve
selection when navigating, reopening the evidence drawer or returning from a report.
History distinguishes **analysis runs** from **unique source evidence**: analyzing
the same capture twice must not inflate the number of independent incidents.

The brand mark uses three offset, open contour lines revealing a central point.
Keep it small and monochrome in navigation; no rotating or pulsing decorations.
There is no affiliation claim or borrowed identity from another security product.

## 4. Setup and onboarding

On first use, present **Set up your evidence workspace**, with three factual steps:

1. **Understand coverage.** “Analyze supported sessions from a saved network
   capture. PeelSight is not currently monitoring your network continuously.”
2. **Choose an available source.** Show the existing catalog entry, its available
   size and expected fingerprint. File presence means **Capture available**;
   integrity becomes **Verified for this analysis** only after validation succeeds.
3. **Start analysis.** Name the stages, explain that evidence is retained locally,
   then offer **Analyze capture**. No invented setup percentage or connection test.

Use a compact optional notice, **Live network connection — not available in this
installation**, with an explanation. Do not show an enabled Connect network,
Start monitoring, device discovery, integration authorization or upload control.
These require future backend work.

Onboarding completion is view state only. It does not change the capture catalog,
assert coverage, create an analyst identity or alter stored evidence. If the source
is unavailable, show the required local source information and **Check again**;
never substitute generated traffic or labels.

## 5. Overview: attention before metrics

The first viewport answers **What requires my attention?**

```text
PeelSight                         Local workspace / Offline analysis
Overview                         [Analyze capture]

[Coverage: saved capture only] [Latest recorded analysis: timestamp]

Attention
  Incident requiring review / interrupted analysis / no analysis yet
  Plain-language reason and one next action

Selected investigation
  Rule alerts | Supporting sessions | Evidence verification

Recent analyses
  Source · created at · processing state · review state · Open
```

Use at most three primary summary values: alert count, supporting session count
and evidence verification state. Additional observable/timeline counts belong
inside the investigation. Every count says **selected capture** or **bounded
incident**. Do not sum repeated runs into incident totals or infer a protected
device count from endpoint addresses.

The leading status is **Review required**, **Analysis in progress**, **Analysis
interrupted**, or **No analysis yet**, derived from actual records. It is never
**Your network is safe**. No-alert evidence does not prove benign traffic.

Next-step routing is explicit and deterministic:

| Recorded state | Suggested next action |
|---|---|
| No analysis | Analyze available capture |
| Running | View processing stages |
| Failed/interrupted | Inspect failure; start a new analysis |
| Ready, no review | Open incident evidence |
| Latest judgment needs more evidence | Inspect unknowns and investigation proposals |
| Review recorded, no current report | Generate reviewed incident report |
| Current report available | View or export report |
| Target/history changed | Refresh context before submitting judgment |

No bandwidth sparklines, real-time activity graphs, uptime percentages, blocked
attack counters or fabricated health scores. They lack current data sources.

## 6. Alerts

Use a clean table: **Detection · Review state · Severity · Endpoints · Time basis
· Evidence · Investigation**. Detection names receive a plain-language explanation;
the original rule identifier remains accessible. Severity is **Not assessed** for
current null values, with a neutral icon rather than a critical-colored row.

Time is a structured cell: recorded instant or supported interval, explicit UTC
display label, and a badge such as **Session timing only**. Never label a session
end proxy as the exact attack time. Unknown ports/times remain **Not recorded**.

Selecting an alert opens a side panel with its threshold/window exactly as stored,
source/destination roles, linked sessions and evidence references. **Investigate**
opens the same incident with that alert selected. A detection-source badge says
**Rule**; the adjacent capability note says **PCAP ML unavailable** where relevant.

Client-side filtering of already loaded rows is acceptable. Label its scope; do
not suggest a global backend search. No bulk suppression, severity editing,
assignment, acknowledgement or alert deletion is implied by this screen.

## 7. Incident investigation: the primary workspace

Use a persistent incident summary above tabs, a central evidence surface and an
optional 360 px evidence drawer. On a 1440 px laptop viewport, preserve at least
600 px for the central reading area; use a modal drawer when space is insufficient.

```text
Incident / short ID                     Lifecycle: OPEN
Repeated authentication rejections      Review: not recorded
Severity: Not assessed                  [Review evidence]
Source capture · observed range · verified evidence binding

Summary | Evidence | Timeline | Analysis | ATT&CK | Decision & actions

Main investigation content              Evidence drawer
  What is observed                        Source record
  What pattern is supported               Session / packet references
  What remains uncertain                  Original capture / SHA-256
  What to examine next                    Related evidence navigation
```

The summary sentence comes from `incident_summary.statement` or a faithful display
of typed observations, not a new generated security conclusion. Show the incident
ID, lifecycle, latest review decision, endpoint roles, bounded scope and source.
Keep lifecycle **OPEN / REVIEWED / CLOSED** separate from reviewer decisions. The
repository has lifecycle methods, but no HTTP lifecycle mutation route currently.

The Summary tab contains a short behavioral finding, a visible unknown, supporting
counts and links to the evidence. The Evidence tab progressively exposes alert →
authentication observation → session → packet ordinal → capture digest.

Endpoints are **observed source/destination**, never automatically **attacker**,
**victim**, **infected device** or discovered inventory. A compact endpoint/session
relationship diagram may use actual links; edges mean **supported by / contained
in**, not inferred attack movement or causality. Supply an equivalent accessible
list. Do not draw unsupported network topology.

Observables show type, normalized value, first/last supported observation range,
context and source references. Use **Observed endpoint** or **IOC candidate**;
no reputation, malicious label or enrichment badge is assigned.

### Evidence drawer contract

- Full stable reference, record type, original values and version/provenance.
- Contextual source links and a breadcrumb back to the selected claim.
- Capture SHA-256 and packet ordinal where supported; no claim of raw packet
  decoding beyond available records. Do not assign a precise reply packet if the
  current schema only attributes a supporting session.
- “Digest checks verified consistency with retained evidence” rather than an
  unqualified tamper-proof guarantee.
- Render evidence strings as data; use text-safe rendering and preserve original
  timestamps and field values. Offer full identifiers without forcing them into
  every table cell.

### Timeline contract

Exact recorded instants use a point marker; intervals use a range bar; session
start/end bounds use an open cap and directional extension; unknown time occupies
a separate **Timing unavailable** lane. Visible labels explain the distinction.

Offer **Why this ordering?** with the existing pairwise relation and timing basis.
Overlapping/touching ranges are **Order indeterminate**, not confirmed simultaneous
actions. Display indexes/tie-breaks are not temporal assertions. No event spacing,
animation or connecting arrow may imply an invented duration or causal sequence.

## 8. AI-assisted investigation

Use **Analysis** as an investigation tab, with the persistent mode label
**Deterministic evidence analysis · external AI not connected**. The product
category can be AI-assisted; this installation's actual analysis mode must remain
visible. Provider unavailability does not make the deterministic baseline vanish.

Replace a chat surface with five navigational prompts:

| Prompt | Existing source and interaction |
|---|---|
| What happened? | Open the incident summary and observed facts |
| Why is this suspicious? | Open supported behavioral findings and the rule conditions |
| Show supporting evidence | Open claim citations and the evidence drawer |
| What remains unknown? | Open the unknowns and evidence limitations |
| What should I investigate next? | Open existing recommendations after review; before review, show unknowns and the evidence-review step |

These are views of existing records, not new questions sent to an unconfigured
provider. No streaming answer animation, generated confidence, invented analyst
conversation or unsupported free-text question box.

Each claim card has one explicit type:

| Type | Label and meaning |
|---|---|
| Observed fact | Directly supported source observation |
| Supported finding | Evidence supports a behavioral pattern, not intent |
| Hypothesis | Possible explanation; not established |
| Unknown | Evidence is insufficient or outside coverage |

Show the source citation beside the claim, and expandable supporting references,
baseline/version information and limitations. Do not elevate a claim because the
provider selected it. Rejected/unavailable provider output is a typed failure state;
the UI retains the deterministic analysis and never substitutes a successful result.

## 9. ATT&CK

Present a technique card with identifier/name, **Candidate — requires review**,
behavioral rationale, supporting claim/session references and what is not established.
Use the pinned local knowledge version in secondary detail.

Current qualification is textual, not a confidence percentage. A supported
pattern can justify considering Password Guessing without establishing intent,
password variation, account identity, compromise or attribution. An approved
judgment does not change the backend candidate/confirmation fields.

When no mapping is supported, say **No technique candidate supported by this
evidence**. Do not populate a technique matrix, heatmap or campaign story from a
single candidate. Candidate review opens its exact existing review target.

## 10. Analyst decision and recommended actions

Review form: visible target scope, concise evidence summary, **Approve / Reject /
Needs more evidence**, authenticated reviewer name and required rationale. The
reviewer name is read-only and supplied from the authenticated account; the server
rejects impersonation. Historical/standalone CLI review records retain their
original caller-attributed semantics.

Before submission, confirm: **Record this judgment on the referenced analysis /
technique candidate? This does not authorize a response action.** Show the chosen
decision and rationale. Preserve the exact target hash and latest-review token from
the server. A changed target/history stops submission, preserves text and offers
**Refresh evidence**; never automatically resubmit a judgment.

Success shows the actual reviewer, timestamp, decision and target reference.
Subsequent judgments append history rather than editing earlier decisions. A new
judgment invalidates the currently presented report until regenerated.

Recommendations appear as readable proposal cards: **Preserve evidence**, **Seek
additional logs**, **Investigate additional sessions**. Each shows why, supporting
evidence and **Requires analyst approval · Not executed**. Explain that the preceding
candidate review is not approval of these recommendations.

The current backend does not record approval of a proposed action and has no
execution mechanism. Therefore, no **Approve action**, **Block IP**, **Isolate
device**, **Run**, or **Mark executed** button. Future action authorization needs
its own scoped target, permission controls, audit trail and execution integration;
it must not reuse candidate approval as a shortcut.

## 11. Reports

Provide a professional reading view before advanced technical detail:

1. Bounded incident summary and source scope.
2. Observed facts and supported findings.
3. Hypotheses, unknowns and timing limitations.
4. Supporting sessions, contextual observables and evidence-linked timeline.
5. Analysis mode and guarded-analysis status.
6. ATT&CK candidates and qualifications.
7. Analyst decision/history and conservative recommendations.
8. Capture/provenance/digest references and execution status.

Render existing report sections, not a separate reporting model. Current downloads
are **Markdown** and **JSON**; do not advertise PDF generation or scheduled delivery.
Retain machine-readable original fields and provenance in exports.

The current web workflow requires a review before final report generation.
Before that, label the view **Investigation summary — review not recorded**.
Repeated generation reuses an unchanged current snapshot. A new review shows
**Report needs regeneration** rather than exposing an old report as current.
Historical immutable files remain stored, but a general historical-report browser
is not yet an available HTTP feature. Audit failure blocks trusted report display.

## 12. System health: capability states, not a synthetic score

Use **System** for source setup, capability coverage and evidence consistency.
There is no standalone health/telemetry endpoint. Immediate views must distinguish
freshly checked evidence, run metadata and capabilities not exposed by the API.

| Component | Current evidence for status | Honest presentation |
|---|---|---|
| Capture source | Bootstrap catalog file availability; validation at start | Available / missing; integrity pending until validated |
| Processing | Run status and completed stage IDs | Waiting / processing / complete / failed / interrupted; no estimated percentage |
| Detection | Persisted capture summary and rule events | Supported FTP rules and actual selected-run counts; no continuous coverage claim |
| Evidence store | Successful investigation validators and integrity scope | Verified for selected evidence / verification failed / not checked |
| Analysis | Deterministic completion and guarded provider status | Deterministic available; external AI not configured / unavailable |
| Historical model | Existing ML status/reference | `historical-rf-standalone-v1`; `pcap_unvalidated`; inference not attempted |
| ATT&CK | Verified mapping collection/knowledge provenance | Local candidate mapping available; qualified scope |
| Recommendations | Existing execution/approval fields | Proposals only; action approval and execution unavailable |
| Local service | Current request success/failure | Last checked now / connection unavailable; not measured uptime |

Show **Checked at** for a current request separately from **Analysis created at**
and recorded packet time. There is no measured sensor heartbeat, CPU utilization,
storage capacity, collection rate or overall system-health SLA.

The detailed compatibility assessment exists as a Python interface and integration
audit output, but is not a general health route. Exposing it before report audit
requires a small, read-only API extension. Do not copy internal assessment logic
into JavaScript or assume a verified assessment from the blocked status alone.

## 13. Design system

### Foundations

Dark-first, restrained and legible. Use a local system sans-serif stack; optionally
bundle a licensed font later, never require an external font request. Use a local
monospace stack only for IDs, addresses, packet ordinals and exact timestamp detail.

### Theme behavior and placement

Dark is the baseline and fallback. Before an explicit choice, follow the operating
system's color preference; a Light system preference selects the intentional Light
palette. Once a user chooses Light or Dark, that choice takes precedence over
system changes and persists across reloads in browser storage. Synchronize a
changed preference across tabs. If storage is unavailable, keep the selection
usable for the current session without blocking the application.

On desktop, a Sun/Moon control sits at the top-right beside the Local/Live indicator.
Its label shows the current theme; its tooltip and accessible name describe the
next theme. Use a native button with keyboard focus and a pressed state for Light.
Below 768 px, hide the header control and show the same setting under **Appearance**
in the navigation drawer, with a 44 px touch target. Keep theme selection out of
the dashboard's primary content and preserve operating-mode clarity.

Resolve the saved/system preference before loading the stylesheet to prevent a
flash of the wrong palette. Use a bundled script compatible with the existing
content security policy; no inline script or external preference service. Theme
changes are immediate, with no animated color transition. They change presentation
only: evidence, pending review input, pipeline state and exported reports remain
untouched. Native form controls and browser chrome follow the selected color scheme.

- Display 30/38 px, page title 24/32, section title 18/26, body 14/22, table 13/20,
  metadata 12/18. Avoid shrinking evidence qualifications below 12 px.
- Spacing scale: 4, 8, 12, 16, 24, 32, 48 px. Primary control height 40 px;
  touch-facing targets at least 44 px. Cards use 10 px radii, dialogs 14 px.
- Thin borders and restrained elevation distinguish layers. No luminous outlines,
  decorative topology, animated particles or transparency-dependent reading surfaces.

### Semantic color tokens

| Token | Dark | Light | Use |
|---|---|---|---|
| Canvas | `#0B1117` | `#F4F7F8` | Application background |
| Surface | `#111B24` | `#FFFFFF` | Cards and reading panels |
| Raised surface | `#172330` | `#EAF0F4` | Drawer and selected context |
| Border | `#31424F` | `#C3D0D8` | Decorative structural separation |
| Control border | `#6B8192` | `#738794` | Inputs, buttons and the theme control |
| Main text | `#E7EDF3` | `#172B39` | Body content and primary labels |
| Secondary text | `#A3B3C2` | `#4B5F6F` | Supporting text |
| Muted text | `#8A9DAD` | `#596D7B` | Metadata that remains readable |
| Brand accent | `#9BD8C2` | `#1C6B52` | Active navigation and brand emphasis |
| Primary action fill | `#9BD8C2` | `#176C51` | Dark text on the Dark palette; white text on the Light palette |
| Evidence | `#8FBFFF` | `#175E9F` | References, observed facts and focus |
| Attention | `#E9BE6A` | `#80520C` | Needs review, uncertainty and limitations |
| Failure | `#F48F96` | `#9D3047` | Failed validation or operation; future explicit severity only |

Both palettes use the same semantic variables and component rules. Light uses
cool neutral surfaces, deep green actions, darker evidence blue and purpose-chosen
status fills; it is not an inversion. Component background, border, hover, disabled,
dialog, table, code and status colors resolve through these shared tokens.

Target text contrast of at least 4.5:1 for normal text and 3:1 for large text;
verify actual component combinations before implementation acceptance. Small
borders are decorative, not the sole focus or control boundary. Primary buttons
use theme-appropriate text on their dedicated action fill. A green/teal verification badge means a specific
consistency check passed, never that the network is secure.

Use a consistent local 20 px outline icon set: layers, alert, folder/investigation,
linked evidence, clock/range, structured analysis, decision, document and status.
Use 1.5–1.75 px strokes. Icons accompany labels; not icon-only technical navigation.
No emoji-based severity system. Explicit severity, when supported in the future,
uses text and shape as well as color; unknown severity stays neutral.

### Component hierarchy

```text
ApplicationShell
  WorkspaceContextBar / SourceScopeIndicator
  ThemeControl: header on desktop / navigation Appearance on mobile
  PrimaryNavigation
  Overview / Alerts / Investigation / Reports / System
    IncidentHeader / LifecycleBadge / ReviewState
    NextStepPanel
    ClaimCard: fact | finding | hypothesis | unknown
    EvidenceReference / EvidenceDrawer / CaptureIntegrityPanel
    SessionTable / ObservableTable / RelationshipList
    TimelineEntry: point | interval | open bound | unknown
    TechniqueCandidateCard
    ReviewTarget / DecisionForm / ReviewHistory
    RecommendationCard / ExecutionBoundary
    ReportReader / ExportControls
  ProcessingState / InlineError / StatusAnnouncement / ConfirmationDialog
```

View components consume existing typed records. State derived for navigation is
not persisted as a second security, severity, review or recommendation model.

## 14. Responsive behavior and interaction states

At 1440 px, use the full sidebar and central reading surface with optional drawer.
At 1024–1279 px, narrow navigation and open evidence in an overlay. Below 768 px,
use a labelled navigation sheet, stack the summary, keep the next action visible
and convert appropriate tables to labelled cards. Preserve technical columns in
an explicitly scrollable region when conversion would lose meaning.

Tabs remain keyboard-operable with a clear active state; dialogs restore focus
to their opener. Provide skip navigation, table headers, descriptive citation link
names and live announcements for processing/review/report results. Do not announce
every polling tick. Honor reduced motion. No status relies only on hue or hover.

| State | Behavior and copy direction |
|---|---|
| Initial | “No analysis yet. Choose an available capture to begin.” |
| Loading saved evidence | “Verifying saved investigation…”; structured skeletons, no invented values |
| Running | Actual stage names and completed steps; one run at a time; keep read-only navigation available |
| Failed | Explain the failed operation, preserve artifacts, offer a new run or inspection; do not offer unsupported resume/cancel |
| Interrupted | “Analysis stopped before completion. Existing evidence was preserved.” |
| No supported traffic | Retain verified capture metadata/status/evidence without implying benignness. No incident review/report is created without a rule-seeded incident. |
| Empty category | “No hypothesis recorded” or “No supported technique candidate”; never create content to fill space |
| Source unavailable | Name the missing source; no automatic fallback capture |
| AI unavailable | Baseline analysis remains readable; show unavailable provider state |
| Integrity failed | Block affected trusted detail/report/review; no silent repair or green verification |
| Stale decision | Keep rationale, refresh exact target/history, require explicit resubmission |
| Review success | Show recorded decision and timestamp; no “threat confirmed” message |
| Report success | Show current report identity, audit result and actual download formats |
| Local API unreachable | Mark displayed data as previously loaded; disable mutations and offer reconnect |

Use inline errors for validation and persistent integrity failures. Use brief status
notifications for saved decisions and report completion. A notification must not
be the only record of an important action. No delete or destructive-response
control is introduced; future destructive actions need separate authorization.

## 15. Key journeys and differentiating interactions

**New user:** open local workspace → understand offline scope → select available
capture → run analysis → see attention item → open the incident summary.

**Investigating user:** alert → supported pattern → source session → packet
reference → retained capture → inspect uncertainty → record judgment → inspect
recommendations → generate report.

**Returning user:** select saved run → reverify evidence → inspect latest review
and report state → append a new decision if warranted → regenerate the report.

Five distinguishing interactions, all grounded in existing records:

1. **Evidence peel:** a consistent drawer follows claim → event → session → packet
   → capture. Every layer preserves source context rather than opening a new page.
2. **Known / unknown pairing:** the most important supported finding appears beside
   the relevant unknown, so a convincing pattern never hides its qualification.
3. **Honest time lens:** points, intervals and open bounds visibly explain what can
   and cannot be ordered. Pairwise evidence is available on demand.
4. **Decision boundary:** the exact reviewed target stays visible when judgment is
   recorded, and candidate approval never visually unlocks an execution control.
5. **Next useful step:** one state-derived action guides the user through evidence,
   judgment and reporting without manufacturing a threat priority or AI command.

## 16. Delivery boundary and implementation order

| Capability | Immediately implementable with current web API | Requires an adapter extension or future backend |
|---|---|---|
| Brand, dark shell, responsive components, accessible states | Yes; presentation changes only | None for the stated scope |
| Onboarding and source readiness | Expose fixture and completed acquired-source catalog; validate before intake | Bounded acquisition uses the separate CLI; arbitrary uploads, interface setup in the UI and continuous monitoring remain unavailable |
| Overview / alerts / incident selection | Project verified capture-wide alerts and selected-incident detail; support zero/one/multiple outcomes | Global search and cross-capture aggregation remain outside the current scope |
| Evidence, observables, timeline, relationship view | Yes; existing references and ordering data | Device inventory, reputation and broader protocol inspection are future backend work |
| Structured analysis prompts | Navigation to existing claims/unknowns/proposals | External provider configuration, new question answering and provider operations require backend integration |
| ATT&CK candidates | Existing mapping, qualification and knowledge metadata | Broader knowledge coverage and confirmation require new validated evidence/policy |
| Analyst judgment | Existing exact-target review and append-only history | Authenticated identity, roles and assignment are future backend work |
| Incident lifecycle changes | Show current status | Expose existing repository transitions through a separately authorized HTTP action |
| Recommendations | Read existing proposals, rationale and approval boundary | Recommendation-specific approval, execution and execution audit are not implemented |
| Reports | Read current projection, generate after review, download Markdown/JSON | Historical snapshot browser needs adapter semantics; PDF/scheduling are future capabilities |
| System coverage | Display current processing, evidence integrity and ML unavailability | Detailed compatibility endpoint is a small read-only extension; telemetry/sensor heartbeat is future backend work |

Recommended sequence:

1. Replace the presentation shell and brand language; introduce shared dark tokens,
   typography, keyboard focus and source-scope components.
2. Consolidate the current workflow into the incident workspace and evidence drawer;
   add the state-derived next action and exact source-scope labels.
3. Apply the claim/timing/ATT&CK components; preserve all existing uncertainty,
   typed failures and citation behavior.
4. Refine exact-target review, recommendations and current-report regeneration;
   retain the existing backend validators and HTTP submission fields.
5. Add capability-based System and onboarding views using available records. Propose
   any missing read-only adapter separately, rather than adding assumed telemetry.

No detector, model, label, threshold, correlation policy, recommendation policy,
provider behavior or frozen validation result changes as part of this design work.

## 17. Acceptance checks for a later UI implementation

- A new user can identify offline scope, current source and next step without
  reading a technical appendix. No screen claims a network connection or protection
  level that the backend cannot establish.
- All counts resolve to the selected run's existing records; repeat analyses are
  not counted as independent security incidents.
- Every important claim reaches its supporting event/session, packet reference
  and original capture; exclusions and unknown attribution granularity remain visible.
- Null severity/confidence, unknown timezone, open bounds and indeterminate order
  are preserved in all surfaces and exports.
- The external provider state and deterministic analysis mode are explicit. No
  streaming dialogue or unsupported generated conclusion appears.
- Review confirmation records the existing target/history tokens and preserves
  text on conflict; no judgment authorizes action execution or confirms a technique.
- Reports are loaded/generated through existing validation and export methods;
  stale reports cannot be presented as current after a new decision.
- Keyboard, contrast, responsive layout, loading/error states and text-safe evidence
  rendering are checked in the browser, not inferred from design tokens alone.
- Existing pipeline, incident, analysis, review, reporting and integration tests
  continue to pass; workflow repetition preserves substantive evidence identity.

Only this specification is delivered in the current task. The existing interface
and backend remain unchanged; proposed screens, visual tokens and interactions
require a subsequent implementation and browser-validation pass.
