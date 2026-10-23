# PCAP / historical Random Forest resolution

The subsequent [final semantic disposition and gating stage](DISPOSITIONS.md)
records all 78 historical pairings as unresolved, adds controlled edge probes,
and exposes `compatibility_unvalidated` in the inference gate/integration summary.
It creates no executable PCAP contract and preserves this earlier audit below.

The current unmodified Python CICFlowMeter 0.5.0 export plus checked adapter
cannot supply a defensibly compatible input to `historical-rf-standalone-v1`.
**PCAP inference remains blocked. No replacement model was trained.**

See [the complete 78-feature report](historical-rf-v1/report.md) and
[machine-readable evidence](historical-rf-v1/report.json). The latter records
each installed export expression, known units/scaling, semantic assessment,
reference comparison coverage, fixture results, and hashes of inspected code.

## Findings and limits

- All 78 names and their order map correctly, and the real 30-flow fixture is
  finite. These structural checks do not establish semantic compatibility.
- The existing checked converter already scales 23 time fields from seconds to
  microseconds and preserves per-second rates. It checks the duplicate-header
  alias across 200,000 processed training rows. No new numeric corrections were
  made: correcting only these fields would leave the semantic blockers below.
- **Information loss:** distinct packet streams with true CWR counts of one
  and zero export identical dictionaries. CWR is replaced by forward URG. No
  deterministic CSV-only conversion can distinguish those streams.
- **Actual extraction-path error:** `FlowSession.process` inserts a new flow's
  first packet twice. Replaying the real 606-packet capture exports 636 packet
  occurrences in 30 flows. Counts, flags, byte summaries and rates can change.
- **Statistics:** singleton inter-arrival lists are discarded; packet-length
  standard deviation is population-based, whereas the pinned reference fixture
  uses sample standard deviation. A ddof conversion is only conditional on
  matching packet populations and length definitions, which are not established.
- **Lengths/headers:** whole captured frame lengths replace reference payload
  lengths; headers use IPv4 header size instead of reference TCP header size.
  Variable Ethernet/IP/TCP options prevent a universal constant subtraction.
- **Stateful features:** subflows copy whole-flow totals; positive ordered gaps
  do not reach active/idle tracking because latest time is updated first.
  Initial-window zero sentinels, bulk state, timeout/termination, direction, and
  reference edge conventions require historical implementation evidence.

The saved Java comparison has 24 mismatches in 78 comparisons, testing 13
features over six fixtures. That revision is not established as the historical
dataset generator. Its saved results were reused without rerunning Java or
editing previous outputs. No features are certified against the unknown actual
historical generator. The per-feature report's `incompatible` assessments refer
to demonstrated packet/reference semantics or current session-path failures;
they do not establish which undocumented formulas generated every training
column. `equivalent_local_only` and `transformable_*` likewise do not confer
historical compatibility.

This is a bounded impossibility result for recovering the required reference
semantics from the **current exported summaries**, together with missing
historical provenance. It is not a claim that re-extraction from raw packets,
an identified historical generator, or a future integration model is impossible.
No extractor patch is applied because packet-level repairs alone cannot certify
an unknown historical contract.

## Available labelled resources

- Eight CICIDS2017 `MachineLearningCVE` CSVs and their local archive provide
  labelled benchmark flow records. `network_traffic.csv` provides 200,000
  processed rows. These have no supplied paired original packet captures and
  generator/configuration manifest establishing the required 78-value parity.
- `data/pcap/bruteforce.pcap`, Zeek connection/FTP logs, and derived flow CSVs
  provide protocol observations, not independently verified attack labels for
  every flow. A capture name or FTP rule hit is not a valid replacement label.
- Saved localhost captures cover successful logins, mistakes, bursts, slow
  failures, repeated attempts in one connection, and recovery. Their control
  expectations validate application behaviour/rules. They are not a suitable
  representative flow-labelled benign/attack dataset for fitting and independently
  validating a new integration detector.

There is therefore no defensible replacement training dataset for the current
extractor/model pairing in the repository. Benchmark labels cannot be transferred
to unrelated captures. Historical artifacts/results and the strict inference
contract remain unchanged.

## Minimum next stage

Choose one finite prerequisite, before enabling PCAP ML inference:

1. Recover the historical generator revision, dependencies and configuration,
   with paired PCAP and all-78-feature reference outputs. Validate direction,
   segmentation, units, formulas and edge cases against that identified source.
2. If that provenance cannot be recovered, obtain authorised independently
   labelled benign/attack PCAPs with per-flow/session label provenance, including
   benign failures and multiple behaviours. Pin and test one packet extractor
   shared by training and inference; keep capture/session groups isolated across
   train, validation and final test. Then fit a separately versioned Random
   Forest integration model and contract, preserving historical results.

Raw packets can support recomputation; the current lossy exported summaries
cannot. No SOC, dashboard, ATT&CK or AI module is part of this stage.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m ml.preprocessing.audit_historical_compatibility --output /tmp/nids-compatibility-new
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/inference -p 'test_*.py' -v
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/detection -p 'test_*.py' -v
```

Choose a new output directory for each audit. It refuses overwrites, uses the
existing model read-only, extracts only to temporary files, and never runs a
training experiment. Local ignored artifacts and the inspected extractor are
required; unavailable fixture integration tests explicitly skip.

Verification for this stage: 32 inference/audit tests passed with no skips,
12 existing FTP unit tests passed, 17/17 synthetic session controls passed, and
7/7 saved capture scenarios passed replay. Replay outputs were written only under
`/tmp`. A before/after digest inventory verified 617 pre-existing ML files
unchanged; only `ml/inference/README.md` changed among those existing files.
The saved model, strict contract, training/retraining scripts, datasets and
historical results were untouched. `git diff --check` passed.
