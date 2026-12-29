# PeelSight

**AI-Assisted Network Detection & Investigation**

PeelSight brings capture analysis, evidence-linked investigation and analyst judgment
into one workspace. **Local** mode supports saved-capture processing; **Live** mode
is unavailable until continuous monitoring is implemented. The NIDS-AI-SOC
historical ML research baseline remains separate from operational PCAP inference.

> **Current status:** The historical offline ML/retraining baseline is preserved. A separate offline FTP evidence-to-report SOC workflow is implemented and can be reproduced with the [integration workflow and audit](ml/integration/README.md). PCAP Random Forest inference remains explicitly `pcap_unvalidated`; Analysis uses the current deterministic provider; external provider configuration is not available in the UI. Live monitoring and response execution are not implemented.

## Network detection and platform access

Only supported network observations from PCAP feed the NIDS. The offline FTP
control produced 30 sessions, 30 attempts and two expected rule alerts. Replaying
it requires the separately supplied, hash-pinned capture described in the
[setup guide](ml/demo/README.md). Git excludes raw captures. Bounded acquisition
ends before offline analysis.

Seven experimental packet rules also run on every analysed capture: port scan,
packet flood, host sweep, connection rate, connection flood, stealth scan and
repeated remote-login connections. The Alerts page lists what they report as
candidates for review. A candidate is not an alert or an incident: it has no
severity, analyst decision or report. The thresholds are starting values that
were not tuned on real traffic, so operational port-scan and DoS coverage
remains unverified. Connection rate cannot run on packet captures yet.

Browser sign-ins control access. Neither success nor failure creates a detection
run. Authorized users can inspect historical platform authentication records and
export existing reports, but cannot revise them or generate new reports from them.
See the [evidence boundary](documentation/project_knowledge/architecture.md#network-evidence-and-platform-history)
and [Phase 1 verification](documentation/project_knowledge/project_status.md#phase-1-verification).

## Run PeelSight

For a reproducible installation and private workspace setup, follow the
[single-instance deployment runbook](documentation/project_readiness/deployment_runbook.md).
The installed startup is `peelsight serve --workspace /absolute/workspace --port 8766`.
The existing repository command remains compatible:

```bash
venv/bin/python -B -m ml.peelsight.server --workspace /tmp/peelsight-workspace --port 8766
```

Open **http://127.0.0.1:8766** to run the existing FTP evidence pipeline, investigate
the incident, inspect citations/timeline, review the ATT&CK candidate and generate
the existing report. No frontend build or external services are needed. See the
[setup and investigation guide](ml/demo/README.md) for prerequisites, honest AI/ML
boundaries and regression checks.

## Intended workflow

Packet Capture → Detection → Investigation → IOC Extraction → Timeline → AI Incident Analysis → MITRE Mapping → Response → Report

The historical research measurements concentrate on **Detection** and the question of **when, how often, and with how many labelled samples to retrain**. The offline SOC workflow independently consumes verified FTP rule/evidence records; it does not claim PCAP/ML compatibility or change those research results.

## Historical offline research

- Cleaned CICIDS2017 flow CSVs; mapped `BENIGN` to 0 and attack labels to 1; trained a Random Forest binary detector.
- Tested detection on introduced Friday DDoS and PortScan attack traffic while evaluating retention on old Tuesday/Wednesday/Thursday traffic.
- Compared a fixed detector, periodic retraining (every 1, 2, or 3 windows), and an adaptive trigger using model-output drift signals.
- Evaluated a stable-traffic control with the same trigger thresholds.
- Compared 1%, 5%, 10%, and 25% newly labelled attack samples under both a fixed update schedule and independently running adaptive triggers.
- Repeated the principal comparisons across five random seeds (42–46). The experiments and limitations are recorded in [retraining_experiments.md](documentation/retraining_experiments.md).

## Main offline findings

Each changing-traffic run has six 10,000-flow windows with introduced DDoS/PortScan attack proportions increasing from 5% to 50%. The first table reports the **mean across five seeds** of pooled incoming attack recall measured **before** retraining on each window.

| Retraining policy | Incoming attack recall | Mean retrainings per six windows |
| --- | ---: | ---: |
| No retraining | 28.298% | 0 |
| Every 1 window | 96.826% | 6 |
| Every 2 windows | 92.302% | 3 |
| Adaptive trigger, 5% new attack samples | 92.008% | 1.8 |

The adaptive trigger fired **0 times in 30 constructed stable-traffic windows** (six per seed). That observation applies to this control; it is not a field false-alarm estimate.

When each sample-size setting used its **own adaptive retraining decisions**, the results were:

| New attack share per update | Incoming attack recall | Mean retrainings | Mean newly labelled attack rows per seed |
| ---: | ---: | ---: | ---: |
| 1% | 89.858% | 3.2 | 80 |
| 5% | 92.008% | 1.8 | 240 |
| 10% | 92.120% | 1.8 | 500 |
| 25% | 92.591% | 2.0 | 1,500 |

The 5% policy offers a useful measured trade-off for this experiment. The 25% policy achieved the highest mean recall of these four settings, at a substantially higher label cost. Neither figure establishes an optimal value for real networks.

## Run the experiments

Run from the project root with a Python environment containing NumPy, pandas, and scikit-learn. Place the CICIDS2017 `MachineLearningCVE` CSVs under `ml/data/raw/MachineLearningCVE/`. The files are large and intentionally excluded from Git.

```bash
python ml/training/stable_traffic_control.py
python ml/training/multiseed_validation.py
python ml/training/sample_size_followup.py
python ml/training/adaptive_sample_size.py
```

Run `multiseed_validation.py` before the two sample-size scripts: they use its saved baseline cycles for replay checks. The scripts save detailed CSVs, logs and notes under `ml/results/`, which is also excluded from Git. The full five-seed run may take several minutes. For the review, the local saved results and the written experiment document show the completed evidence without rerunning every model.

## Limits and remaining work

- These are controlled, offline mixtures of traffic from **CICIDS2017**; they do not establish real-time performance, verified chronological concept drift, or detection of actual zero-day attacks.
- Retraining assumes accurate attack labels are immediately available after a trigger. The project has not yet implemented analyst verification or label delay.
- Source-row-disjoint training, test and stream windows do not eliminate duplicate flows, common sessions, host overlap or capture-specific cues. Independent or chronological validation is needed.
- The implemented offline SOC stages include bounded incident investigation, contextual observables, uncertain timelines, deterministic analysis, a guarded deterministic analysis adapter, ATT&CK candidates, caller-attributed analyst review, non-executing recommendations and evidence-linked reporting. See the [integration scope and limitations](ml/integration/README.md); live monitoring, validated PCAP ML and actual response execution are not demonstrated.

For earlier strategy comparisons, sample-size experiments, exact methods and per-experiment caveats, see [the project experiment document](documentation/retraining_experiments.md).
