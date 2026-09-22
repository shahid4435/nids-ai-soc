# NIDS-AI-SOC

An engineering major project extending earlier network intrusion detection work. The intended system combines **ML-based network anomaly detection** with **AI-assisted incident analysis** in an operational SOC workflow.

> **Review status (September 2026):** The offline ML detection and retraining experiments are implemented and documented. Live capture and the investigation/AI-SOC stages remain planned; they have not been demonstrated.

## Intended workflow

Packet Capture → Detection → Investigation → IOC Extraction → Timeline → AI Incident Analysis → MITRE Mapping → Response → Report

The current code and measurements concentrate on **Detection** and the question of **when, how often, and with how many labelled samples to retrain**.

## Implemented and tested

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
- Next implementation phases are live packet capture with matching flow features, alert investigation and IOC extraction, a timeline, AI incident analysis, MITRE ATT&CK mapping, response suggestions and report generation. These components should be described as implemented only once built and demonstrated.

For earlier strategy comparisons, sample-size experiments, exact methods and per-experiment caveats, see [the project experiment document](documentation/retraining_experiments.md).
