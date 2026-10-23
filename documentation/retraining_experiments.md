**# Retraining Experiments**

**## 1. Purpose**

The purpose of these experiments is to study how the ML-based NIDS model can adapt to new network attacks while retaining its ability to detect previously known attacks.

The experiments focus on three questions:

1\. Does retraining improve detection of new attacks?

2\. Does retraining cause the model to forget previously known attacks?

3\. How much new attack data is required for effective retraining?

The experiments use the CIC-IDS2017 dataset and a Random Forest classifier.

\---

**# 2. Retraining Strategies**

Three approaches were compared.

**### 2.1 Baseline**

The original model is used without any retraining.

This shows how well the existing model handles new attack traffic.

**### 2.2 Batch-only Retraining**

The model is retrained using only the newly observed attack data.

This represents a simple adaptation strategy where the old training data is not included.

**### 2.3 Incremental Retraining**

The model is retrained using:

**\*\*Old training data + selected new attack data\*\***

This allows the model to learn the new attack while retaining knowledge of previously known attacks.

\> Note: In this project, "incremental retraining" means retraining a new Random Forest using old + new data. It is not true online learning using \`partial_fit\`.

\---

**# 3. Experiment 1 — Retraining Strategy Comparison**

**## Objective**

To determine how different retraining strategies respond to previously unseen attack traffic.

The experiment compared:

\* Baseline

\* Batch-only retraining

\* Incremental retraining

The new traffic consisted of DDoS traffic.

**## Results**

\| Strategy    | New DDoS Recall |   FPR | Training Time |

\| ----------- | --------------: | ----: | ------------: |

\| Baseline    |          63.00% | 0.00% |       68.09 s |

\| Batch-only  |          99.93% | 0.00% |        0.10 s |

\| Incremental |          99.79% | 0.00% |       71.26 s |

**## Observation**

The baseline model detected only 63% of the new DDoS traffic.

Both retraining approaches greatly improved detection of the new attack.

Batch-only retraining was much faster because it used only the new data.

However, this experiment alone does not show whether the model still remembers previously known attacks.

\---

**# 4. Experiment 2 — Old Attack Retention**

**## Objective**

To determine whether retraining on only new attack data causes the model to forget previously learned attacks.

Previously known attack traffic from the training scenarios was used for evaluation.

**## Results**

\| Model                  | Old Attack Recall |

\| ---------------------- | ----------------: |

\| Baseline               |            99.99% |

\| Batch-only Retraining  |             0.15% |

\| Incremental Retraining |            99.99% |

**## Observation**

Batch-only retraining almost completely lost its ability to detect previously known attacks.

This is an example of **\*\*catastrophic forgetting\*\***.

Incremental retraining retained the previous attack detection capability while also adapting to the new traffic.

**## Importance**

This experiment shows that simply retraining the model using the newest attack samples is unsafe for a continuously operating NIDS.

The model needs access to previous knowledge during retraining.

\---

**# 5. Experiment 3 — Multiple New Attacks**

**## Objective**

To verify whether the previous observation also occurs when multiple new attack types are introduced.

The new traffic consisted of:

\* DDoS

\* PortScan

The model was evaluated on both new attacks and previously known attacks.

**## Results**

**### New Attack Detection**

\| Strategy    | New Attack Recall |   FPR |

\| ----------- | ----------------: | ----: |

\| Baseline    |            31.05% | 0.05% |

\| Batch-only  |            99.82% | 0.00% |

\| Incremental |            99.64% | 0.05% |

**### Old Attack Retention**

\| Strategy    | Old Attack Recall |

\| ----------- | ----------------: |

\| Baseline    |            99.99% |

\| Batch-only  |             0.00% |

\| Incremental |            99.99% |

**## Observation**

The baseline model performed poorly on the new attack traffic.

Batch-only retraining learned the new attacks effectively but completely lost detection capability for the old attacks.

Incremental retraining achieved high detection of the new attacks while retaining the old attack detection capability.

**## Conclusion**

The experiment provides stronger evidence that retraining should include both previous knowledge and newly observed attack data.

\---

**# 6. Experiment 4 — Retraining Sample Size**

**## Objective**

After selecting incremental retraining, the next question was:

**\*\*How much new attack data should be used during retraining?\*\***

Four sample sizes were tested:

\* 10%

\* 25%

\* 50%

\* 100%

The experiments were performed separately for DDoS, PortScan, and combined DDoS + PortScan traffic.

\---

**# 7. DDoS Sample-Size Experiment**

**## Results**

\| New Attack Data Used | DDoS Recall | Old Attack Recall |     FPR |

\| -------------------- | ----------: | ----------------: | ------: |

\| 10%                  |      99.82% |            99.99% | 0.0246% |

\| 25%                  |      99.90% |            99.99% | 0.0246% |

\| 50%                  |      99.93% |            99.99% | 0.3541% |

\| 100%                 |      99.96% |            99.99% | 9.5397% |

**## Observation**

Increasing the amount of new DDoS data produced only a small improvement in recall.

However, using all available attack data caused a large increase in false positive rate.

The 10% sample already achieved very high detection while maintaining a very low FPR.

\---

**# 8. PortScan Sample-Size Experiment**

**## Results**

\| New Attack Data Used | PortScan Recall | Old Attack Recall |     FPR |

\| -------------------- | --------------: | ----------------: | ------: |

\| 10%                  |          99.95% |            99.99% | 0.0282% |

\| 25%                  |          99.97% |            99.99% | 0.0282% |

\| 50%                  |          99.98% |            99.99% | 0.0282% |

\| 100%                 |          99.98% |            99.99% | 0.0282% |

**## Observation**

All tested sample sizes achieved very high PortScan recall.

Increasing the sample size produced only a very small improvement.

The FPR remained almost unchanged.

\---

**# 9. Combined DDoS + PortScan Sample-Size Experiment**

**## Results**

\| New Attack Data Used | New Attack Recall | Old Attack Recall |     FPR |

\| -------------------- | ----------------: | ----------------: | ------: |

\| 10%                  |            99.87% |           100.00% | 0.0373% |

\| 25%                  |            99.95% |            99.99% | 1.6816% |

\| 50%                  |            99.97% |           100.00% | 4.4589% |

\| 100%                 |            99.98% |            99.99% | 4.5681% |

**## Observation**

The 10% sample produced very high new-attack recall while maintaining a very low FPR.

Increasing the sample size provided only small recall improvements but caused a significant increase in FPR.

\---

**# 10. Overall Findings**

The experiments produced three important findings.

**### Finding 1 — Retraining is necessary**

The baseline model performed significantly worse when exposed to new attack traffic.

Retraining substantially improved detection of the new attacks.

**### Finding 2 — Batch-only retraining causes forgetting**

Training only on newly observed attacks resulted in almost complete loss of previously learned attack detection.

Therefore, old knowledge must be retained during retraining.

**### Finding 3 — More training data is not always better**

Increasing the amount of new attack data did not always improve the model significantly.

In the DDoS and combined experiments, larger samples increased the false positive rate considerably.

A smaller sample can therefore provide effective adaptation with less retraining data.

\---

**# 11. Current Retraining Strategy**

Based on these controlled experiments, the current project approach is:

**\*\*Old Training Data + Selected New Attack Samples → Retraining → Evaluation\*\***

A **\*\*10% new-attack sample\*\*** is currently considered a promising candidate for efficient retraining because it produced strong results across the tested scenarios.

However, 10% is **\*\*not yet considered a universal optimum\*\***.

The appropriate sample size may depend on:

\* Attack type

\* Amount of new traffic

\* Data diversity

\* Model performance

\* Concept drift

\* False positive rate

Therefore, the final retraining policy will be determined after studying concept drift and retraining triggers.

\---

**# 12. Important Experimental Limitations**

These experiments are controlled experiments using CIC-IDS2017.

They should not be interpreted as proof that the model will achieve the same performance on real-world network traffic.

Some training and testing data originate from the same dataset/capture environment. Therefore, similarity between training and testing traffic may contribute to the high results.

The experiments also do not yet represent true chronological concept drift in a live network.

The 10% sample-size result should therefore be treated as a **\*\*candidate strategy\*\***, not a universal rule.

Further experiments are required using concept-drift scenarios and realistic temporal evaluation.

\---

**# 13. Next Research Step**

The next stage is to determine:

**\*\*When should the NIDS model retrain?\*\***

The system should not retrain continuously because retraining consumes computational resources.

Instead, a retraining trigger should be investigated using indicators such as:

\* Detection performance degradation

\* False positive increase

\* New attack patterns

\* Distribution changes in network traffic

\* Concept drift detection

The next experiments will therefore focus on designing and evaluating a **\*\*concept-drift-based retraining trigger\*\***.

...................

**## Experiment 6: Label-Independent Retraining Trigger**

**### Objective**

The previous experiments used true labels to measure attack recall and decide when model performance had degraded. However, a real live NIDS does not immediately know whether incoming traffic is malicious or benign.

Therefore, this experiment investigates whether retraining can be triggered using only information available from the incoming traffic and the model's predictions.

**### Signals Used**

Three observable signals were tested:

1\. **\*\*PSI (Population Stability Index)\*\***

   Detects whether the distribution of incoming traffic has changed compared with the reference traffic.

2\. **\*\*Attack Prediction Rate Change\*\***

   Measures whether the percentage of traffic predicted as attacks changes significantly.

3\. **\*\*Average Attack Probability Change\*\***

   Measures whether the model's average confidence in attack predictions changes significantly.

The experiment required at least two signals to be active for two consecutive batches before producing a \`RETRAIN\` decision.

**### Experimental Settings**

\* PSI threshold: \`0.10\`

\* Attack prediction rate change threshold: \`20\` percentage points

\* Average attack probability change threshold: \`0.15\`

\* Consecutive batches required: \`2\`

\* Batch size: \`5,000\`

\* New traffic: DDoS + PortScan

\* New traffic proportion: \`0%\` to \`100%\`

\* Model: Random Forest

\* Ground-truth labels were **\*\*not used for the trigger decision\*\***

**### Results**

\| New Traffic |    PSI | Attack Rate | Average Probability | Signals | Decision |

\| ----------: | -----: | ----------: | ------------------: | ------: | -------- |

\|          0% | 0.0013 |      15.58% |              0.1562 |       0 | Monitor  |

\|          5% | 0.0043 |      15.84% |              0.1582 |       0 | Monitor  |

\|         10% | 0.0063 |      15.28% |              0.1517 |       0 | Monitor  |

\|         20% | 0.0220 |      16.06% |              0.1564 |       0 | Monitor  |

\|         30% | 0.0453 |      15.32% |              0.1473 |       0 | Monitor  |

\|         40% | 0.0854 |      16.22% |              0.1543 |       0 | Monitor  |

\|         50% | 0.1170 |      16.50% |              0.1544 |       1 | Monitor  |

\|         70% | 0.2211 |      15.84% |              0.1438 |       1 | Monitor  |

\|         85% | 0.3254 |      16.36% |              0.1440 |       1 | Monitor  |

\|        100% | 0.4360 |      16.06% |              0.1384 |       1 | Monitor  |

**### Observation**

PSI increased substantially as the proportion of new traffic increased. However, the model's prediction rate and average attack probability remained relatively stable.

As a result, only the PSI signal was activated. The requirement for two simultaneous signals was never satisfied, so the trigger did not recommend retraining.

This demonstrates that **\*\*distribution drift and model-output drift do not necessarily occur at the same time\*\***.

**### Comparison With Previous Experiment**

The earlier performance experiment showed that attack recall decreased substantially as the proportion of new traffic increased:

\* 20% new traffic → 66.94% recall

\* 40% → 48.68% recall

\* 70% → 34.94% recall

\* 100% → 29.11% recall

However, the label-independent trigger still produced \`MONITOR\`.

This indicates that the tested observable signals were not sufficient to identify the degradation in detection performance in this experiment.

**### Research Finding**

The experiment provides an important finding for the retraining problem:

\> A change in traffic distribution can be detected without necessarily producing a corresponding change in the model's prediction behavior. Therefore, PSI and model-output statistics alone may not be sufficient to determine when retraining is required.

**### Limitation**

The experiment was conducted using CIC-IDS2017 data and controlled mixtures of old and new traffic. It does not represent a continuous live network environment.

The experiment also does not prove that label-independent retraining is impossible. It only shows that the three tested signals and thresholds were insufficient for this particular scenario.

**### Next Step**

The next experiment will investigate additional label-independent observable signals that may provide stronger evidence of model degradation. The goal is to combine multiple complementary signals rather than relying on a single drift metric.
---

# 14. Updated Adaptive Retraining Experiments (September 2026)

This section records experiments completed **after** Experiment 6 above. It supersedes that experiment's “Next Step” and “Current Retraining Strategy” text where they refer to work that had not yet been done. Earlier results remain historical records of their own setups; their thresholds and measurements should not be combined with the new results as if they came from one experiment.

## 14.1 Question and method

**Question:** When traffic changes, can an adaptive retraining policy preserve attack detection while using fewer retrainings than a fixed schedule? Does the same trigger stay quiet on a deliberately stable traffic mixture?

The current offline experiment uses a Random Forest binary classifier on cleaned CIC-IDS2017 flow features. Old training data come from Tuesday, Wednesday and Thursday morning; introduced traffic comes from Friday DDoS and PortScan attack rows. Each of six 10,000-flow simulated windows contains a distinct set of rows and an increasing introduced-attack proportion: 5%, 10%, 20%, 30%, 40% and 50%. The old training set, old test set, monitoring reference and stream windows use disjoint source rows. This is a controlled mixture, **not** verified chronological or live traffic. Identical traffic windows and label-sampling rules are used for each policy within a seed.

The policies compared are no retraining, retraining every 1, 2 or 3 cycles, and an adaptive trigger. Retraining in the latter four policies fits a **new** Random Forest on retained old training data plus a sampled 5% of the current window's known attack rows. “Incremental retraining” here describes adding examples to the training set before a full refit; it is not online `partial_fit` training. The adaptive **decision** uses no ground-truth labels, but its **retraining** assumes an analyst can promptly provide accurate attack labels. That assumption is simulated, not implemented as a live analyst workflow.

For this version, the drift signals are calculated from model output probabilities: (1) PSI of the output-probability distribution, threshold 0.10; (2) histogram-based probability-distribution change, threshold 0.10; and (3) change in mean prediction confidence, threshold 0.015. At least two signals for two consecutive windows trigger retraining. A safety condition also triggers retraining when probability-distribution change is at least 0.14 **and** confidence change is at least 0.02. These are experimental thresholds, not optimized values. This signal definition differs from Experiment 6, which reported an attack-prediction rate and average attack probability using different thresholds and window sizes.

The primary shifted-traffic measure is **incoming attack recall before retraining**: whether the model recognizes attacks when a window first arrives. Recall after retraining is measured on held-out window rows that were not used as new training samples. The old test set is monitored for retained performance; the terminal summary supplied for the five-seed experiment does not report its across-seed values, so they are not stated here.

## 14.2 Repeated shifted-traffic results

Scripts: `ml/training/adaptive_vs_fixed_safety.py` and `ml/training/multiseed_validation.py`. The same experiment was repeated with seeds **42, 43, 44, 45 and 46**, without changing the trigger thresholds. Pooled recall gives each incoming attack equal weight within a seed, then the table reports the mean and range across seeds.

| Policy | Mean pooled attack recall before retraining | Range across seeds | Mean retrainings per six windows |
| --- | ---: | ---: | ---: |
| No retraining | 28.298% | 27.690–28.800% | 0 |
| Every 1 cycle | 96.826% | 96.316–97.271% | 6 |
| Every 2 cycles | 92.302% | 92.000–92.794% | 3 |
| Every 3 cycles | 83.124% | 82.406–83.542% | 2 |
| Adaptive trigger | 92.008% | 91.490–92.652% | 1.8 |

For the **paired** adaptive-minus-every-two comparison, recall was lower by **0.142 to 0.510 percentage points** depending on seed (mean difference **−0.294 points**). Adaptive used one fewer retraining for seeds 42–45 and two fewer for seed 46. The paired retraining-time saving ranged from **1.657 to 4.454 seconds** in these runs; hardware-dependent timings should not be presented as general deployment costs. Compared with every-cycle retraining, adaptive used far fewer refits but its mean pooled recall was **4.818 percentage points lower**. Therefore, the adaptive policy is a **measured trade-off**, not the highest-recall policy.

## 14.3 Stable-traffic control

Script: `ml/training/stable_traffic_control.py`, repeated with the same five seeds by the validation runner. It uses familiar Tuesday/Wednesday/Thursday data, preserving the source and attack-subtype counts among groups large enough to appear in each disjoint 10,000-row window. No increasing Friday DDoS or PortScan proportion is introduced. The frozen monitor observes when retraining **would** be triggered; the adaptive control would actually retrain when triggered.

| Control outcome | Result across five seeds |
| --- | ---: |
| Frozen-monitor trigger events | **0 of 30 windows** |
| Adaptive-control retrainings | **0 of 30 windows** |

Thus the chosen trigger stayed quiet in this constructed stable condition. This does **not** establish its false-alarm rate on real networks. In the seed-42 control, the rare Heartbleed and SQL-injection groups rounded to zero at the chosen window size. Per-seed logs identify omitted rare groups. A reported PSI of zero can also arise when quantile bins collapse; its `PSI Degenerate` field should be checked before interpreting PSI zeros as identical distributions.

## 14.4 What the findings support—and what remains open

Across these five resamplings of the **same dataset**, adaptive retraining reached about **92%** pooled incoming attack recall, used fewer refits than retraining every two cycles, and produced no trigger event in 30 constructed stable windows. These observations support continued study of the trigger. They do not validate live performance, genuine temporal concept drift, zero-day detection, threshold optimality or a statistical false-alarm rate. Source-row separation does not rule out duplicate flows, shared sessions or capture-specific cues. The “new” DDoS and PortScan examples remain known, labelled CIC-IDS2017 attack categories; their labels are only assumed to be available for model refits.

The older sample-size experiments above considered **10%** a promising candidate under their setups. The current trigger comparison fixed its retraining sample at **5%**; the five-seed result is **not a 5%-versus-10% sample-size comparison** and establishes no optimal size. The next focused question is how labelled sample size affects recall, old-attack retention, false positives and retraining cost under the **same** validated trigger, using held-out rows and carefully checking for duplicate or session leakage. Chronological/independent traffic and analyst-label delay are separate future validations.

The runner stores its detailed per-seed outputs, logs, paired differences and notes in `ml/results/multiseed_validation/`. This section records results reported by the completed five-seed terminal summary; it should be checked against those CSVs before using exact numbers in a research paper.

## 14.5 Controlled localhost FTP validation preparation (23 September 2026)

Starting evidence reported for `bruteforce.pcap`: 30 benign ML predictions,
30 failed FTP login sessions from packet inspection, one separate FTP rule
alert, and 17/17 passing synthetic rule controls. These do not establish ML
improvement or malicious intent. No model was loaded or retrained for this step.

Environment checked using the project `venv`: Scapy **2.7.0**, tcpdump **4.99.1**
(Apple 158, libpcap 1.10.1). pyftpdlib was initially missing; **2.2.0** was
installed with its pyasyncore/pyasynchat dependencies. Loopback interface: `lo0`.

Added `ml/detection/capture_localhost_ftp.py`. It starts a temporary FTP server
bound only to `127.0.0.1:21`, with a disposable account and no file-write
permission. Port 21 preserves compatibility with the existing parser. Each
scenario gets a separate real packet capture:

| Scenario | Sessions | Expected 230 / 530 replies | Expected rule alerts |
| --- | ---: | --- | ---: |
| Successful logins | 10 | 10 / 0 | 0 |
| Few login mistakes | 3 | 0 / 3 | 0 |
| Rapid failure burst | 10 | 0 / 10 | 1 |

The runner waits for tcpdump readiness before sending traffic, checks client
authentication outcomes, stops capture, and runs the existing parser and rule.
It verifies session, USER, PASS and reply counts, absence of reported gaps,
ambiguity and missing SYNs, and alert counts. PCAPs, tcpdump logs, session CSVs,
alerts, hashes and summaries go to a fresh timestamped directory under
`ml/results/localhost_ftp/`. PCAPs contain disposable lab credentials; extracted
summaries contain counts. Existing captures and models are not overwritten.

**Execution status:** capture validation is pending. The sandbox blocked binding;
outside the sandbox, macOS denied binding to privileged port 21. `sudo -n`
reported that a password is required. Run in a local terminal from the project
root (sudo will request the local administrator password):

```bash
sudo venv/bin/python ml/detection/capture_localhost_ftp.py
```

Expect three PASS lines, then an output directory. Do not record success until
the real capture checks pass. Results created by sudo may be owned by root.
These controls validate extraction and rule behaviour on loopback, not field
precision/recall or ML generalization. The rule still uses session-end timing
and cannot distinguish benign repeated mistakes from hostile intent. Slow
failures and multiple attempts in one connection remain separate future capture
controls. No retraining is authorized at this stage.

### First capture run and corrective changes

Run `20260923T173944_374134Z` completed with only **1/3 controls passing**:
successful logins recorded 9/10 sessions and nine 230 replies; the three-mistake
control passed; the burst recorded ten sessions but only nine 530 replies.
The burst still produced one alert, which alone does not pass capture validation.
tcpdump reported 198/220 captured/received packets for successes and 210/220
for the burst, with zero kernel drops. This supports pending capture-buffer
data at shutdown as the likely cause; zero drops and zero parser gaps do not
establish that a capture includes its final packets or complete sessions.

The runner now requests tcpdump `--immediate-mode` (supported by the installed
binary), retains `-U` output flushing, and allows one second after traffic.
The original 0.5-second wait with `-U` alone did not ensure kernel-buffer delivery.
Checks remain unchanged. The original captures are retained as failed evidence.

The run also exposed a `Bad file descriptor` exception when the main thread
closed the server while the worker was polling kqueue. Server polling now uses
bounded iterations and an explicit stop event; the worker closes its own server
in `finally`, and worker errors are propagated. Local checks passed for normal
shutdown and simulated polling-error cleanup in the same thread, plus Python
compilation and whitespace checks. These checks do not validate live capture.

**Retest pending:** automated sudo execution still requires a password. Rerun
the command above in a local terminal. All three real capture controls must
pass before proceeding to further FTP scenarios or ML comparison. No model
was loaded or retrained.

### Completed extended FTP controls and frozen-model comparison

The extended capture run `ml/results/localhost_ftp/20260923T174916_687756Z`
passed all five session/command/reply and rule checks. Comparison results are
in `ml/results/ftp_ml_comparison/20260923T175101_989751Z`:

| Control | Sessions / extracted flows | ML benign / attack | Rule alerts |
| --- | ---: | ---: | ---: |
| Successful logins | 10 / 10 | 10 / 0 | 0 |
| Few login mistakes | 3 / 3 | 3 / 0 | 0 |
| Rapid failure burst | 10 / 10 | 10 / 0 | 1 |
| Slow failures | 5 / 5 | 5 / 0 | 0 |
| Ten failures in one connection | 1 / 1 | 1 / 0 | 0 |

The slow control spanned 72.546 seconds, with at most four qualifying sessions
in 60 seconds. The single-connection control contained ten PASS commands and
ten 530 replies but counted as only one qualifying session. The lab server's
login-attempt limit was raised to 20 to permit this control. These are confirmed
limitations of the current session-based rule, not successful attack detections.

All 29 extracted flows passed the checked adapter; all were predicted benign.
`compare_ftp_ml.py` verifies capture hashes, the model's 78-feature schema and
training duplicate-header consistency, saves predictions and rejected rows,
and checks that the model file hash remains unchanged. No retraining occurred.
The installed CICFlowMeter 0.5.0 CLI has a positional-argument failure; the
comparison uses its API and stops wall-clock garbage collection for offline
replay. Feature-extractor parity with CICIDS2017 remains unverified, so these
predictions are exploratory and are not an accuracy or recall estimate.

tcpdump reported zero kernel drops for all controls. The slow-control log has
110 captured versus 126 received-by-filter packets despite all expected FTP
evidence being present; the cause is unresolved. Passing application-level
checks must not be described as proof of packet-complete capture.

Next: investigate exact authentication-event extraction and pairing, preserving
this rule as a baseline; validate multiple failures within a connection and
benign recovery before changing detection thresholds. Slow-pattern coverage
needs a separately evaluated longer-window policy.

### Authentication-attempt pairing verified against saved captures

The workspace already contained `ftp_attempt_rule.py`, its transport-record
tests, and the recovery capture run `20260923T175935_819561Z`. Replayed those
recovery captures and extended run `20260923T174916_687756Z` with the new
`ml/detection/validate_ftp_attempts.py`. The validator verifies original PCAP
hashes, requires all seven distinct controls, reruns both extractors and rules,
checks exact outcome sequences and session counts, rejects excluded or
incomplete sessions, and saves event evidence and comparison results.

All **7/7 capture controls** passed. All **10 transport-record unit tests**
also passed, covering retransmission, segmentation, ambiguous/incomplete
streams, command/reply pairing, recovery, and window boundaries.

| Control | Failures / successes | Session alerts | Attempt alerts |
| --- | ---: | ---: | ---: |
| Successful logins | 0 / 10 | 0 | 0 |
| Few login mistakes | 3 / 0 | 0 | 0 |
| Rapid failure burst | 10 / 0 | 1 | 1 |
| Slow failures | 5 / 0 | 0 | 0 |
| Ten failures in one connection | 10 / 0 | 0 | 1 |
| Two failures then success | 2 / 1 | 0 | 0 |
| Five failures then success | 5 / 1 | 0 | 1 |

Results: `ml/results/ftp_attempt_validation/20260923T180756_954186Z/summary.json`.
Reproduce from the project root:

```bash
venv/bin/python -m unittest discover -s ml/detection -p test_ftp_attempt_rule.py -v
venv/bin/python ml/detection/validate_ftp_attempts.py --captures ml/results/localhost_ftp/20260923T174916_687756Z ml/results/localhost_ftp/20260923T175935_819561Z
```

The existing attempt rule pairs PASS with its response and uses reply line
completion times. Five failures within an inclusive 60-second window trigger
one review alert per endpoint pair per run. A later success does not erase
earlier failures. This also means five benign mistakes can trigger an alert;
the controls verify behavior, not malicious intent or field accuracy. Whole
sessions with ambiguous or incomplete exchanges are conservatively excluded.
No thresholds were changed, no fresh traffic was generated, and no model was
loaded or retrained. The capture completeness caveat above still applies.

Next: separately evaluate a longer-window policy using slow-failure and benign
recovery controls before choosing thresholds or integrating live detection.

### Longer-window experiment: coverage versus benign recovery

Added `ml/detection/compare_ftp_windows.py` to compare five failures within
60, 120, and 300 seconds. The evaluator accepts an explicit experimental
window; the default remains 60 seconds and alternative windows use distinct
experimental rule IDs. Successes still do not erase failures. Existing capture
hashes and extracted outcome sequences are checked before comparison.

Seven saved capture controls and six synthetic event scenarios matched their
expected behavior across all three windows (**39/39 comparisons**). The
12 parser/rule unit tests and seven baseline capture regression controls passed.

| Evidence / scenario | 60s alerts | 120s alerts | 300s alerts |
| --- | ---: | ---: | ---: |
| Saved slow failures (~72s) | 0 | 1 | 1 |
| Synthetic five failures over 240s | 0 | 0 | 1 |
| Synthetic five failures over 360s | 0 | 0 | 0 |
| Synthetic two mistakes then recovery | 0 | 0 | 0 |
| Synthetic five mistakes over 80s then recovery | 0 | 1 | 1 |
| Synthetic failures interspersed with successes over 240s | 0 | 0 | 1 |

The synthetic benign/attack intent labels are assumptions. The identical
failure patterns demonstrate that a longer window cannot establish intent.
These controls quantify scenario behavior, not field false-positive rates.
The saved capture completeness limitations still apply.

Reproduce:

```bash
venv/bin/python ml/detection/compare_ftp_windows.py --captures ml/results/localhost_ftp/20260923T174916_687756Z ml/results/localhost_ftp/20260923T175935_819561Z
```

Each run saves `summary.json`, `report.md`, event fixtures, alert evidence,
source hashes and capture hashes under `ml/results/ftp_window_comparison/`.
Decision: keep the default 5-in-60 policy. The 120-second candidate covers the
saved slow pattern but needs representative labelled benign traffic and an
acceptable alert budget before promotion. The 300-second candidate adds
coverage and additional benign-recovery alerts. No model was loaded or retrained.

Next: validate candidates against representative labelled benign and attack
traffic; resolve ML feature compatibility before integrating model predictions
and rule alerts into the application.

### Available-data validation and extractor semantic audit

Used the available project data as requested. The inspected training data are
labelled flow CSVs, not packet-level authentication sequences. No independently
labelled representative benign FTP PCAP set was found. Consequently they cannot
establish the field false-positive rate of the longer-window attempt policies.

Replayed `data/pcap/bruteforce.pcap`: 30 sessions, zero excluded sessions,
30 paired PASS/530 failures, and one review alert for each of the 60-, 120-,
and 300-second windows. Results and capture hash are in
`ml/results/ftp_attempt_rule/20260923T181832_991612Z/`; the window comparison
is in `window_comparison.json`. The filename does not establish malicious intent.

Added `ml/preprocessing/audit_extractor_semantics.py`. It uses constructed
packets with explicit Ethernet addresses, known lengths, flags and timestamps;
no packets are sent and no model is loaded. Five checks confirmed adapter
behavior and three checks found semantic mismatches in installed CICFlowMeter
0.5.0:

- Two seconds converts to 2,000,000 microseconds and packet rates stay per second.
- The same IP/TCP packets gain 28 total feature bytes when two Ethernet headers
  are included. Packet lengths count whole captured packets rather than only
  TCP payload; the two Ethernet packets total 118 bytes for 10 payload bytes.
- One CWR flag reports zero; one URG flag reports one CWR. The field aliases
  forward URG rather than counting CWR independently.
- A 16-second gap exceeding configured active/clump thresholds leaves the
  direct Flow API's idle list empty. This isolates Flow.add_packet behavior;
  it does not validate session expiration or the Java reference implementation.

Final audit: `ml/results/extractor_semantics/20260923T181832_537972Z/report.md`.
Reproduce with `venv/bin/python ml/preprocessing/audit_extractor_semantics.py`.
The command reports mismatches as findings; successful execution is not parity
certification. No reference Java extractor or paired reference output was
available in the inspected project files. Full training/extraction parity and
representative-traffic evaluation remain incomplete. Model integration remains
unvalidated and existing prediction outputs remain exploratory.

Next prerequisite: establish the training extractor version and compare it with
the current extractor on identical packet fixtures, covering lengths, headers,
flags, flow boundaries, subflows and active/idle features. Do not patch individual
fields and infer complete compatibility. The current rule defaults and model
remain unchanged.

### Pinned Java feature-core comparison

Traced the model training script to `ml/data/processed/network_traffic.csv`.
The project identifies its data as CICIDS2017; the official
[dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) names CICFlowMeter
but does not identify the generation commit. The inspected local training
script does not preserve that extractor revision either. Thus the exact
training extractor remains unknown.

Downloaded the official Java repository and pinned comparison to
[`98a5ebad0df579cc8b43eedd3421b3ae87699901`](https://github.com/ahlashkari/CICFlowMeter/tree/98a5ebad0df579cc8b43eedd3421b3ae87699901).
Added `ml/preprocessing/compare_reference_core.py` and
`ml/preprocessing/reference/CompareFlow.java`. The harness compiles the
unmodified upstream BasicFlow/BasicPacketInfo core with its Commons Math 3.5
dependency and bundled jNetPcap JAR. It feeds TCP payload/header metadata using
the conventions inspected in upstream PacketReader. The Python core receives
the same constructed packets via its API. Saved PCAPs/metadata, raw results,
source/dependency hashes and the reference revision make the experiment auditable.

**54/78 comparisons matched; 24 differed** (six fixtures times 13 features,
not a check of all 78 distinct model features). Cases cover two packet lengths,
bidirectional traffic, CWR, URG, idle gaps and TCP options. Examples:

| Feature / fixture | Pinned Java core | Python + adapter |
| --- | ---: | ---: |
| Forward bytes / lengths | 10 | 118 |
| Forward length standard deviation / lengths | 1.414214 | 1 |
| Bytes per second / lengths | 5 | 59 |
| CWR / CWR-only packets | 1 | 0 |
| CWR / URG-only packets | 0 | 1 |
| Forward header bytes / TCP options | 64 | 40 |
| Idle max / idle-gap fixture (microseconds) | 17,000,000 | 0 |

Subflow counts also differ. These are implementation differences, not a claim
that every Java value is correct. In particular, the Java idle value must not
be silently substituted for the known fixture gap. Full native PCAP parsing,
flow termination/segmentation and all other model features remain untested.
The pinned repository identifies itself as V4; it is not established as the
revision that generated the original 2017 CSVs.

Report: `ml/results/reference_core_comparison/20260923T193347_289814Z/report.md`.
Run again with the already downloaded dependencies:

```bash
venv/bin/python ml/preprocessing/compare_reference_core.py --reference /private/tmp/nids-cicflowmeter-reference --math-jar /private/tmp/nids-commons-math3-3.5.jar
```

For another environment, clone the official repository and check out the pinned
revision. Obtain `org.apache.commons:commons-math3:3.5` from Maven Central and
pass its JAR path. Java and javac are required. Temporary dependency downloads
are not part of the repository; the result summary records their SHA-256 hashes.

Decision: current Python features cannot be treated as equivalent to the pinned
Java core, and the current ML output remains exploratory. No extractor patch,
model retraining, rule-threshold change or live integration was performed.
The next engineering decision is a reproducible extraction pipeline shared by
training and inference: either recover/validate the historical extractor with
paired packet/feature evidence, or build a newly labelled PCAP-derived training
set with a pinned, tested extractor and retrain separately. Neither path is
established by relabelling or renaming the current columns.
