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

The older sample-size experiments above considered **10%** a promising candidate under their setups. The current trigger comparison fixed its retraining sample at **5%**; the five-seed result is **not a 5%-versus-10% sample-size comparison** and establishes no optimal size. Section 15 now examines labelled sample size under the same previously observed retraining schedule; the older 10% experiments used different conditions. Chronological/independent traffic and analyst-label delay are separate future validations.

The runner stores its detailed per-seed outputs, logs, paired differences and notes in `ml/results/multiseed_validation/`. This section records results reported by the completed five-seed terminal summary; it should be checked against those CSVs before using exact numbers in a research paper.

---

# 15. Matched Sample-Size Follow-Up (September 2026)

## 15.1 Question and design

**Question:** With retraining times held constant, how many newly labelled attack examples help the Random Forest adapt, and what happens to held-out detection, old-attack retention, false positives and training time?

Script: `ml/training/sample_size_followup.py`. It replays the same six 10,000-flow shifted windows for seeds **42–46**. For each seed, retraining occurs on the **cycles originally triggered by the 5% adaptive run**: cycles 2 and 6 for seeds 42–44, cycles 2 and 5 for seed 45, and cycle 2 for seed 46. The trigger is *not* re-evaluated for the other sample sizes. Keeping the schedule fixed isolates sample amount from changes in trigger timing.

Each refit uses the old training rows plus all previously selected attack rows and adds **1%, 5%, 10% or 25%** of attacks in the current retraining window. The sampled attack sets are nested: the 1% set is contained in the 5% set, which is contained in the 10% and 25% sets. A common set of current-window attack rows, excluded from even the 25% training set, is used for held-out evaluation across all settings. The 5% setting reproduced the earlier experiment's incoming-recall trace for every seed; the script checks this before saving results. These details make the comparisons paired within a seed.

“Incoming recall before retraining” measures performance as each new window arrives. “Held-out recall after retraining” measures detection of excluded current-window attacks immediately after a refit; its reported mean covers retraining windows. “Old recall” measures prior attacks in the unchanged old test set, and “old FPR” measures benign old-test flows incorrectly flagged as attacks. Retraining time totals only model refits; hardware and execution noise affect its value.

## 15.2 Results

Mean of five seed-level outcomes reported by the completed terminal run:

| Newly labelled attack share | Incoming attack recall before update | Held-out attack recall after refit | Old attack recall after refit | Old false positive rate after refit | Retraining time per seed |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1% | 80.201% | 90.587% | 99.837% | 0.062% | 3.778 s |
| 5% | 92.008% | 98.927% | 99.832% | 0.061% | 3.968 s |
| 10% | 92.262% | 99.183% | 99.830% | 0.062% | 3.889 s |
| 25% | 92.615% | 99.669% | 99.835% | 0.060% | 3.746 s |

Compared with **1%**, using **5%** increased mean incoming attack recall by **11.807 percentage points**. Compared with 5%, 10% improved it by **0.254 points** and 25% by **0.607 points**. The mean held-out recall immediately after retraining likewise increased with sample size. Old attack recall stayed around **99.83%**, and old FPR stayed around **0.06%**, across these four settings. This run found no large old-test deterioration, but near-identical means do not rule out differences on other networks or attack types.

With the observed schedule, the mean number of newly labelled attack flows added per seed was **48 at 1%, 240 at 5%, 480 at 10%, and 1,200 at 25%**. Thus 25% used five times as many new labels as 5% for an additional **0.607-point** mean incoming-recall gain in this experiment. The measured training times are close and not monotonic; these short, hardware-specific runs do **not** show that adding more samples makes training faster.

## 15.3 Interpretation and limitations

**5% is a useful budget candidate in this controlled scenario:** it substantially improved on 1% while requiring fewer labelled examples than 10% or 25%. **25% gave the highest mean incoming and held-out recall** among the four tested values. Which setting to choose depends on the required recall, the cost and delay of obtaining reliable labels, and acceptable false positives. These results do **not** prove that 5% or 25% is an optimal general retraining rule.

The earlier 10% experiments in Sections 4–9 used different selections, evaluation setups and attack scenarios; their reported FPR changes should not be treated as a direct contradiction of this fixed-schedule follow-up. Here all four settings use a schedule selected by the original 5% adaptive run. If the trigger were allowed to change its decisions in response to each newly trained model, the final adaptive results could differ. That end-to-end behavior is tested in Section 16.

Five random partitions of CICIDS2017 are not five independent networks. Attacks used for training and held-out evaluation still come from the same source files and may share sessions, hosts or duplicates. The model has instant, correct attack labels in this offline simulation; no real-time analyst verification or live capture is implemented. Detailed per-seed values, paired differences and execution logs are in `ml/results/sample_size_followup/`. This section uses the terminal means supplied after the completed run; check those CSVs before quoting per-seed ranges or statistical uncertainty in the research paper.

---

# 16. Adaptive Retraining With Different Sample Sizes (September 2026)

## 16.1 Question and design

**Question:** When each model is allowed to choose its own retraining time, how does the labelled sample size affect attack detection, retraining frequency, analyst-label demand, old-attack performance and computational time?

Script: `ml/training/adaptive_sample_size.py`. It replays the six shifted-traffic windows for each of seeds **42–46** with four independent adaptive policies using **1%, 5%, 10% and 25%** of the *current retraining window's known attack rows*. Each policy has its own model, drift reference, signal counter and retraining decisions. The underlying traffic rows, old training and test partitions, drift thresholds, and nested candidate attack samples are paired within each seed. All four policies evaluate after updates on a common held-out subset of each arriving window that is never added to a training set. Retraining uses a full Random Forest refit on old data plus accumulated selected attack examples. The 5% policy's retraining cycles and pre-update recall were checked against the earlier adaptive run for every seed before saving the comparison.

This differs from Section 15: that experiment held the **5% schedule fixed** for every sample size. Here each sample size may cause a **different future trigger decision**, because the updated model's predictions are used in the next window. Consequently, differences in recall and cost reflect the entire adaptive policy, including both the number of labels and any change in retraining time.

## 16.2 Results

Means from the completed five-seed terminal output:

| New attack labels per retrain | Incoming attack recall before update | Retrainings per six windows | Newly labelled attack rows per seed | Old attack recall after refit | Mean old-test false positive rate | Total retraining time per seed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1% | 89.858% | 3.2 | 80 | 99.848% | 0.059% | 6.180 s |
| 5% | 92.008% | 1.8 | 240 | 99.832% | 0.058% | 3.467 s |
| 10% | 92.120% | 1.8 | 500 | 99.835% | 0.062% | 3.583 s |
| 25% | 92.591% | 2.0 | 1,500 | 99.835% | 0.060% | 4.151 s |

Relative to 5%, the 1% policy achieved **2.150 percentage points lower** mean incoming recall and needed **1.4 more retrainings** per six windows on average. Its lower per-refit label share therefore did **not** save training time in this adaptive run. The 10% policy achieved **0.112 points higher** mean recall with more than twice as many new labels overall. The 25% policy achieved **0.583 points higher** mean recall with **6.25 times** as many new labels and slightly more retrainings. Old-attack recall stayed close to **99.83–99.85%** and old-test FPR near **0.06%** across all four settings. These are seed means, and small differences should not be treated as a general performance guarantee.

The change in trigger timing is visible in the saved terminal output:

| Seed | 1% retrain cycles | 5% retrain cycles | 10% retrain cycles | 25% retrain cycles |
| ---: | --- | --- | --- | --- |
| 42 | 2, 3, 5, 6 | 2, 6 | 2 | 2, 6 |
| 43 | 2, 3, 5 | 2, 6 | 2, 6 | 2, 6 |
| 44 | 2, 3, 5 | 2, 6 | 2, 6 | 2, 6 |
| 45 | 2, 3, 5 | 2, 5 | 2, 6 | 2, 6 |
| 46 | 2, 3, 5 | 2 | 2, 6 | 2, 6 |

## 16.3 Interpretation and limits

**5% remains a practical candidate for this offline scenario:** it substantially improves on 1%, uses fewer labels than 10% or 25%, and needed fewer refits than 1%. The 25% policy had the highest mean incoming recall among those tested. These findings give a measurable **detection-versus-label-cost trade-off**, rather than an established optimal percentage. Timing in seconds depends on this Mac and on how many refits occurred.

The Section 15 fixed-schedule and Section 16 freely adaptive runs answer different questions: Section 15 isolates sample size at the same update times; Section 16 also measures how sample size changes update timing. The 5% replay matches the previous adaptive experiment, but the other percentages do not all retrain on the same windows. Accordingly, after-update metrics sampled only on retraining cycles should be interpreted alongside the complete per-cycle files.

These are repeated random partitions and controlled mixtures of **CICIDS2017**, not five independent networks or a verified temporal stream. Source-row separation does not rule out shared sessions, duplicate flows or dataset artifacts. Correct attack labels are made immediately available for retraining in the simulation; no analyst-labelling delay, live packet capture, novel-attack guarantee or full SOC workflow has been demonstrated. The next research checks are more independent or chronological traffic and the practical label-collection process. Raw per-seed output and detailed notes are in `ml/results/adaptive_sample_size/`; the result table above is based on the completed terminal summary.

---

# 17. Exact-Duplicate Leakage Audit (September 2026)

## 17.1 Question and method

**Question:** Although training, test and simulated traffic windows use distinct source-row indices, can identical *feature values* appear in more than one partition and affect our conclusions?

Script: `ml/training/duplicate_leakage_audit.py`. It reconstructs the same old training set, old test set and six shifted DDoS/PortScan windows for seeds **42–46**. Each row's **78 numeric input features** (excluding its label) are fingerprinted. An old test or arriving attack row is counted as an exact match if its fingerprint is present among old training rows. The script also counts identical introduced attack fingerprints within and across stream windows. For the old-test comparison, a baseline Random Forest is fitted on old training rows and its attack recall is reported separately on matching and nonmatching old-test attacks. A 64-bit fingerprint has a small collision possibility. This audit checks *exact matches only*; it cannot detect near-duplicates, shared hosts or sessions.

## 17.2 Five-seed results

| Measure | Mean across seeds | Range across seeds |
| --- | ---: | ---: |
| Old-test rows exactly matching old training features | **6.834%** | 6.590–7.135% |
| Old-test attack rows exactly matching old training features | 917.2 rows | 879–969 |
| Old-attack recall on matching rows | 99.977% | 99.886–100.000% |
| Old-attack recall on **nonmatching** rows | **99.819%** | 99.718–99.873% |
| Introduced attack rows exactly matching old training features | **0.000%** | 0.000–0.000% |
| Identical introduced attack rows within the six-window stream | 415.2 of 15,500 (approximately 2.68%) | 391–451 rows |
| Introduced attack rows repeating an earlier stream window | 326.6 of 15,500 (approximately 2.11%) | 299–365 rows |

The old-test partition contains a measurable exact-match overlap with old training traffic. The very high old-attack recall persists on **nonmatching** old-test rows, although that test remains within the same overall CICIDS2017 capture environment. Introduced DDoS/PortScan attacks did not have exact feature matches in the old training set in these five runs. The attack stream itself contains some repeated feature rows across cycles. Those repeats may matter when interpreting later detection after new attack examples have been sampled for retraining; this audit does **not** calculate how many held-out rows exactly match the selected new training examples.

## 17.3 Consequences and next checks

Distinct source-row indices were **not enough to prevent exact feature overlap** in the old train/test evaluation. The previous old-attack recall should therefore be accompanied by this caveat; it should not be presented as independent-network generalization. The introduced-attack results are not explained by **exact** matches against the old training sample, but the audit cannot rule out shared capture characteristics or similar flows. It also does not change or recompute the earlier adaptive recall measurements.

Section 18 compares an exact-feature grouped holdout with the original row split. Evaluation on genuinely independent or time-ordered traffic remains necessary. In the adaptive setting, check whether the **specific labelled attack rows used at each retrain** have exact matches in later evaluation rows. Verify feature generation and labelling before claiming live performance. Detailed per-seed counts and notes are saved locally in `ml/results/duplicate_leakage_audit/` and are not committed to GitHub with the dataset.

---

# 18. Exact-Feature Grouped Holdout (September 2026)

## 18.1 Question and method

**Question:** Do the earlier baseline conclusions change substantially if *identical 78-feature flow rows* are kept on one side of the old training/test partition?

Script: `ml/training/group_split_check.py`. For each seed **42–46**, it takes the **same 120,000 selected old traffic rows** used by the previous 100,000-row training and 20,000-row test experiment. It compares (a) that original row split and (b) a new split which groups identical feature fingerprints together before assigning approximately one-sixth of *groups* to the test side. Separate Random Forest models are trained and evaluated on each partition. Both initial models are also evaluated on the **same 15,500 introduced DDoS/PortScan attack rows before retraining**. The grouped policy was checked to have zero exact-feature matches between its old training and old test partitions.

Group-based allocation works on **unique fingerprints**, not a guaranteed number of rows or attack types. Therefore, the two training and test sets differ slightly in size and class mix; this is a sensitivity check, **not** an isolated causal measurement of duplicate removal. The experiment does not rerun the full adaptive retraining policy with grouped historical data.

## 18.2 Five-seed results

| Measurement | Original row split | Grouped exact-feature split |
| --- | ---: | ---: |
| Old training rows, mean | 100,000 | 99,841.6 |
| Old test rows, mean | 20,000 | 20,158.4 |
| Attacks among old test rows, mean | 20.597% | 21.672% |
| Old-test feature rows matching old training | **6.834%** | **0.000%** |
| Old-attack recall, mean | **99.854%** | **99.818%** |
| Old-test false positive rate, mean | 0.057% | 0.061% |
| Introduced attack recall before any retraining, mean | **28.298%** | **28.310%** |

The grouped-minus-original *paired* old-attack recall difference ranged from **−0.149 to +0.121 percentage points** across seeds. The corresponding introduced-attack recall difference ranged from **−0.013 to +0.058 points**. The grouped split successfully removed exact feature overlap, while baseline detection results remained similar in these runs. However, its test attack proportion was roughly **1.075 points higher**, so a small difference in the scores cannot be assigned solely to duplicate removal.

## 18.3 Interpretation and next validation

Exact duplicates in the original old train/test split are a genuine evaluation caveat, but this controlled comparison does **not** show a large change in the reported old-attack or initial introduced-attack recall once those exact overlaps are prevented. It does **not** rule out near-identical flows, shared network sessions, day-specific artefacts or other forms of leakage. The introduced-attack baseline remains low (about **28.3%**), which is consistent with the earlier motivation to study retraining. The high old-attack recall is still an *internal dataset result*, not an independent-network estimate.

Further validation should use a different capture environment or a genuinely time-ordered split where feasible. A narrower adaptive check can also test whether any selected labelled attack row has an exact counterpart in a later evaluation window. The per-seed comparison, paired differences and notes are saved locally under `ml/results/group_split_check/`. Only this summary, based on the completed terminal output, is recorded in the project document; the raw CICIDS2017 data and generated CSVs remain out of GitHub.
