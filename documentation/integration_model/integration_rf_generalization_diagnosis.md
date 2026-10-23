# Integration RF generalization diagnosis

**Recommendation: withhold v1 from operational PCAP inference.** Preserve it as the evaluated laboratory baseline. A future RF revision is justified after an explicit training-diversity and feature-adequacy change; repeating this fit, increasing the cap alone, changing thresholds or adjusting seeds is not supported by these findings.

This is a **post-evaluation forensic diagnosis**, not another held-out evaluation or model-selection experiment. All validation/test predictions and uncalibrated scores came from the frozen v1 ledgers. No model was retrained, rescored or modified; no labels, partitions, extractor or SOC behavior changed. The [JSON companion](integration_rf_generalization_diagnosis.json) contains ranges/quantiles, class-conditioned distributions, source hashes, group counts and evidence-linked representative records.

## 1. Executive diagnosis

The strongest evidence is **narrow training support combined with a different retained test population**. Capture-9's training Malicious class contains **83,458 rows but only two exact feature vectors**. Capture-34's largest Malicious category is publisher-labelled `C&C`: **1,399 flows / 1,368 distinct vectors**, all exact-training-unseen. Only **two flows sharing one vector** were detected. All **1,397 false negatives** are in that category.

Crucially, **1,395** missed C&C flows have positive duration, packets in both directions and payload. The same broad feature region contains **1,198 Benign and zero Malicious training rows**. All 1,519 retained test flows in this region—1,395 Malicious and 124 Benign—have saved attack score **0**. This is an observed class-conditional support difference, not evidence of a feature-order bug or a calibrated likelihood of benignness.

There is also direct **representation ambiguity**: all **216 detected DDoS/scan-labelled flows** and **33 Benign false positives** have identical nine-feature inputs. No deterministic classifier restricted to those inputs can distinguish their original labels. This explains those false positives, but does not establish that every C&C miss is intrinsically inseparable with these features.

Correction to the earlier shorthand: **2/1,399 refers to flows, not 1,399 unique patterns**. The C&C population has 1,368 distinct vectors. Its two detected flows share one vector; its misses occupy 1,367 vectors.

## 2. Actual feature distributions

Features are ordered exactly as the frozen native contract. Strict row validation and artifact verification found **zero missing/non-finite/negative/invalid feature values** among 106,609 selected rows. Full min/max, eight quantiles, means and zero counts are in JSON for each feature, role and original class.

| Feature | Training median | Validation median | Final-test median |
|---|---:|---:|---:|
| Duration, seconds | 0 | 0.286731 | 1.111749 |
| Forward packets | 1 | 1 | 7 |
| Reverse packets | 0 | 1 | 6 |
| Forward IP bytes | 40 | 60 | 434 |
| Reverse IP bytes | 0 | 40 | 563 |
| Forward payload bytes | 0 | 0 | 62 |
| Reverse payload bytes | 0 | 0 | 243 |
| Forward TCP flag mask | 2 | 2 | 26 |
| Reverse TCP flag mask | 0 | 20 | 27 |

Duration min/median/p95/max is **0 / 0 / 33.874854 / 89.999971** seconds in training, **0 / 0.286731 / 3.386741 / 85.542224** in validation, and **0 / 1.111749 / 36.008447 / 72.172598** in test. Forward packets range **1–95 / 1–25 / 1–1,175**, respectively; reverse packets **0–114 / 0–20 / 0–9**. Broad range overlap does not establish the same joint or class-conditional distributions.

For a bounded divergence diagnostic, the tool reproduces the exact PSI formula in [`adaptive_retraining.py`](../../ml/training/adaptive_retraining.py:227): ten equal-width bins over joint min/max, zero fractions replaced by 0.0001, sum `(current-reference)*log(current/reference)`. Historical research modules are not imported/executed. **No historical alarm threshold is transferred.**

Train/test aggregate PSI is largest for reverse flag masks **5.63565**, forward flag masks **4.60497**, duration **0.27559** and forward payload **0.17355**. Malicious-only PSI exposes much stronger differences: forward flags **9.55019**, reverse flags **9.41617**, reverse payload **9.37816**, reverse packets **9.02294**. Corresponding Malicious train/validation values are only **0.07712 / 0.07748 / 0.05457 / 0.05659**. PSI depends on bins and outliers: large maximum counters can hide median shifts in aggregate equal-width bins. These are descriptive statistics, not causal tests or significance claims.

## 3. Feature importance and model behavior

The saved forest has 100 trees, with depths **3: 53 trees, 4: 38, 5: 9**. Default unlimited depth did not produce deep trees on this nearly separable, repetitive fitting population.

| Feature | Training impurity importance |
|---|---:|
| Duration | 30.2905% |
| Forward IP bytes | 18.5089% |
| Forward TCP flags | 14.6324% |
| Forward payload bytes | 12.6568% |
| Reverse IP bytes | 8.2526% |
| Reverse packets | 6.3811% |
| Forward packets | 4.8637% |
| Reverse TCP flags | 4.4117% |
| Reverse payload bytes | 0.00225% |

These are fitted impurity-decrease importances, **not causal effects, independent contributions or held-out permutation importance**. Correlated counters and concentrated class patterns limit interpretation.

The saved final score/outcome distribution is exact:

| Uncalibrated attack score | Saved outcomes |
|---|---|
| 0 | 1,395 FN + 834 TN |
| 0.32 | 2 TN |
| 0.37 | 1 FN |
| 0.49 | 1 FN |
| 0.73 | 2 TP |
| 1 | 216 TP + 33 FP |

No scores or thresholds were changed. A score of 1 on a false positive is further reason to avoid interpreting these outputs as calibrated probabilities.

## 4. Capture-34 errors and evidence

| Original publisher detail | Flows | Distinct vectors | TP | FN |
|---|---:|---:|---:|---:|
| `C&C` | 1,399 | 1,368 | 2 | 1,397 |
| `DDoS` | 113 | 1 | 113 | 0 |
| `PartOfAHorizontalPortScan` | 103 | 1 | 103 | 0 |

Both latter categories share the **same** single vector: `[0,1,0,40,0,0,0,2,0]`. These counts do not demonstrate broad DDoS or scan recognition.

All C&C flows are TCP with observed destination port **6667**. Their missed windows last **1.015922–47.331529 seconds** (median **4.089406**) with **2–12 forward packets** (median **8**). Of the misses, 1,395 are bidirectional payload flows scoring 0; two are forward-only multipacket windows scoring 0.37 and 0.49. The two detected C&C flows share `[0,1,0,60,0,0,0,2,0]`, another zero-duration one-packet vector.

All **33 false positives** are Benign TCP windows: 31 to destination port **53**, two to port **1**. They share the exact 40-IP-byte/flag-2 vector above. The **836 true negatives** are 834 UDP and two TCP windows; 124 have the same broad bidirectional-payload region as the missed C&C traffic, though their exact vectors differ. Port numbers are observed metadata, not inferred applications, maliciousness or labels.

The JSON preserves representative TP/FN/FP/TN chains:

`saved prediction → immutable source record/native flow/official UID → official annotation digest/data row + packet ranges → capture SHA-256 → original PCAP`

All 2,484 ledger records joined bijectively by immutable identities and original labels. No rule output or scenario name supplied a label.

## 5. Did the 100k selection cause this?

The full frozen Capture-9 source has **16,542 Benign / 6,355,282 Malicious** rows. The selected fit retains every Benign row and **1.313207%** of Malicious rows. Every full-source Malicious detailed label is already `PartOfAHorizontalPortScan`; the cap did not remove other annotated attack categories.

Cached complete-source overlap audits, together with unchanged Benign retention, establish a stronger concentration result **without rescanning six million rows**:

- **6,355,214 full-source Malicious rows (99.9989300%)** have the 40-byte one-packet vector. Selected: **83,457 (99.9988018%)**.
- The other **68** full-source Malicious rows share the three-packet counter/flag vector `[3,0,180,0,0,0,2,0]` when duration is omitted. Selection retains **one**, duration 3.087747 seconds. Full rare-duration diversity was not reconstructed.
- Proof: full-source exact overlap with test affects 6,355,601 Capture-9 rows; subtract the same 387 shared Benign rows to obtain 6,355,214 main Malicious rows. Coarse overlap affects 6,355,728; subtract 446 unchanged Benign rows to recover the entire 6,355,282 Malicious population. Existing label-pair/vector counts exhaust the two coarse Malicious patterns. Capture-3's independent coarse-overlap arithmetic corroborates the 68-row tail: 158 full-source shared rows minus 90 unchanged Benign.

The complete source and selection have identical heldout shared-vector sets: **6 exact / 9 duration-omitted vectors** for Capture-34, affecting the same **830 / 1,050** holdout rows; Capture-3 retains **1 / 5**, affecting **11 / 987** rows. Since selection is a subset of the full source, equal shared-set counts establish that these sets did not lose types. Thus the C&C exact-pattern absence was **not introduced by the cap**.

Selection changes class prevalence and rare-row frequencies; it does not prove universal representativeness. No full eligible feature histogram/quantiles remain cached, and none were recomputed. The rare tail's exact duration coverage and any effect of its missing variants remain uncertain. A larger cap would not supply a missing publisher category or bidirectional Malicious coarse pattern documented absent from the full source.

## 6. Collision and leakage findings

The approved policy retains predictor equality from distinct evidence origins. There are **zero duplicate/cross-partition record/native identities** and **zero capture intersections**. Cached audits found no identical original packet bytes or overlapping capture periods. Capture-9/34 additionally have zero identical accepted whole-flow packet sequences; that semantic sequence assessment was not performed for the Capture-3 pairs. Shared laboratory dependencies remain.

Final test: train-seen **216 TP / 0 FN / 33 FP / 581 TN**; train-unseen **2 TP / 1,397 FN / 0 FP / 255 TN**. All C&C flows are in the latter group, established by identity/vector joins rather than equal counts alone. Exact feature collisions therefore explain strong performance on familiar simple patterns and specific false positives; removing leaked records is not an evidence-supported cure for the C&C misses.

## 7. Extractor consistency and limitations

All three actual extraction manifests agree on source SHA-256 **`8ca4c438e5fda28488eac552fc206c652cf04516f78925ea301b01a5c16f8579`**, extractor `native-integration-flows-v1`, schema `native-packet-features-v1`, nine names/order/units, first-observed direction, **90-second active / 240-second idle** bounds, Ethernet and microsecond capture resolution. Capture-34's older subset row schema is resolved by exact native flow ID with checked features/provenance, not row position. No examined schema, numeric handling or model-contract mismatch explains this result.

Known limits remain: unfragmented IPv4 TCP/UDP only; coarse packet/byte/flag aggregates; no payload-content, application, interarrival/sequence or cross-session context; protocol/ports excluded from predictors; timeout/EOF windows are not complete TCP/Zeek sessions; FIN/RST do not close windows; first-observed direction does not identify an attacker. Checksum failures are not repaired or filtered.

Capture-34 excludes **57,489/233,865 raw packets (24.5821%)** as fragments, versus **96/6,437,837 (0.001491%)** in Capture-9 and zero in Capture-3. Its existing forensic report found no fragment tuple/time witnesses in the retained native windows and no bad-checksum strong windows. Fragment handling limits full-capture coverage; it is **not demonstrated as the direct cause of the 1,397 retained-flow false negatives**.

## 8. Capture behavior and selection bias

| Role | TCP / UDP | Malicious details | Leading observed destination ports |
|---|---:|---|---|
| Training | 87,736 / 12,264 | 83,458 scan | 23: 50,613; 81: 37,112 |
| Validation | 3,507 / 618 | 1,205 scan; 19 Attack; 3 C&C | 22: 3,493; 123: 614 |
| Test | 1,650 / 834 | 1,399 C&C; 113 DDoS; 103 scan | 6667: 1,399; 123: 640; 53: 223 |

Only two exact vectors represent training Malicious; validation has **453**, test **1,369**. Validation Malicious is **98.207% scan-labelled**, so its headline recall is dominated by that category. All **19 Attack and 3 C&C validation flows were already missed**; scan recall was 768/1,205. This warning is present in the saved validation evidence, without retrospectively changing the fixed fit or claiming validation reselection.

Strict linkage retains **99.920682% / 4.925020% / 37.860082%** of native windows for Capture-9/3/34. Capture-3 keeps 2,898/4,536 official Benign but only 1,227/151,567 official Malicious records; **11** strong windows have unresolved transport-checksum diagnostics. These metrics describe selected laboratory populations, not representative traffic. Capture-34 was previously investigated and is now evaluated: it must not be reused as an untouched final test after diagnostic-driven changes.

## 9. Root causes ranked by evidence

1. **Insufficient Malicious training diversity and class-conditional cross-capture shift — strongest.** Full-source concentration, absent bidirectional Malicious patterns, and the exact C&C error partition support this directly.
2. **Nine-feature information limits — direct for collisions, plausible for broader transfer.** Identical inputs carry opposing authoritative labels; coarse aggregates omit contextual distinctions. No feature ablation establishes which addition would solve generalization.
3. **Capture/linkage-selection bias and weak validation breadth — strong contextual evidence.** Validation mostly tests scan-labelled retained windows, while test Malicious is mostly C&C; one shared-lab capture per role cannot estimate broad generalization.
4. **Class prior/weighting and rare-row selection — secondary, not isolated.** The cap alters Malicious prevalence from 99.740388% to 83.458%; balanced weighting changes the fitting objective. Both classes are present and weighted. No controlled comparison establishes their contribution; they cannot supply missing behavior.
5. **Extractor scope/flow-boundary limitations — documented, not an identified inconsistency.** Coverage varies, but current evidence does not link a semantic bug to the observed retained-flow collapse.

These factors are not independently randomized, so their causal contributions cannot be precisely apportioned.

## 10. What the evidence does not support

No demonstrated label fabrication, swapped feature order, inconsistent units/extractor version, corrupt model, NaN filling, record leakage or proven capture replay explains the misses. No claim is made that raising the cap, changing seeds/weights/tree count, lowering a score threshold, adding ports or using another algorithm would fix them. No service identity follows from ports alone. There is no calibration, zero-day, universal PCAP or deployment-accuracy claim. High training impurity importance is not evidence that a feature causes an attack.

Historical grouped 78-feature research found old recall **99.854% → 99.818%** after removing exact-vector overlap, while introduced-attack recall stayed about **28.30%** ([saved results](../../ml/results/group_split_check/README.md)). This is consistent with distinguishing leakage cleanup from behavior coverage, but is a different dataset/method and does not quantify this model's causes. Retention/gate findings and thresholds remain frozen; oracle-labelled adaptive experiments are not evidence of operational correction here.

## 11. Recommended next action and disposition

**Withhold this v1 RF from operational PCAP inference.** Keep its model, dataset, predictions and final result frozen. Its contract remains technically compatible with the pinned native extractor; that technical readiness does not establish detection adequacy. Leave the existing `pcap_unvalidated` SOC boundary intact.

Before any retraining, prepare a bounded **v2 data/feature plan**: obtain and validate independent development captures with authoritative Benign and bidirectional/payload-bearing Malicious coverage, and reserve a **new independent final holdout**. Inspect existing nine-feature label collisions and behavior coverage on development data before deciding whether a small, separately versioned feature addition is needed. Preserve the RF architecture; avoid port/IP shortcuts, large sweeps or a new classifier. Do not move Capture-34 into training or reuse it as a clean final test without an explicit revised protocol and fresh holdout.

Retraining is justified **after that evidence-backed data/contract change is approved**, not as an automatic rerun of the current source. No acquisition, feature change, splitting or fitting occurs in this task.

## 12. Reproduction, checks and changed files

```bash
venv/bin/python -B -m ml.training.diagnose_integration_rf --output /tmp/peelsight-rf-diagnosis-new.json
venv/bin/python -B -m unittest ml.training.test_diagnose_integration_rf
```

The diagnostic command refuses an existing output, reloads and hash-checks the saved artifact, validates selected rows, and replays metrics solely from saved ledgers. It never calls `fit`, `predict` or `predict_proba`. The real-artifact regression test replaces all three methods with raising guards and checks every recomputed core field against the saved JSON report. No expensive extraction, linkage, ranking or full-source feature scan was repeated. The CLI regenerates the computed core; the companion additionally records the prior selection/extractor audits, recommendation and preservation checks. Existing cached full-source audits supply the documented aggregate selection inference; no missing full-source histogram is invented.

Evidence locations in the companion: `profiles` and `historical_equal_width_psi` support distribution findings; `model_structure` supports importances and the two training vectors; `final_test_saved_behavior` and `conditional_feature_regions` support error/region findings; `selection_forensics` records the full-source aggregate arithmetic and input hashes; `extractor_audit`, `native_extraction_manifests` and `cached_full_source_overlap` support consistency, coverage and leakage findings. Ranked causal contributions remain interpretations of these observations, with the uncertainties above.

**Final validation: 556 unique Python tests passed.** On resume, the focused diagnostic **9**, inference/audit **72** and preprocessing **221** tests were rerun successfully. Completed results were reused for training/metrics **25**, incidents **167**, SOC integration **19**, pipeline **19**, FTP **12**, application service/HTTP **8** and launcher **4**. Existing test fixtures may fit tiny temporary models; the saved integration RF was never retrained. All **17/17** session controls and **7/7** capture replay checks passed. Three HTTP cases initially encountered sandbox socket restrictions and then passed on the approved retry; the five service tests passed in the original run.

Preservation verification found **zero changes across 795 pre-existing files**: 781 SHA-256 comparisons plus 14 frozen-source/partition/checkpoint size-and-modification-time comparisons. The completed prior SHA-256 revalidation of **24 source files and four partition streams** was reused; no large source scan was restarted. Model artifacts, historical research, split assignments and operational SOC code remain unchanged. `git diff --check` and explicit whitespace checks for all four new/untracked diagnostic files pass. No new final-test predictions, labels or threshold decisions were produced.

New files only: `ml/training/diagnose_integration_rf.py`, `ml/training/test_diagnose_integration_rf.py`, this report and its JSON companion. Validation and preservation results are recorded in the companion; no existing implementation, model, source dataset or research result is edited.
