# T10 | Synthetic evaluation v1

**Scope:** four standalone rules on deliberately constructed TCP inputs.
These synthetic results do not measure operational intrusion detection accuracy.
Unit-test pass rates describe correctness checks only. No DNS, FTP rules, ML,
authentication data, real captures, packet generation or application calls.

## Reproduce

From the development checkout root with Python 3.14.4:

```powershell
C:\Python314\python.exe -B -m ml.detection.network_rules.evaluation
C:\Python314\python.exe -B -m unittest discover -s ml/detection/network_rules/tests -t ml/detection -v
```

The first command emits deterministic JSON to stdout. Each rule has five
exploration runs and one held run. Each includes config, summary and outcomes
with group, label, status, exclusion reason, candidate presence and original
synthetic evidence references. [evaluation_summary.json](evaluation_summary.json)
is the same output with the outcomes arrays omitted. No file writes are
required to rerun. The second command tests the package including the scoring
arithmetic, group matching, exclusions and reproducibility.

## Design and scoring

[Design v1](tests/evaluation_cases.py) fixes split, intent, event budget per
rule, event spacing and visibility before detector execution. Labels are manual
scenario assumptions, not independently observed attacks. A positive represents
a scripted suspicious workload, including bursts interrupted early or spread
over time. Benign workloads model routine clients, planned maintenance, service
refreshes and authorized bursts. Authorization and intent are labels only.
The rules cannot see them. Uniform gaps and simple endpoint patterns simplify
timing and are not models of production distributions.

Builders use fixed integer time and documentation addresses. N03 varies service
ports at one destination, N04 models repeated transfer packets, HOST_SWEEP
varies destination IPs, and CONNECTION_RATE supplies unique confirmed starts.
One group in a capture for one rule is one sample, never one packet. IDs are
RULE/family. The four tasks reuse design templates, so do not pool their
scores. The existing 41 correctness cases supply no scored samples.

Per rule: 8 exploration units (4 positive, 4 benign) and 10 held units (5 of
each). Family IDs are disjoint across splits. All variants in the sensitivity
grid reuse the same exploration units. Held mixed-normal and mixed-suspect
share one capture with separate groups. Other units have separate captures.
This gives 72 labeled rule-specific units in 68 synthetic captures. Held means
withheld from threshold choice, not independent of the author or generators.

Match by rule, capture and protocol plus both IPs for N03, destination IP for
N04, and source IP for the other two. Multiple findings for a unit count once.
Group matching uses the same canonical IP normalization as the detection
rules, including IPv4-mapped IPv6 addresses. Equivalent address forms
represent one group, and duplicate equivalent labeled groups are rejected.
Canonical group addresses remain JSON-compatible strings.
Unexpected keys, assigned severity or evidence outside the group fail the run.
Mixed groups require complete coverage or the evaluation stops. Exclusion
probes run separately. Only evaluated units enter the matrix: a candidate is
a positive decision, absence a negative one. Other statuses (insufficient
evidence, unsupported, invalid input or invalid configuration) are excluded
with reasons. Coverage = evaluated / labeled. Undefined ratios are JSON null.

Precision = TP/(TP+FP), recall = TP/(TP+FN), specificity = TN/(TN+FP),
FPR = FP/(FP+TN), FNR = FN/(FN+TP), accuracy = (TP+TN)/evaluated and
F1 = 2TP/(2TP+FP+FN).

## Frozen reference and held results

The one-second reference was fixed before the first run. It separates compact
and paced schedules in the design. The chosen counts sit near the synthetic
routine and maintenance budgets, with a larger packet count for transfers.
No optimization or re-selection followed exploration or held results.
All minima and windows are experimental. One second is 1,000,000,000 ns.

| Rule | Parameter | TP/TN/FP/FN | Precision | Recall | Specificity | FPR | FNR | Accuracy | F1 |
|---|---|---|---|---|---|---|---|---|---|
| N03 | min_ports=4 | 3/3/1/1 | 75% | 75% | 75% | 25% | 25% | 75% | 75% |
| N04 | min_packets=8 | 2/2/2/2 | 50% | 50% | 50% | 50% | 50% | 50% | 50% |
| HOST_SWEEP | min_hosts=5 | 2/2/2/2 | 50% | 50% | 50% | 50% | 50% | 50% | 50% |
| CONNECTION_RATE | min_connections=4 | 3/2/2/1 | 60% | 75% | 50% | 50% | 25% | 62.5% | 66.7% |

Each rule evaluated 8/10 held units (80%), four per class. Two per rule
were excluded: positive gap lacked packet ordinals for the three packet
rules or explicit starts for CONNECTION_RATE (insufficient_evidence).
Benign outside supplied ICMP only (unsupported). Neither invalid status
occurred. One changed decision moves a class rate by 25 percentage points.

## Held errors

IDs below use the rule prefix from the table. These are classification errors
against intent labels, consistent with the implemented measurements.

| Rule | False positives | False negatives | Evidence needed for interpretation |
|---|---|---|---|
| N03 | authorized: six services during administration | interrupted: three ports | Approved maintenance, source role and service history |
| N04 | authorized: 14 backup packets, mixed-normal: nine transfer packets | interrupted: five packets, spread: at most four per second | Transfer schedules, directional load baselines and independent service health |
| HOST_SWEEP | authorized: inventory of eight hosts, refresh: monitoring five | interrupted: four hosts, spread: at most four per second | Inventory permissions, expected asset scope and network role |
| CONNECTION_RATE | authorized: six service reconnects, refresh: four application retries | interrupted: two starts | Retry policy, service recovery events and independently linked completion evidence |

All authorized cases crossed the selected minimum. No rule observes intent.
Interrupted cases ended below it. The spread family used 280 ms gaps, so
four observations fit the inclusive second. This explains why N03 and
CONNECTION_RATE qualified there and the other two missed. No suppression,
label edits or detector changes were made.

## Exploration sensitivity

All configurations scored all eight exploration units per rule. Windows
are shown in seconds. Only one parameter varies at a time. Percentages are
rounded to one decimal. The JSON includes all metrics and error IDs per run.

| Rule | Min | Seconds | TP/TN/FP/FN | Precision % | Recall % | FPR % |
|---|---:|---:|---|---:|---:|---:|
| CONNECTION_RATE | 3 | 1 | 4/2/2/0 | 66.7 | 100.0 | 50.0 |
| CONNECTION_RATE | 4 | 1 | 2/2/2/2 | 50.0 | 50.0 | 50.0 |
| CONNECTION_RATE | 5 | 1 | 2/3/1/2 | 66.7 | 50.0 | 25.0 |
| CONNECTION_RATE | 4 | 0.5 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| CONNECTION_RATE | 4 | 2 | 3/2/2/1 | 60.0 | 75.0 | 50.0 |
| HOST_SWEEP | 4 | 1 | 2/1/3/2 | 40.0 | 50.0 | 75.0 |
| HOST_SWEEP | 5 | 1 | 2/3/1/2 | 66.7 | 50.0 | 25.0 |
| HOST_SWEEP | 6 | 1 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| HOST_SWEEP | 5 | 0.5 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| HOST_SWEEP | 5 | 2 | 3/2/2/1 | 60.0 | 75.0 | 50.0 |
| N03 | 3 | 1 | 4/1/3/0 | 57.1 | 100.0 | 75.0 |
| N03 | 4 | 1 | 2/2/2/2 | 50.0 | 50.0 | 50.0 |
| N03 | 5 | 1 | 2/3/1/2 | 66.7 | 50.0 | 25.0 |
| N03 | 4 | 0.5 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| N03 | 4 | 2 | 3/2/2/1 | 60.0 | 75.0 | 50.0 |
| N04 | 7 | 1 | 2/3/1/2 | 66.7 | 50.0 | 25.0 |
| N04 | 8 | 1 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| N04 | 9 | 1 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| N04 | 8 | 0.5 | 1/3/1/3 | 50.0 | 25.0 | 25.0 |
| N04 | 8 | 2 | 2/3/1/2 | 66.7 | 50.0 | 25.0 |

Lowering the N03 and connection minima recovered two positives each. N03 added
one false positive. Connection false positives stayed at two. Lowering the host minimum added two false positives
without improving recall. Lowering the packet minimum recovered one positive
with unchanged FPR. Doubling the reference window recovered one positive for
every rule and added one host-sweep false positive. Halving it reduced recall
for all except N04. This grid is too small to select production settings.

## Limits and next steps

The balanced classes, scripted gaps, similar templates, tiny samples, selected
visibility failures and lack of real background traffic constrain every score.
The 80% coverage is designed, not a field estimate. Representative authorized
benign and suspicious network captures, independent labels, unseen sites and
time periods, and complete observation delivery are needed for operational
validation. Production thresholds and severity remain unvalidated. DNS remains
deferred. Shahid owns observation delivery and application integration.
See [T11](BENCHMARK.md) for the separate batch resource measurements.
