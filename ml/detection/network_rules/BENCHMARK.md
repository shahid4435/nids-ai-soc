# T11 | Standalone batch benchmark

These measurements cover detector evaluation of ready-made synthetic observations.
They exclude traffic generation, capture ingestion, PCAP parsing, FTP, DNS,
ML, authentication, storage, application startup, APIs, dashboards and AI.
They cannot establish line rate, operational throughput or live monitoring
readiness. Production thresholds and severity remain unvalidated.

## Reproduce

Run from the development checkout root in PowerShell:

```powershell
C:\Python314\python.exe -B -m ml.detection.network_rules.benchmark --sizes 100 1000 10000 100000 --repetitions 3
C:\Python314\python.exe -B -m unittest discover -s ml/detection/network_rules/tests -t ml/detection -v
```

The benchmark prints progress to stderr and one JSON object to stdout.
[benchmark_summary.json](benchmark_summary.json) preserves the measured run,
including raw samples and failures. The benchmark writes no files. Sizes must
be positive multiples of 50 and repetitions at least three. Without arguments,
the utility stops at 10,000. Test discovery uses only small batches.

## Method

The [builder](tests/benchmark_cases.py) uses fixed integer times and original
synthetic ordinals in documentation address ranges. All four rules use a
minimum of four of their own units (ports, packets, hosts or confirmed TCP
starts) in an inclusive one-second window. This workload stresses boundary
behavior and is independent of the T10 synthetic settings. No defaults were added to rules.

Each block of 50 rows covers nine group keys across five ten-row lanes:

1. Ten distinct measurements at the same time. Expect one crossing at the fourth event in observation ID order.
2. Ten observations spaced one second plus one ns apart. Expire each prior
   observation, with no crossing.
3. Two unique observations, four exact repeats and four same-identity aliases.
   Expect two counted once each.
4. Five eligible observations interleaved with five exclusions. Packet rules
   receive unsupported ICMP rows, connection rate receives ordinary packets.
   Expect one crossing on block row 37.
5. Five inactive groups with two observations each, all below threshold.

Packets use TCP SYN observations. Connection rate uses explicit confirmed
starts for eligible rows. Each capture holds up to 20 blocks. Paired captures
reuse endpoint groups and observation IDs with distinct evidence namespaces.
The sorted input follows capture, timestamp and observation ID. The first 10 connection IDs order lexically (1, 10, 2, 3, ...). Seed 1101
permutes exactly the same records for the shuffled pass.

| Rows | Captures | Groups | Evaluated | Excluded | Candidates | Retained refs |
|---:|---:|---:|---:|---:|---:|---:|
| 100 | 2 | 18 | 74 | 26 | 4 | 16 |
| 1,000 | 2 | 180 | 740 | 260 | 40 | 160 |
| 10,000 | 10 | 1,800 | 7,400 | 2,600 | 400 | 1,600 |
| 100,000 | 100 | 18,000 | 74,000 | 26,000 | 4,000 | 16,000 |

Measure construction once per input (including expectations, sort and optional
shuffle). Warm up once and verify the independent count and evidence oracle.
Use perf_counter_ns around each of three detector calls, collecting garbage
before each call. Validation, detector sorting and candidate creation are
included. Workload construction, explicit garbage collection, hashing and
correctness assertions are outside these intervals. Throughput equals all
supplied rows divided by median seconds, including duplicates and exclusions.

A separate fourth measured invocation starts tracemalloc immediately before
evaluation and reads peak bytes with its result still alive. Input objects,
expected evidence and warm-up results were allocated earlier and are outside
the trace. These are incremental traced Python allocations, not process RSS,
installed RAM use or streaming memory. No traced time enters the medians.

Each result must match the warm-up including candidate order. Checks cover
original evidence by capture and group, rule ID, severity None, crossing
value, duplicate and exclusion counts, frozen record hashes and input order.
An empty evaluation after every case checks state reset. Failed measurements
are not accepted. See tests/test_benchmark.py for independent small checks.

## Recorded run

Windows 11 (build 10.0.26300), Python 3.14.4, 12th Gen Intel(R) Core(TM) i5-12450HX,
12 logical CPUs and 16 GiB installed memory. Serial execution, sorted first
then shuffled for each rule and size. Timing variation from OS activity, CPU,
allocator state, interpreter version and execution order is uncontrolled.
Three samples describe this run only. No confidence interval is implied.

| Rule | Rows | Order | Build ms | Min ms | Median ms | Max ms | Rows/s | Peak MiB |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| N03 | 100 | sorted | 2.522 | 0.876 | 0.917 | 0.924 | 109051 | 0.035 |
| N03 | 100 | shuffled | 2.304 | 0.864 | 0.898 | 0.927 | 111321 | 0.035 |
| N04 | 100 | sorted | 2.493 | 0.701 | 0.705 | 0.943 | 141864 | 0.034 |
| N04 | 100 | shuffled | 2.206 | 0.695 | 0.741 | 0.743 | 135007 | 0.034 |
| HOST_SWEEP | 100 | sorted | 2.345 | 0.906 | 0.918 | 0.987 | 108909 | 0.035 |
| HOST_SWEEP | 100 | shuffled | 2.374 | 0.926 | 0.932 | 0.983 | 107342 | 0.035 |
| CONNECTION_RATE | 100 | sorted | 2.342 | 0.562 | 0.582 | 0.625 | 171792 | 0.034 |
| CONNECTION_RATE | 100 | shuffled | 2.420 | 0.549 | 0.569 | 0.589 | 175902 | 0.034 |
| N03 | 1000 | sorted | 22.908 | 9.325 | 9.654 | 10.200 | 103581 | 0.334 |
| N03 | 1000 | shuffled | 21.062 | 9.513 | 10.061 | 10.629 | 99397 | 0.334 |
| N04 | 1000 | sorted | 21.195 | 7.774 | 8.429 | 9.699 | 118642 | 0.318 |
| N04 | 1000 | shuffled | 19.319 | 8.175 | 8.219 | 8.488 | 121672 | 0.318 |
| HOST_SWEEP | 1000 | sorted | 18.994 | 9.448 | 9.741 | 10.845 | 102661 | 0.342 |
| HOST_SWEEP | 1000 | shuffled | 20.850 | 9.522 | 10.056 | 10.105 | 99447 | 0.342 |
| CONNECTION_RATE | 1000 | sorted | 16.666 | 4.669 | 4.693 | 4.874 | 213083 | 0.315 |
| CONNECTION_RATE | 1000 | shuffled | 17.852 | 4.952 | 4.965 | 5.378 | 201398 | 0.315 |
| N03 | 10000 | sorted | 215.620 | 89.394 | 90.597 | 91.073 | 110378 | 1.616 |
| N03 | 10000 | shuffled | 217.386 | 95.037 | 96.146 | 97.512 | 104009 | 1.686 |
| N04 | 10000 | sorted | 217.199 | 70.344 | 71.998 | 73.140 | 138894 | 1.616 |
| N04 | 10000 | shuffled | 194.890 | 73.755 | 75.358 | 77.711 | 132700 | 1.686 |
| HOST_SWEEP | 10000 | sorted | 194.159 | 93.992 | 94.521 | 101.513 | 105797 | 1.616 |
| HOST_SWEEP | 10000 | shuffled | 193.895 | 104.956 | 106.700 | 111.978 | 93721 | 1.686 |
| CONNECTION_RATE | 10000 | sorted | 165.306 | 53.037 | 54.052 | 55.483 | 185007 | 1.616 |
| CONNECTION_RATE | 10000 | shuffled | 238.207 | 60.202 | 63.413 | 64.103 | 157696 | 1.686 |
| N03 | 100000 | sorted | 2133.935 | 910.874 | 912.422 | 943.844 | 109598 | 18.337 |
| N03 | 100000 | shuffled | 2286.766 | 1091.342 | 1100.095 | 1105.268 | 90901 | 19.039 |
| N04 | 100000 | sorted | 2065.669 | 758.338 | 783.233 | 817.113 | 127676 | 18.337 |
| N04 | 100000 | shuffled | 2104.018 | 882.961 | 908.309 | 930.061 | 110095 | 19.039 |
| HOST_SWEEP | 100000 | sorted | 1988.800 | 1041.178 | 1063.424 | 1073.941 | 94036 | 18.337 |
| HOST_SWEEP | 100000 | shuffled | 2059.820 | 1124.227 | 1134.503 | 1148.018 | 88144 | 19.039 |
| CONNECTION_RATE | 100000 | sorted | 1641.182 | 565.025 | 576.148 | 583.164 | 173566 | 18.337 |
| CONNECTION_RATE | 100000 | shuffled | 1659.025 | 698.970 | 699.258 | 746.841 | 143009 | 19.039 |

## Scaling and limitations

Ratios compare sorted batches. The last column compares shuffled to sorted
medians at 100,000 rows, including the whole evaluation rather than sorting alone.

| Rule | Time 100 to 100k | Time 10k to 100k | Peak 10k to 100k | Shuffled / sorted |
|---|---:|---:|---:|---:|
| N03 | 995.01x | 10.07x | 11.35x | 1.21x |
| N04 | 1111.13x | 10.88x | 11.35x | 1.16x |
| HOST_SWEEP | 1158.16x | 11.25x | 11.35x | 1.07x |
| CONNECTION_RATE | 989.78x | 10.66x | 11.35x | 1.21x |

All 32 final cases passed. At 100,000 rows, sorted throughput ranged from
94,036 to 173,566 input observations/s. Shuffling increased median evaluation
time by about 7-21%. Reordering changes both sort work and memory access.
The 18.337 MiB sorted and 19.039 MiB shuffled peaks agree across rules at
this scale. Shared batch preparation is a plausible contributor, but peak
measurements alone cannot attribute allocations to individual code paths.

A tenfold increase from 10k to 100k grew sorted medians by 10.07-11.25x.
These values are compatible with sorting plus linear scanning and retained
evidence (expected O(n log n + r) time and O(n + r) space for r references).
They do not prove asymptotic complexity. Capture count also grows. Sorting
materializes the batch. Duplicate checks retain per-capture identities.
Expired entries are removed on group visits and completed windows released,
but inactive groups may retain data until capture end. This design exercises
that behavior without estimating a worst case for one huge capture.

## Correctness and first-run discrepancy

[Initial run](benchmark_initial.json) preserves 24 accepted measurements and
eight rejected connection-rate cases. The original expected evidence assumed
numeric order for equal-time IDs. The contract sorts strings: start:10 precedes
start:2. The fourth event of the first lane therefore completed evidence
ordinals 1, 10, 2, 3. The detector was correct. Only the benchmark expectation
changed, with test_equal_time_connection_oracle added. The tables use the full
rerun exclusively. There was no detector optimization or resource failure.

RB-017 passes for these synthetic batches through 100,000 rows. Unbounded
streams, resource ceilings, other machines and end-to-end latency remain
unverified. RB-023 remains partial: mislabeled integer units require upstream
verification. T10 connection sensitivity was corrected in prose only. The
saved measurement shows two false positives at both minima 3 and 4.

## Post-review correction benchmark

Following the connection evidence ownership and evaluation IP normalization
corrections, the full synthetic benchmark was repeated.

- Environment: Windows 11, Python 3.14.4.
- CPU: Intel Core i5-12450HX, 12 logical CPUs.
- Installed RAM: 16 GiB.
- Input sizes: 100, 1000, 10000 and 100000 observations.
- Sorted and shuffled input for all four rules.
- Seed: 1101.
- Three timed repetitions per configuration.
- All 32 configurations passed correctness checks.
- 96 timed repetitions completed with zero benchmark failures.
- All 96 unit tests passed.
- Saved synthetic evaluation summary reproduced exactly.

### Results at 100000 observations

| Rule | Sorted median (ms) | Shuffled median (ms) | Sorted obs/s | Shuffled obs/s |
|---|---:|---:|---:|---:|
| N03 | 953.374 | 1114.112 | 104891 | 89758 |
| N04 | 734.790 | 1259.755 | 136093 | 79381 |
| HOST_SWEEP | 966.660 | 1098.304 | 103449 | 91049 |
| CONNECTION_RATE | 587.604 | 818.747 | 170183 | 122138 |

Connection-rate throughput was approximately 1.9% lower for sorted
input and 14.6% lower for shuffled input than the previous recorded run.
Timing variation was also observed in unchanged detection rules.
These measurements do not isolate the cost of the ownership correction.

At 100000 observations, connection-rate incremental traced memory
peaks were 19227880 bytes sorted and 19963688 bytes shuffled.

The original benchmark artifacts remain unchanged for historical
comparison. These results measure synthetic batch evaluation, not
live network throughput or production capacity. Representative
capture validation and operational calibration remain pending.
