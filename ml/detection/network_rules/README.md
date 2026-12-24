# PeelSight | Independent network detection

Four deterministic Python rules evaluate batches of network observations.
They return evidence-linked candidates for review. No capture ingestion,
alert persistence, incident creation, authentication, AI or ML runs here.
The rules are standalone. Production settings and real-network effectiveness
remain unverified. DNS is deferred.

Start with [Shahid's integration handover](HANDOVER.md) for exact inputs,
examples, measured results and decisions. Saquib Azam Khan owns the independent
package under `ml/detection/network_rules/`. Shahid owns application integration.

| Module | What it counts |
|---|---|
| [N03](port_scan.py) | Distinct destination ports for one source and destination |
| [N04](dos_like.py) | Original packets toward a destination |
| [HOST_SWEEP](host_sweep.py) | Distinct destination addresses per observed source |
| [CONNECTION_RATE](connection_rate.py) | Explicit confirmed TCP starts per initiator |

All four require explicit minima and a window in integer nanoseconds.
[Contracts](contracts.py), [batch validation](validation.py) and
[evidence handling](evidence.py) define the shared boundary.

## Verify locally

From the checkout root with Python 3.14.4 and the standard library:

```powershell
C:\Python314\python.exe -B -m unittest discover -s ml/detection/network_rules/tests -t ml/detection -v
C:\Python314\python.exe -B -m ml.detection.network_rules.evaluation
C:\Python314\python.exe -B -m ml.detection.network_rules.benchmark --sizes 100 1000 --repetitions 3
```

The last two commands emit JSON to stdout. They do not replace saved results.
The benchmark command is a small smoke check.

## Review corrections

Connection-rate evaluation rejects conflicting original packet ownership
across connection IDs within a capture. Synthetic evaluation uses the
same canonical IP normalization as the detection rules.

Seven regression test methods cover these corrections. All 96 unit tests
passed, the saved synthetic evaluation summary reproduced exactly, and
all 32 full benchmark configurations passed their correctness checks.
Production calibration and real-capture validation remain pending.

## Review evidence

- [Policy and robustness](POLICY.md): configuration, exclusions, duplication,
  proposed severity assessment and 25 robustness cases.
- [Synthetic evaluation](EVALUATION.md): intent labels, held results, errors
  and threshold sensitivity. The 41 correctness scenarios are separate.
- [Batch benchmark](BENCHMARK.md): full reproduction command, CPU and memory
  boundaries, 32 accepted cases and preserved first-run failures.
- [DNS assessment](DNS_ASSESSMENT.md): missing transaction semantics and
  proposed requirements. No DNS rule is included.
