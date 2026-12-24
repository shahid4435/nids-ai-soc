"""Small deterministic checks only. No timing targets or large default workloads."""
from dataclasses import replace
import unittest

from .. import benchmark as bench
from .benchmark_cases import workload
from .fixtures import require_synthetic


class BenchmarkTests(unittest.TestCase):
    def test_scope_and_construction(self):
        self.assertEqual(set(bench.RULES), {"N03", "N04", "HOST_SWEEP", "CONNECTION_RATE"})
        for rule, (detector, _) in bench.RULES.items():
            self.assertTrue(detector.__module__.startswith(bench.__package__ + "."))
            rows, expected = workload(rule, 100)
            mixed, groups = workload(rule, 100, True)
            self.assertEqual(len(rows), 100)
            self.assertEqual((mixed, groups), workload(rule, 100, True))
            self.assertNotEqual(rows, mixed)
            self.assertCountEqual(rows, mixed)
            self.assertEqual(groups, expected)
            require_synthetic(rows)
            self.assertEqual(len({r.capture_id for r in rows}), 2)
            if rule == "CONNECTION_RATE":
                self.assertEqual(sum(r.observation_type == "connection_start" for r in rows), 90)

    def test_counts_and_references(self):
        for rule, (detector, name) in bench.RULES.items():
            rows, expected = workload(rule, 100, True)
            config = {name: 4, "window_ns": 1_000_000_000}
            result = detector(rows, **config)
            bench.verify(rule, 100, result, expected)
            self.assertEqual(len(result.candidates), 4)
            self.assertEqual(result.excluded_count, 26)
            self.assertEqual(result, detector(workload(rule, 100)[0], **config))
            for c in result.candidates:
                self.assertEqual(len(c.evidence_refs), 4)
                self.assertTrue(all(r.startswith(c.capture_id+"#packet=") for r in c.evidence_refs))
            first, *others = result.candidates
            foreign = replace(first, capture_id="synthetic:foreign")
            with self.assertRaises(AssertionError):
                bench.verify(rule, 100, replace(result, candidates=(foreign, *others)), expected)

    def test_equal_time_connection_oracle(self):
        _, expected = workload("CONNECTION_RATE", 100)
        first = next(refs for (_, ip), refs in expected.items() if ip == "192.0.2.1")
        self.assertEqual([ref.split("#packet=")[1] for ref in first], ["1", "10", "2", "3"])

    def test_repetition_summary(self):
        self.assertEqual(bench.summary(100, [3000000, 1000000, 2000000]),
                         dict(min_ns=1000000, median_ns=2000000, max_ns=3000000,
                              observations_per_second=50000))
        self.assertEqual(bench.summary(10, [1, 2, 5, 9])["median_ns"], 3.5)

    def test_invalid_settings(self):
        for n in (True, 0, -50, 51, 100.0):
            with self.assertRaises(ValueError):
                workload("N03", n)
        for reps in (True, 0, 2, 3.0):
            with self.assertRaises(ValueError):
                bench.measure("N03", 100, reps, False)
        with self.assertRaises(ValueError):
            workload("DNS", 100)

    def test_small_measurement(self):
        run = bench.measure("N04", 100, 3, False)
        self.assertEqual(len(run["samples_ns"]), 3)
        self.assertEqual(run["references"], 16)
        self.assertEqual(run["candidates"], 4)
        self.assertIsInstance(run["peak_bytes"], int)
        self.assertGreaterEqual(run["peak_bytes"], 0)
        self.assertEqual(run["median_ns"], sorted(run["samples_ns"])[1])
