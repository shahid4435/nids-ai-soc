import unittest
from copy import deepcopy
from dataclasses import replace

from ..connection_rate import evaluate
from ..contracts import Endpoint
from .connection_cases import scenarios, starts
from .fixtures import BASE_NS, capture, connection_start, evidence, flow, packet


def run(rows):
    return evaluate(rows, min_connections=3, window_ns=1000)


class ConnectionRateTests(unittest.TestCase):
    def test_scenarios(self):
        cases = list(scenarios())
        self.assertEqual([c[0] for c in cases], [f"CR-{i:03}" for i in range(1, 12)])
        for name, description, rows, status, expected in cases:
            with self.subTest(case=name, description=description):
                result = run(rows)
                self.assertEqual(result.status, status)
                self.assertEqual(len(result.candidates), int(bool(expected)))
                if expected:
                    self.assertEqual(result.candidates[0].evidence_refs, expected)
                    self.assertEqual(result.candidates[0].observed_value, 3)

    def test_configuration(self):
        for bad in (None, True, False, 1.5, "1", 0, -1):
            for n, w in ((bad, 1), (1, bad)):
                self.assertEqual(evaluate([], min_connections=n, window_ns=w).status,
                                 "invalid_configuration")
        result = evaluate(starts([0, 1]), min_connections=2, window_ns=1)
        self.assertEqual(result.candidates[0].observed_value, 2)

    def test_empty_and_invalid(self):
        self.assertEqual(run([]).status, "evaluated")
        for bad in (None, [None], [{}]):
            self.assertEqual(run(bad).status, "invalid_input")
        for fields in (dict(connection_id=None), dict(connection_id=" "), dict(evidence_refs=()),
                       dict(direction_basis="first_observed"), dict(direction_basis="unknown"),
                       dict(timestamp_ns=0.5), dict(source=None)):
            with self.assertRaises(ValueError):
                replace(connection_start(1), **fields)

    def test_packets_and_flows(self):
        syns = [packet(i, offset_ns=i) for i in (1, 2, 3)]
        for rows in (syns, [flow()], [replace(syns[0], connection_id="known")]):
            result = run(rows)
            self.assertEqual(result.status, "insufficient_evidence")
            self.assertEqual(result.excluded_count, len(rows))
        self.assertEqual(run([replace(connection_start(1), protocol="UDP")]).status, "unsupported")
        self.assertEqual(run([replace(connection_start(1), observation_type="other")]).status,
                         "unsupported")

    def test_mixed_protocols_and_granularities(self):
        a, b, c = starts([1, 2, 3])
        result = run([a, b, replace(c, protocol="UDP"), packet(4), flow()])
        self.assertEqual((result.status, result.candidates), ("evaluated", ()))
        self.assertEqual((result.evaluated_count, result.excluded_count), (2, 3))
        self.assertTrue(result.limitations)

    def test_aliases_never_refresh(self):
        a, b, c = starts([0, 500, 1001])
        alias = replace(a, observation_id="z", evidence_refs=(evidence("A", 5),))
        retry = replace(packet(6, offset_ns=999), connection_id=a.connection_id, source=a.source)
        result = run([a, b, a, alias, retry, c])
        self.assertEqual((result.evaluated_count, result.excluded_count, result.candidates), (3, 3, ()))
        self.assertEqual(run([a, replace(alias, timestamp_ns=BASE_NS+999)]).status, "invalid_input")

    def test_conflicts_after_crossing(self):
        rows = starts([0, 1, 2])
        self.assertEqual(run(rows+[replace(rows[0], connection_id="other")]).status, "invalid_input")
        for fields in (dict(source=Endpoint("192.0.2.3", 41003)),
                       dict(source=Endpoint("192.0.2.1", 1234)),
                       dict(destination=Endpoint("198.51.100.1", 443)),
                       dict(destination=Endpoint("198.51.100.2", 80)),
                       dict(timestamp_ns=BASE_NS+4000),
                       dict(evidence_refs=(evidence("B", 1),))):
            alias = replace(rows[2], observation_id="z", **fields)
            result = run(rows+[alias])
            self.assertEqual((result.status, result.candidates), ("invalid_input", ()))

    def test_composite_and_shared_evidence(self):
        a, b, c = starts([0, 1, 2])
        context = "synthetic:context"
        a = replace(a, evidence_refs=(context, evidence("A", 1), evidence("A", 4)))
        b = replace(b, evidence_refs=(context, evidence("A", 2)))
        c = replace(c, evidence_refs=("synthetic:event:3", context))
        self.assertEqual(run([c, b, a]).candidates[0].evidence_refs,
                         (context, evidence("A", 1), evidence("A", 4),
                          evidence("A", 2), "synthetic:event:3"))
        for ref in (capture("B"), evidence("B", 5), capture()+"#packet=0"):
            self.assertEqual(run([replace(c, evidence_refs=(context, ref))]).status, "invalid_input")

    def test_first_representation_equal_time(self):
        rows = starts([0, 0, 0])
        alias = replace(rows[0], observation_id="z", evidence_refs=("synthetic:alternate",))
        result = run([alias]+rows[::-1])
        self.assertEqual(result.candidates[0].evidence_refs, tuple(evidence("A", i) for i in (1, 2, 3)))
        self.assertEqual(result.excluded_count, 1)

    def test_expiration_and_recrossing(self):
        rows = starts([0, 1, 1002, 1003, 2002, 5000, 5001, 5002])
        c, = run(rows[::-1]).candidates
        self.assertEqual(c.evidence_refs, tuple(evidence("A", i) for i in (3, 4, 5)))
        self.assertEqual((c.window_start_ns, c.window_end_ns), (BASE_NS+1002, BASE_NS+2002))

    def test_different_destinations_and_summary(self):
        a, b, c = starts([0, 1, 2])
        b = replace(b, destination=Endpoint("198.51.100.9", 80))
        result, = run([a, b, c]).candidates
        self.assertEqual((result.rule_id, result.rule_version, result.detection_type),
                         ("CONNECTION_RATE", "1", "connection_rate"))
        self.assertEqual((result.source, result.destination, result.protocol),
                         (Endpoint("192.0.2.1"), None, "TCP"))
        self.assertEqual((result.status, result.severity), ("NEEDS_REVIEW", None))
        t = result.threshold
        self.assertEqual((t.metric, t.unit, t.value, t.window_ns),
                         ("unique_connection_starts", "connections", 3, 1000))
        self.assertFalse(run([a, b, replace(c, source=Endpoint("192.0.2.9", 41003))]).candidates)

    def test_capture_scoped_identity(self):
        a = starts([0, 1, 2])
        b = [replace(row, connection_id=original.connection_id)
             for row, original in zip(starts([3, 4, 5], "B"), a)]
        self.assertFalse(run(a[:2]+b[2:]).candidates)
        result = run(a+b)
        self.assertEqual(result, run(b+a))
        self.assertEqual([c.capture_id for c in result.candidates], sorted([capture(), capture("B")]))
        for c in result.candidates:
            self.assertEqual(c.evidence_refs, tuple(f"{c.capture_id}#packet={i}" for i in (1, 2, 3)))

    def test_order_reset_and_immutability(self):
        rows = starts([0, 1, 2])[::-1]
        saved = deepcopy(rows)
        result = run(rows)
        self.assertEqual(result, run(rows[::-1]))
        self.assertEqual(result, run(rows))
        self.assertEqual(rows, saved)
        self.assertFalse(run(rows[:2]).candidates)
        self.assertFalse(run(rows[2:]).candidates)

    def test_packet_ownership_conflict(self):
        a, b, c = starts([0, 1, 2])
        b = replace(b, evidence_refs=a.evidence_refs)
        result = run([a, b, c])
        self.assertEqual(
            (result.status, result.candidates),
            ("invalid_input", ())
        )

    def test_composite_packet_ownership_conflict(self):
        a, b, c = starts([0, 1, 2])
        a = replace(a, evidence_refs=(
            evidence("A", 1), evidence("A", 4)
        ))
        b = replace(b, evidence_refs=(
            evidence("A", 2), evidence("A", 4)
        ))
        result = run([a, b, c])
        self.assertEqual(
            (result.status, result.candidates),
            ("invalid_input", ())
        )

    def test_packet_conflict_after_crossing(self):
        rows = starts([0, 1, 2, 4000])
        rows[3] = replace(
            rows[3], evidence_refs=rows[0].evidence_refs
        )
        result = run(rows)
        self.assertEqual(
            (result.status, result.candidates),
            ("invalid_input", ())
        )

    def test_packet_conflict_through_alias(self):
        a, b, c = starts([0, 1, 2])
        alias = replace(
            a, observation_id="z",
            evidence_refs=b.evidence_refs
        )
        result = run([a, b, c, alias])
        self.assertEqual(
            (result.status, result.candidates),
            ("invalid_input", ())
        )
