import unittest
from copy import deepcopy
from dataclasses import replace

from ..contracts import Endpoint
from ..dos_like import evaluate
from .dos_cases import scenarios
from .fixtures import BASE_NS, capture, connection_start, evidence, flow, packet


def run(rows):
    return evaluate(rows, min_packets=3, window_ns=1000)


def udp(row):
    return replace(row, protocol="UDP", tcp_flags=None)


class VolumeTests(unittest.TestCase):
    def test_scenarios(self):
        cases = list(scenarios())
        self.assertEqual([c[0] for c in cases], [f"DS-{i:03}" for i in range(1, 11)])
        for name, description, rows, status, refs in cases:
            with self.subTest(case=name, description=description):
                result = run(rows)
                self.assertEqual(result.status, status)
                self.assertEqual(len(result.candidates), int(bool(refs)))
                if refs:
                    self.assertEqual(result.candidates[0].evidence_refs, refs)
                    self.assertEqual(result.candidates[0].observed_value, 3)

    def test_invalid_configuration(self):
        for bad in (None, True, False, "3", 0, -1, 1.0):
            for n, w in ((bad, 1), (1, bad)):
                self.assertEqual(evaluate([], min_packets=n, window_ns=w).status,
                                 "invalid_configuration")

    def test_empty_and_malformed(self):
        self.assertEqual(run([]).status, "evaluated")
        for rows in (None, [None], [{}]):
            self.assertEqual(run(rows).status, "invalid_input")
        for fields in (dict(evidence_refs=()), dict(timestamp_ns=1.5), dict(source=None)):
            with self.assertRaises(ValueError):
                replace(packet(1), **fields)

    def test_aliases_and_shared_context(self):
        a = replace(packet(1), evidence_refs=(evidence("A", 1), "synthetic:context"))
        b = replace(packet(2), evidence_refs=(evidence("A", 2), "synthetic:context"))
        alias = replace(a, observation_id="other", packet_bytes=None)
        result = run([a, alias, a, b])
        self.assertEqual((result.evaluated_count, result.excluded_count, result.candidates),
                         (2, 2, ()))
        c, = run([a, b, packet(3)]).candidates
        self.assertEqual(c.evidence_refs, (evidence("A", 1), "synthetic:context",
                                           evidence("A", 2), evidence("A", 3)))

    def test_contradictions_even_after_crossing(self):
        a = packet(1)
        self.assertEqual(run([a, replace(a, packet_bytes=65)]).status, "invalid_input")
        for changes in (dict(timestamp_ns=BASE_NS+1), dict(tcp_flags=16),
                        dict(packet_bytes=99), dict(destination=Endpoint("198.51.100.8", 80))):
            other = replace(a, observation_id="z", **changes)
            result = run([a, packet(2), packet(3), other])
            self.assertEqual((result.status, result.candidates), ("invalid_input", ()))

    def test_reference_validation(self):
        for refs in ((evidence("B", 1),), (capture()+"#packet=0",), (capture()+"#packet=01",),
                     (evidence("A", 1), evidence("A", 2))):
            self.assertEqual(run([replace(packet(1), evidence_refs=refs)]).status, "invalid_input")
        missing = replace(packet(1), evidence_refs=("synthetic:context",))
        self.assertEqual(run([missing]).status, "insufficient_evidence")
        result = run([missing, packet(2), flow(), connection_start(3)])
        self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                         ("evaluated", 1, 3))

    def test_unsupported(self):
        other = replace(packet(1), protocol="ICMP", tcp_flags=None)
        self.assertEqual(run([other]).status, "unsupported")
        self.assertEqual(run([connection_start(1)]).status, "unsupported")
        self.assertEqual(run([other, flow()]).status, "insufficient_evidence")
        self.assertEqual(run([other, packet(2)]).excluded_count, 1)

    def test_distinct_identical_packets_and_equal_time_order(self):
        rows = [packet(i) for i in (3, 1, 2)]
        c, = run(rows).candidates
        self.assertEqual(c.evidence_refs, tuple(evidence("A", i) for i in (1, 2, 3)))
        self.assertEqual(c.window_end_ns, BASE_NS)

    def test_expire_multiple_and_recross(self):
        rows = [packet(i, offset_ns=t) for i, t in
                enumerate((0, 1, 1002, 1003, 2002, 5000, 5001, 5002), 1)]
        saved = deepcopy(rows)
        result = run(rows[::-1])
        self.assertEqual(result, run(rows))
        self.assertEqual(result, run(rows))
        self.assertEqual(rows, saved)
        c, = result.candidates
        self.assertEqual(c.evidence_refs, tuple(evidence("A", i) for i in (3, 4, 5)))
        self.assertEqual((c.window_start_ns, c.window_end_ns), (BASE_NS+1002, BASE_NS+2002))
        self.assertEqual(result.evaluated_count, 8)
        self.assertFalse(run(rows[:2]).candidates)
        self.assertFalse(run(rows[2:3]).candidates)

    def test_sources_ports_and_summary(self):
        rows = [packet(1), replace(packet(2, port=80), source=Endpoint("192.0.2.9", 5000),
                                  tcp_flags=0x12), replace(packet(3), tcp_flags=None, packet_bytes=None)]
        c, = run(rows).candidates
        self.assertEqual((c.rule_id, c.rule_version, c.detection_type), ("N04", "1", "dos_like"))
        self.assertEqual((c.source, c.destination, c.protocol), (None, Endpoint("198.51.100.2"), "TCP"))
        self.assertEqual((c.status, c.severity), ("NEEDS_REVIEW", None))
        self.assertEqual((c.threshold.metric, c.threshold.unit, c.threshold.value, c.threshold.window_ns),
                         ("observed_packet_count", "packets", 3, 1000))
        self.assertTrue(c.limitations)

    def test_protocol_isolation(self):
        rows = [packet(1), packet(2), udp(packet(3)), udp(packet(4))]
        self.assertFalse(run(rows).candidates)
        result = evaluate(rows, min_packets=2, window_ns=1)
        self.assertEqual([c.protocol for c in result.candidates], ["TCP", "UDP"])

    def test_capture_isolation(self):
        a = [packet(i) for i in (1, 2, 3)]
        b = [packet(i, label="B") for i in (1, 2, 3)]
        self.assertFalse(run(a[:2]+b[:2]).candidates)
        findings = run(a+b).candidates
        self.assertEqual(len(findings), 2)
        for c in findings:
            self.assertEqual(c.evidence_refs, tuple(f"{c.capture_id}#packet={i}" for i in (1, 2, 3)))

