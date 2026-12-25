import unittest
from copy import deepcopy
from dataclasses import replace

from ..contracts import Endpoint
from ..port_scan import evaluate
from .fixtures import BASE_NS, capture, evidence, flow, packet
from .port_cases import scenarios


def run(rows):
    return evaluate(rows, min_ports=3, window_ns=1000)


def sample(label="A"):
    return [packet(i, label=label, port=i, offset_ns=i) for i in (1, 2, 3)]


def udp(row):
    return replace(row, protocol="UDP", tcp_flags=None)


class PortTests(unittest.TestCase):
    def test_scenarios(self):
        cases = list(scenarios())
        self.assertEqual([c.fixture_id for c in cases], [f"PS-{i:03}" for i in range(1, 11)])
        for case in cases:
            with self.subTest(case=case.fixture_id):
                result = evaluate(case.observations, min_ports=case.distinct_port_threshold,
                                  window_ns=case.window_ns)
                self.assertEqual(result.status, "evaluated")
                self.assertEqual(len(result.candidates), case.expected_count)
                if case.expected_count:
                    finding, = result.candidates
                    self.assertEqual(finding.observed_value, 3)
                    self.assertEqual(finding.evidence_refs, case.expected_refs)

    def test_summary(self):
        c, = run(sample()).candidates
        self.assertEqual((c.rule_id, c.rule_version, c.detection_type), ("N03", "1", "port_scan"))
        self.assertEqual((c.status, c.severity), ("NEEDS_REVIEW", None))
        self.assertEqual(c.source, Endpoint("192.0.2.1"))
        self.assertEqual(c.destination, Endpoint("198.51.100.2"))
        self.assertEqual((c.window_start_ns, c.window_end_ns), (BASE_NS-997, BASE_NS+3))
        self.assertEqual((c.threshold.metric, c.threshold.unit, c.threshold.value),
                         ("distinct_destination_ports", "ports", 3))
        self.assertEqual(c.threshold.window_ns, 1000)
        self.assertTrue(c.limitations)

    def test_configuration(self):
        for bad in (None, False, "1", 1.5, 0, -1):
            for p, w in ((bad, 1), (1, bad)):
                self.assertEqual(evaluate([], min_ports=p, window_ns=w).status,
                                 "invalid_configuration")
        self.assertEqual(evaluate([], min_ports=65537, window_ns=1).status,
                         "invalid_configuration")
        self.assertEqual(evaluate(sample(), min_ports=2, window_ns=1).candidates[0].observed_value, 2)

    def test_empty_and_malformed(self):
        self.assertEqual(run([]).status, "evaluated")
        for rows in (None, [{}], [None]):
            self.assertEqual(run(rows).status, "invalid_input")
        for field in (dict(evidence_refs=()), dict(destination=Endpoint("192.0.2.1")),
                      dict(timestamp_ns=0.1)):
            with self.assertRaises(ValueError):
                replace(packet(1), **field)

    def test_duplicates_and_conflicts(self):
        a, b, c = sample()
        alias = replace(a, observation_id="alias")
        result = run([a, a, alias, b])
        self.assertEqual((result.evaluated_count, result.excluded_count, result.candidates), (2, 2, ()))
        self.assertEqual(run([a, replace(a, timestamp_ns=0)]).status, "invalid_input")
        self.assertEqual(run([a, b, replace(c, evidence_refs=a.evidence_refs)]).status, "invalid_input")
        self.assertEqual(run([replace(a, evidence_refs=(evidence("B", 1),))]).status, "invalid_input")

    def test_shared_context(self):
        rows = [replace(r, evidence_refs=r.evidence_refs + ("synthetic:context",)) for r in sample()]
        c, = run(rows).candidates
        self.assertEqual(c.evidence_refs, (evidence("A", 1), "synthetic:context",
                                           evidence("A", 2), evidence("A", 3)))

    def test_order_and_reset(self):
        rows = sample()[::-1]
        original = deepcopy(rows)
        self.assertEqual(run(rows), run(sample()))
        self.assertEqual(run(rows), run(rows))
        self.assertEqual(rows, original)
        self.assertFalse(run(rows[:1]).candidates)
        self.assertFalse(run(rows[1:]).candidates)

    def test_equal_times(self):
        rows = [replace(r, timestamp_ns=BASE_NS) for r in sample()]
        self.assertEqual(run(rows[::-1]).candidates[0].evidence_refs,
                         tuple(evidence("A", i) for i in (1, 2, 3)))

    def test_expire_and_refresh(self):
        rows = [packet(i, port=p, offset_ns=t) for i, (p, t) in
                enumerate(((80, 0), (80, 1), (22, 500), (443, 1001)), 1)]
        self.assertEqual(run(rows).candidates[0].evidence_refs,
                         tuple(evidence("A", i) for i in (2, 3, 4)))
        self.assertFalse(run(rows[:3] + [replace(rows[3], timestamp_ns=BASE_NS+1002)]).candidates)

    def test_first_crossing_only(self):
        later = [packet(i, offset_ns=i+3000, port=i) for i in (4, 5, 6)]
        self.assertEqual(run(sample()+later).candidates, run(sample()).candidates)

    def test_capture_groups(self):
        a, b = sample(), sample("B")
        self.assertFalse(run(a[:2]+b[2:]).candidates)
        findings = run(a+b).candidates
        self.assertEqual({c.capture_id for c in findings}, {capture(), capture("B")})
        self.assertEqual(len(findings), 2)
        for c in findings:
            self.assertTrue(all(r.startswith(c.capture_id+"#") for r in c.evidence_refs))

    def test_endpoint_and_transport_groups(self):
        a, b, c = sample()
        for other in (replace(c, source=Endpoint("192.0.2.2", 41000)),
                      replace(c, destination=Endpoint("198.51.100.3", 3)), udp(c)):
            self.assertFalse(run([a, b, other]).candidates)
        both = sample()+[udp(packet(i, port=i)) for i in (4, 5, 6)]
        self.assertEqual({c.protocol for c in run(both).candidates}, {"UDP", "TCP"})

    def test_unsupported(self):
        for r in (flow(), replace(packet(1), protocol="ICMP", tcp_flags=None)):
            self.assertEqual(run([r]).status, "unsupported")
        self.assertEqual(run([flow()]+sample()).excluded_count, 1)

    def test_missing_flags_and_responses(self):
        for flags in (None, 0x12, 0x10, 0x14, 0x03, 0x06, 0):
            result = run([replace(r, tcp_flags=flags) for r in sample()])
            self.assertEqual(result.status, "insufficient_evidence")
            self.assertFalse(result.candidates)
        self.assertEqual(len(run([replace(r, tcp_flags=0xc2) for r in sample()]).candidates), 1)

