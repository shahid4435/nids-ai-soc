"""Cross-rule checks on synthetic, in-memory observations only."""
from copy import deepcopy
from dataclasses import replace
import unittest

from .. import connection_rate, dos_like, host_sweep, port_scan
from . import connection_cases, dos_cases, host_cases, port_cases
from .fixtures import capture, connection_start, evidence, flow, packet, require_synthetic


PACKET_RULES = ((port_scan, "min_ports"), (dos_like, "min_packets"),
                (host_sweep, "min_hosts"))
RULES = PACKET_RULES + ((connection_rate, "min_connections"),)


def assess(rule, parameter, rows, minimum=1):
    require_synthetic(rows)
    return rule.evaluate(rows, **{parameter: minimum}, window_ns=1000)


class PolicyTests(unittest.TestCase):
    def test_overlap(self):
        # One destination with three ports, two other hosts, and three starts.
        rows = [packet(i, port=80+i) for i in (1, 2, 3)]
        rows.extend(host_cases.host(i, f"198.51.100.{i}") for i in (4, 5))
        rows.extend(connection_start(i) for i in (1, 2, 3))
        original = deepcopy(rows)
        expected = {"N03": (1, 2, 3), "N04": (1, 2, 3),
                    "HOST_SWEEP": (3, 4, 5), "CONNECTION_RATE": (1, 2, 3)}
        results = {}
        for rule, parameter in RULES:
            result = assess(rule, parameter, rows, 3)
            candidate, = result.candidates
            self.assertTrue(result.excluded_count and result.limitations)
            self.assertEqual(candidate.status, "NEEDS_REVIEW")
            self.assertIsNone(candidate.severity)
            self.assertEqual(candidate.capture_id, capture())
            self.assertEqual(candidate.evidence_refs,
                             tuple(evidence("A", i) for i in expected[candidate.rule_id]))
            results[candidate.rule_id] = result
        self.assertEqual(set(results), set(expected))
        for rule, parameter in reversed(RULES):
            self.assertFalse(assess(rule, parameter, [], 3).candidates)
            result = assess(rule, parameter, rows[::-1], 3)
            self.assertEqual(result, results[result.candidates[0].rule_id])
        self.assertEqual(rows, original)

    def test_packet_provenance(self):
        row = packet(1)
        for rule, parameter in PACKET_RULES:
            with self.subTest(rule=rule.__name__):
                context = replace(row, evidence_refs=("synthetic:context",))
                self.assertEqual(assess(rule, parameter, [context]).status, "insufficient_evidence")
                for refs in ((capture()+"#packet=01",), (capture()+"#packet=0",),
                             (evidence("A", 1), evidence("A", 2)),
                             (capture("B"), evidence("A", 1)), (evidence("B", 1),)):
                    result = assess(rule, parameter, [replace(row, evidence_refs=refs)])
                    self.assertEqual(result.status, "invalid_input")

    def test_packet_aliases(self):
        row = packet(1)
        partial = replace(row, observation_id="a", tcp_flags=None, packet_bytes=None)
        for rule, parameter in PACKET_RULES:
            with self.subTest(rule=rule.__name__):
                result = assess(rule, parameter, [partial, row, row])
                self.assertEqual((result.evaluated_count, result.excluded_count), (1, 2))
                self.assertEqual(len(result.candidates), 1)
                for changes in (dict(packet_bytes=99), dict(tcp_flags=16)):
                    conflict = replace(row, observation_id="z", **changes)
                    result = assess(rule, parameter, [partial, row, conflict])
                    self.assertEqual((result.status, result.candidates), ("invalid_input", ()))

    def test_mapped_endpoints(self):
        for rule, parameter in RULES:
            with self.subTest(rule=rule.__name__):
                a, b = (connection_start(1), connection_start(2)) if rule is connection_rate else (
                    packet(1), packet(2, port=80))
                if rule is host_sweep:
                    b = host_cases.host(2, "198.51.100.9")
                alias = replace(b, observation_id="z",
                                source=replace(b.source, ip="::ffff:"+b.source.ip),
                                destination=replace(b.destination, ip="::ffff:"+b.destination.ip))
                original = assess(rule, parameter, [a, b], 2)
                self.assertEqual(len(original.candidates), 1)
                self.assertEqual(assess(rule, parameter, [a, alias], 2), original)
                self.assertEqual(assess(rule, parameter, [a, alias, b], 2).candidates,
                                 original.candidates)

    def test_statuses(self):
        for rule, parameter in RULES:
            row = connection_start(1) if rule is connection_rate else packet(1)
            for rows, expected in (([], "evaluated"), ([row], "evaluated"),
                                   ([replace(row, observation_type="other")] if rule is connection_rate
                                    else [connection_start(1)], "unsupported")):
                result = assess(rule, parameter, rows, 2)
                self.assertEqual((result.status, result.candidates), (expected, ()))
            self.assertEqual(rule.evaluate([None], **{parameter: 1}, window_ns=1).status,
                             "invalid_input")
        for rule, parameter in PACKET_RULES:
            expected = "insufficient_evidence" if rule is dos_like else "unsupported"
            self.assertEqual(assess(rule, parameter, [flow()]).status, expected)
            expected = "evaluated" if rule is dos_like else "insufficient_evidence"
            self.assertEqual(assess(rule, parameter, [replace(packet(1), tcp_flags=16)], 2).status,
                             expected)

    def test_protocol_and_granularity_matrix(self):
        cases = (
            (replace(packet(1), protocol="UDP", tcp_flags=None),
             ("evaluated", "evaluated", "evaluated", "unsupported")),
            (replace(flow(), protocol="UDP"),
             ("unsupported", "insufficient_evidence", "unsupported", "unsupported")),
            (connection_start(1), ("unsupported", "unsupported", "unsupported", "evaluated")),
            (replace(packet(1), evidence_refs=("synthetic:context",)),
             ("insufficient_evidence",) * 4),
        )
        for row, expected in cases:
            results = tuple(assess(rule, param, [row], 2).status for rule, param in RULES)
            self.assertEqual(results, expected)

    def test_timestamp_contract(self):
        row = packet(1)
        for field in ("timestamp_ns", "capture_id", "evidence_refs"):
            fields = vars(row).copy()
            del fields[field]
            with self.assertRaises(TypeError):
                type(row)(**fields)
        with self.assertRaises(TypeError):
            replace(row, timestamp_seconds=1)
        with self.assertRaises(ValueError):
            replace(packet(1), timestamp_ns=None)

    def test_fixture_guard(self):
        for case in port_cases.scenarios():
            require_synthetic(case.observations)
        for cases in (dos_cases, host_cases, connection_cases):
            for case in cases.scenarios():
                require_synthetic(case[2])
        for change in (dict(capture_id="capture:sha256:unlabelled"),
                       dict(evidence_refs=("event:unlabelled",))):
            with self.assertRaises(ValueError):
                require_synthetic([replace(packet(1), **change)])
