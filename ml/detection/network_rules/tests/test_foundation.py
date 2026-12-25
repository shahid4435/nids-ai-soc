import unittest
from copy import deepcopy
from dataclasses import FrozenInstanceError, asdict, replace

from ..contracts import Candidate, Endpoint, EvaluationResult, Threshold
from ..validation import prepare
from .fixtures import BASE_NS, capture, connection_start, evidence, flow, packet, port_cases


def packets(rows, **kwargs):
    return prepare(rows, observation_type="packet", **kwargs)


class FoundationTests(unittest.TestCase):
    def test_empty_and_invalid(self):
        self.assertEqual(packets([]), ({}, 0))
        self.assertEqual(EvaluationResult("evaluated").candidates, ())
        for bad in (None, {}, [None], [{}]):
            self.assertEqual(packets(bad).status, "invalid_input")

    def test_required_fields(self):
        for changes in (dict(capture_id=""), dict(observation_id=None),
                        dict(schema_version="other"), dict(evidence_refs=()),
                        dict(evidence_refs=(" ",)), dict(source=None),
                        dict(destination=Endpoint("192.0.2.1")), dict(protocol="tcp"),
                        dict(timestamp_ns=1.0), dict(timestamp_ns=True),
                        dict(timestamp_resolution_ns=0), dict(tcp_flags=512),
                        dict(protocol="UDP"), dict(packet_bytes=-1)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(packet(1), **changes)

    def test_endpoints(self):
        for ip, port in (("bad", 80), ("192.0.2.1", -1), ("192.0.2.1", 65536),
                         ("192.0.2.1", True)):
            with self.assertRaises(ValueError):
                Endpoint(ip, port)
        self.assertEqual(Endpoint("2001:db8::1", 65535).port, 65535)

    def test_missing_optional(self):
        row = replace(packet(1), packet_bytes=None, timestamp_resolution_ns=None, tcp_flags=None)
        self.assertEqual(packets([row]), ({capture(): (row,)}, 0))
        self.assertEqual(packets([row], required=("tcp_flags",)).status, "insufficient_evidence")
        zero = replace(row, tcp_flags=0)
        self.assertEqual(packets([zero], required=("tcp_flags",)), ({capture(): (zero,)}, 0))

    def test_duplicate_and_conflict(self):
        row = packet(1)
        self.assertEqual(packets([row, replace(row)]), ({capture(): (row,)}, 1))
        self.assertEqual(packets([row, packet(1, port=80)]).status, "invalid_input")

    def test_shared_evidence(self):
        row = packet(1)
        other = replace(row, observation_id="second")
        self.assertEqual(packets([row, other]), ({capture(): (row, other)}, 0))

    def test_order_precision_and_immutability(self):
        rows = [packet(3, offset_ns=1), packet(2), packet(1)]
        saved = deepcopy(rows)
        groups, excluded = packets(rows)
        self.assertEqual(excluded, 0)
        self.assertEqual(groups[capture()], (rows[2], rows[1], rows[0]))
        self.assertEqual(groups[capture()][2].timestamp_ns, 1700000000123456790)
        self.assertEqual(groups[capture()][2].timestamp_resolution_ns, 1)
        self.assertEqual(packets(rows[::-1]), (groups, 0))
        self.assertEqual(rows, saved)
        with self.assertRaises(FrozenInstanceError):
            rows[0].timestamp_ns = 0

    def test_capture_isolation_and_reset(self):
        a, b = packet(1), packet(1, label="B")
        self.assertEqual(packets([b, a]), ({capture(): (a,), capture("B"): (b,)}, 0))
        self.assertEqual(packets([]), ({}, 0))

    def test_unsupported_and_partial(self):
        unknown = replace(packet(2), observation_type="other", tcp_flags=None, packet_bytes=None)
        self.assertEqual(packets([unknown]).status, "unsupported")
        self.assertEqual(packets([unknown, packet(1)]), ({capture(): (packet(1),)}, 1))
        self.assertEqual(packets([packet(1)], protocols=("UDP",)).status, "unsupported")

    def test_flow_is_not_packet_or_start(self):
        row = flow()
        self.assertEqual(row.direction_basis, "first_observed")
        self.assertEqual(packets([row]).status, "unsupported")
        self.assertEqual(prepare([row], observation_type="connection_start").status, "unsupported")
        self.assertEqual(prepare([row], observation_type="flow"), ({capture(): (row,)}, 0))
        for changes in (dict(flow_end_ns=BASE_NS-1), dict(flow_start_ns=None),
                        dict(packet_count=0), dict(byte_count=-1)):
            with self.assertRaises(ValueError):
                replace(row, **changes)

    def test_connection_identity(self):
        start = connection_start(1)
        self.assertEqual(prepare([start], observation_type="connection_start"),
                         ({capture(): (start,)}, 0))
        for changes in (dict(direction_basis="first_observed"), dict(connection_id=None)):
            with self.assertRaises(ValueError):
                replace(start, **changes)

    def test_configuration(self):
        for value in (0, -1, True, 0.5, None):
            with self.assertRaises(ValueError):
                Threshold("count", "packets", value, 1)
            with self.assertRaises(ValueError):
                Threshold("count", "packets", 1, value)
        self.assertEqual(packets([], required=("unknown",)).status, "invalid_configuration")

    def test_fixture_integrity(self):
        cases = port_cases()
        self.assertEqual(cases, port_cases())
        self.assertEqual([c.expected_count for c in cases], [0, 1])
        self.assertEqual(cases[1].expected_refs, tuple(o.evidence_refs[0] for o in cases[1].observations))
        self.assertEqual([o.destination.port for o in cases[0].observations], [443]*3)
        self.assertEqual([o.destination.port for o in cases[1].observations], [443, 80, 8443])
        self.assertTrue(evidence("A", 1).startswith("synthetic:capture:sha256:"))
        self.assertNotIn("synthetic", asdict(packet(1)))
        with self.assertRaises(ValueError):
            evidence("A", 0)

    def test_candidate_and_result(self):
        c = Candidate("TEST", "1", "example", capture(), BASE_NS-10, BASE_NS,
                      1, Threshold("count", "packets", 1, 10), (evidence("A", 1),),
                      "One synthetic observation.")
        self.assertEqual(c.schema_version, "network-candidate-v1")
        self.assertEqual(c.status, "NEEDS_REVIEW")
        self.assertIsNone(c.severity)
        self.assertEqual(EvaluationResult("evaluated", (c,), 1).candidates, (c,))
        for changes in (dict(window_end_ns=0), dict(observed_value=0), dict(evidence_refs=())):
            with self.assertRaises(ValueError):
                replace(c, **changes)
        for status in ("unsupported", "invalid_input", "invalid_configuration",
                       "insufficient_evidence", "other"):
            with self.assertRaises(ValueError):
                EvaluationResult(status, (c,), 1)

