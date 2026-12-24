import unittest
from copy import deepcopy
from dataclasses import replace

from ..contracts import Endpoint
from ..host_sweep import evaluate
from .fixtures import BASE_NS, capture, connection_start, evidence, flow
from .host_cases import host, scenarios


def run(rows):
    return evaluate(rows, min_hosts=3, window_ns=1000)


def sample(label="A"):
    return [host(i, f"198.51.100.{i}", label=label) for i in (1, 2, 3)]


def udp(row):
    return replace(row, protocol="UDP", tcp_flags=None)


class HostSweepTests(unittest.TestCase):
    def test_scenarios(self):
        cases = list(scenarios())
        self.assertEqual([c[0] for c in cases], [f"HS-{i:03}" for i in range(1, 11)])
        for name, description, rows, expected in cases:
            with self.subTest(case=name, description=description):
                result = run(rows)
                self.assertEqual(result.status, "evaluated")
                self.assertEqual(len(result.candidates), int(bool(expected)))
                if expected:
                    self.assertEqual(result.candidates[0].evidence_refs, expected)
                    self.assertEqual(result.candidates[0].observed_value, 3)

    def test_summary(self):
        c, = run(sample()).candidates
        self.assertEqual((c.rule_id, c.rule_version, c.detection_type), ("HOST_SWEEP", "1", "host_sweep"))
        self.assertEqual((c.source, c.destination, c.protocol), (Endpoint("192.0.2.1"), None, "TCP"))
        self.assertEqual((c.status, c.severity, c.capture_id), ("NEEDS_REVIEW", None, capture()))
        self.assertEqual((c.window_start_ns, c.window_end_ns), (BASE_NS-1000, BASE_NS))
        self.assertEqual((c.threshold.metric, c.threshold.unit, c.threshold.value, c.threshold.window_ns),
                         ("distinct_destination_hosts", "hosts", 3, 1000))

    def test_configuration(self):
        for bad in (None, True, False, "1", 1.5, 0, -1):
            for n, w in ((bad, 1), (1, bad)):
                self.assertEqual(evaluate([], min_hosts=n, window_ns=w).status, "invalid_configuration")
        self.assertEqual(evaluate(sample(), min_hosts=2, window_ns=1).candidates[0].observed_value, 2)

    def test_empty_and_malformed(self):
        self.assertEqual(run([]).status, "evaluated")
        for bad in (None, [None], [{}]):
            self.assertEqual(run(bad).status, "invalid_input")
        for fields in (dict(evidence_refs=()), dict(source=None), dict(timestamp_ns=1.5)):
            with self.assertRaises(ValueError):
                replace(sample()[0], **fields)

    def test_missing_and_invalid_references(self):
        a, b, c = sample()
        missing = replace(a, evidence_refs=("synthetic:context",))
        self.assertEqual(run([missing]).status, "insufficient_evidence")
        for refs in ((evidence("B", 1),), (capture()+"#packet=0",), (evidence("A", 1), evidence("A", 2))):
            self.assertEqual(run([replace(a, evidence_refs=refs)]).status, "invalid_input")
        result = run([missing, b, c, flow()])
        self.assertEqual((result.status, result.excluded_count, result.evaluated_count),
                         ("evaluated", 2, 2))
        self.assertFalse(result.candidates)

    def test_aliases_and_context(self):
        rows = [replace(r, evidence_refs=r.evidence_refs+("synthetic:shared",)) for r in sample()]
        a = rows[0]
        alias = replace(a, observation_id="z")
        result = run(rows+[a, alias])
        self.assertEqual((result.evaluated_count, result.excluded_count), (3, 2))
        self.assertEqual(result.candidates[0].evidence_refs,
                         (evidence("A", 1), "synthetic:shared", evidence("A", 2), evidence("A", 3)))
        partial = replace(a, observation_id="first", tcp_flags=None)
        self.assertEqual(run([partial]+rows).candidates, result.candidates)

    def test_conflicts_after_crossing(self):
        rows = sample()
        self.assertEqual(run(rows+[replace(rows[0], packet_bytes=99)]).status, "invalid_input")
        for fields in (dict(tcp_flags=16), dict(timestamp_ns=BASE_NS+10),
                       dict(destination=Endpoint("198.51.100.9", 443))):
            result = run(rows+[replace(rows[0], observation_id="z", **fields)])
            self.assertEqual((result.status, result.candidates), ("invalid_input", ()))

    def test_refresh_expiration_and_first_crossing(self):
        rows = [host(i, f"198.51.100.{n}", offset_ns=t) for i, (n, t) in
                enumerate(((1, 0), (2, 1), (1, 2), (3, 1001)), 1)]
        result = run(rows[::-1])
        self.assertEqual(result.candidates[0].evidence_refs,
                         tuple(evidence("A", i) for i in (2, 3, 4)))
        self.assertFalse(run(rows[:3]+[replace(rows[3], timestamp_ns=BASE_NS+1002)]).candidates)
        later = [host(i, f"198.51.100.{i}", offset_ns=3000) for i in (5, 6, 7)]
        self.assertEqual(run(rows+later).candidates, result.candidates)

    def test_ports_and_source_isolation(self):
        rows = [host(i, "198.51.100.1", port=i) for i in (1, 2, 3)]
        self.assertFalse(run(rows).candidates)
        a, b, c = sample()
        self.assertTrue(run([a, b, replace(c, source=Endpoint(a.source.ip, 1234))]).candidates)
        self.assertFalse(run([a, b, replace(c, source=Endpoint("192.0.2.9", 1234))]).candidates)

    def test_tcp_and_udp(self):
        a, b, c = sample()
        self.assertFalse(run([a, b, udp(c)]).candidates)
        for flags in (None, 0, 0x10, 0x12, 0x14, 0x06, 0x03):
            self.assertEqual(run([replace(a, tcp_flags=flags)]).status, "insufficient_evidence")
        self.assertTrue(run([a, b, replace(c, tcp_flags=0xc2)]).candidates)
        finding, = run([udp(r) for r in sample()]).candidates
        self.assertEqual(finding.protocol, "UDP")
        self.assertIn("initiation", finding.limitations[0])

    def test_unsupported(self):
        for r in (flow(), connection_start(1), replace(sample()[0], protocol="ICMP", tcp_flags=None)):
            self.assertEqual(run([r]).status, "unsupported")

    def test_capture_isolation(self):
        a, b = sample(), sample("B")
        self.assertFalse(run(a[:2]+b[2:]).candidates)
        findings = run(a+b).candidates
        self.assertEqual(len(findings), 2)
        for c in findings:
            self.assertEqual(c.evidence_refs, tuple(f"{c.capture_id}#packet={i}" for i in (1, 2, 3)))

    def test_unicast(self):
        for prefix in ("10.0.0.", "192.168.0.", "172.16.0.", "198.51.100."):
            self.assertTrue(run([host(i, prefix+str(i)) for i in (1, 2, 3)]).candidates)
        rows = [replace(host(i, f"2001:db8::{i}"), source=Endpoint("2001:db8::9", 1234))
                for i in (1, 2, 3)]
        self.assertEqual(run(rows).candidates[0].source, Endpoint("2001:db8::9"))
        rows[2] = replace(rows[2], destination=Endpoint("2001:0db8::1", 80))
        self.assertFalse(run(rows).candidates)
        self.assertFalse(run(sample()[:2]+[host(3, "::ffff:198.51.100.1")]).candidates)

    def test_non_unicast(self):
        for ip in ("224.0.0.1", "239.1.1.1", "255.255.255.255", "240.0.0.1",
                   "0.0.0.0", "0.1.2.3", "::", "ff02::1", "::ffff:255.255.255.255"):
            with self.subTest(ip=ip):
                result = run([udp(host(1, ip))])
                self.assertEqual((result.status, result.excluded_count), ("insufficient_evidence", 1))

    def test_order_immutability_and_reset(self):
        rows = sample()[::-1]
        original = deepcopy(rows)
        result = run(rows)
        self.assertEqual(result, run(rows))
        self.assertEqual(result, run(sample()))
        self.assertEqual(result.candidates[0].evidence_refs, tuple(evidence("A", i) for i in (1, 2, 3)))
        self.assertEqual(rows, original)
        self.assertFalse(run(rows[:2]).candidates)
        self.assertFalse(run(rows[2:]).candidates)

