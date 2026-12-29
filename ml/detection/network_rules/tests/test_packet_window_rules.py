"""SYN_FLOOD, STEALTH_SCAN and LOGIN_PORT_BURST on synthetic observations only."""
import unittest
from dataclasses import replace

from .. import login_port_burst, packet_window, stealth_scan, syn_flood
from ..contracts import Endpoint
from .fixtures import SOURCE, TARGET, capture, connection_start, evidence, flow, packet

SYN, SYN_ACK, ACK, RST, FIN_ACK, PSH_ACK = 0x02, 0x12, 0x10, 0x04, 0x11, 0x18
NULL, FIN, XMAS = 0x00, 0x01, 0x29
RULES = (
    (syn_flood.evaluate, "min_requests", "SYN_FLOOD", "syn_flood"),
    (stealth_scan.evaluate, "min_ports", "STEALTH_SCAN", "stealth_scan"),
    (login_port_burst.evaluate, "min_requests", "LOGIN_PORT_BURST", "login_port_burst"),
)


def row(ordinal, *, flags=SYN, port=443, source=SOURCE.ip, target=TARGET.ip, offset=None, label="A"):
    base = packet(ordinal, label=label, offset_ns=ordinal if offset is None else offset, port=port)
    return replace(base, tcp_flags=flags, source=Endpoint(source, 41000 + ordinal),
                   destination=Endpoint(target, port))


def refs(*ordinals, label="A"):
    return tuple(evidence(label, n) for n in ordinals)


class SharedBehaviour(unittest.TestCase):
    def test_every_observation_is_either_evaluated_or_excluded(self):
        udp = replace(row(9), protocol="UDP", tcp_flags=None)
        unflagged = replace(row(8), tcp_flags=None)
        duplicate = replace(row(1, flags=XMAS, port=22), observation_id="packet:copy")
        rows = [row(1, flags=XMAS, port=22), duplicate, row(2, flags=SYN_ACK), row(3, port=22), udp, unflagged, flow()]
        for evaluate, parameter, *_ in RULES:
            with self.subTest(rule=evaluate.__module__):
                result = evaluate(rows, window_ns=1000, **{parameter: 2})
                self.assertEqual(result.status, "evaluated")
                self.assertEqual(result.evaluated_count + result.excluded_count, len(rows))
                self.assertEqual(result.evaluated_count, 1)
                self.assertEqual(result.candidates, ())
                self.assertIn("TCP packets without flags were excluded.", result.limitations)

    def test_invalid_configuration_and_input(self):
        for evaluate, parameter, *_ in RULES:
            for bad in (None, True, False, "3", 0, -1, 1.0):
                for minimum, window in ((bad, 1), (1, bad)):
                    self.assertEqual(evaluate([], window_ns=window, **{parameter: minimum}).status,
                                     "invalid_configuration")
            self.assertEqual(evaluate([], window_ns=1, **{parameter: 1}).status, "evaluated")
            for rows in (None, [None], [{}]):
                self.assertEqual(evaluate(rows, window_ns=1, **{parameter: 1}).status, "invalid_input")
            contradiction = [row(1), replace(row(1), observation_id="packet:other", timestamp_ns=1)]
            self.assertEqual(evaluate(contradiction, window_ns=1, **{parameter: 1}).status, "invalid_input")
        self.assertEqual(stealth_scan.evaluate([], min_ports=65537, window_ns=1).status, "invalid_configuration")
        self.assertEqual(stealth_scan.evaluate([], min_ports=65536, window_ns=1).status, "evaluated")

    def test_no_packet_evidence_is_not_an_evaluation(self):
        for evaluate, parameter, *_ in RULES:
            self.assertEqual(evaluate([flow()], window_ns=1000, **{parameter: 1}).status, "unsupported")
            self.assertEqual(evaluate([connection_start(1)], window_ns=1000, **{parameter: 1}).status, "unsupported")
            only_other = [row(1, flags=PSH_ACK), replace(row(2), protocol="UDP", tcp_flags=None)]
            result = evaluate(only_other, window_ns=1000, **{parameter: 1})
            self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                             ("insufficient_evidence", 0, 2))

    def test_candidates_carry_the_review_contract(self):
        cases = ([row(n, target="198.51.100.9") for n in (1, 2, 3)],
                 [row(n, flags=NULL, port=n) for n in (1, 2, 3)],
                 [row(n, port=22) for n in (1, 2, 3)])
        for (evaluate, parameter, rule_id, kind), rows in zip(RULES, cases):
            with self.subTest(rule=rule_id):
                finding, = evaluate(rows, window_ns=1000, **{parameter: 3}).candidates
                self.assertEqual((finding.rule_id, finding.rule_version, finding.detection_type), (rule_id, "1", kind))
                self.assertEqual((finding.status, finding.severity, finding.protocol), ("NEEDS_REVIEW", None, "TCP"))
                self.assertEqual(finding.capture_id, capture())
                self.assertEqual(finding.evidence_refs, refs(1, 2, 3))
                self.assertEqual((finding.observed_value, finding.threshold.value, finding.threshold.window_ns), (3, 3, 1000))
                self.assertEqual(finding.window_end_ns - finding.window_start_ns, 1000)
                self.assertEqual(finding.window_end_ns, rows[-1].timestamp_ns)
                self.assertEqual(len(finding.limitations), 2)

    def test_window_is_inclusive_and_captures_are_isolated(self):
        for evaluate, parameter, *_ in RULES:
            make = lambda n, offset, label="A": row(n, flags=FIN if evaluate is stealth_scan.evaluate else SYN,
                                                    port=n if evaluate is stealth_scan.evaluate else 22,
                                                    offset=offset, label=label)
            inside = [make(1, 0), make(2, 500), make(3, 1000)]
            outside = [make(1, 0), make(2, 500), make(3, 1001)]
            split = [make(1, 0), make(2, 1, "B"), make(3, 2)]
            self.assertEqual(len(evaluate(inside, window_ns=1000, **{parameter: 3}).candidates), 1)
            self.assertEqual(evaluate(outside, window_ns=1000, **{parameter: 3}).candidates, ())
            self.assertEqual(evaluate(split, window_ns=1000, **{parameter: 3}).candidates, ())

    def test_only_the_first_crossing_per_group_is_reported(self):
        rows = [row(n, port=22) for n in range(1, 8)]
        for evaluate, parameter in ((syn_flood.evaluate, "min_requests"), (login_port_burst.evaluate, "min_requests")):
            result = evaluate(rows, window_ns=1000, **{parameter: 3})
            self.assertEqual([c.evidence_refs for c in result.candidates], [refs(1, 2, 3)])
            self.assertEqual(result.evaluated_count, 7)


class SynFloodTests(unittest.TestCase):
    def run_rule(self, rows):
        return syn_flood.evaluate(rows, min_requests=3, window_ns=1000)

    def test_requests_from_many_sources_are_grouped_by_destination(self):
        rows = [row(n, source=f"203.0.113.{n}", port=80 + n) for n in (1, 2, 3)]
        finding, = self.run_rule(rows).candidates
        self.assertEqual((finding.source, finding.destination), (None, Endpoint(TARGET.ip)))

    def test_two_destinations_are_counted_apart(self):
        rows = [row(n, target="198.51.100.2" if n % 2 else "198.51.100.3") for n in range(1, 5)]
        self.assertEqual(self.run_rule(rows).candidates, ())
        rows += [row(5), row(6, target="198.51.100.3")]
        self.assertEqual({c.destination.ip for c in self.run_rule(rows).candidates}, {"198.51.100.2", "198.51.100.3"})

    def test_only_connection_requests_count(self):
        for flags in (SYN_ACK, ACK, RST, FIN_ACK, PSH_ACK, NULL, 0x03, 0x06):
            result = self.run_rule([row(n, flags=flags) for n in (1, 2, 3)])
            self.assertEqual((result.status, result.candidates), ("insufficient_evidence", ()), hex(flags))
        # SYN with ECN bits is still a connection request.
        self.assertEqual(len(self.run_rule([row(n, flags=0xc2) for n in (1, 2, 3)]).candidates), 1)

    def test_a_repeated_packet_is_counted_once(self):
        rows = [row(1), replace(row(1), observation_id="packet:copy"), row(2)]
        result = self.run_rule(rows)
        self.assertEqual((result.candidates, result.evaluated_count, result.excluded_count), ((), 2, 1))


class StealthScanTests(unittest.TestCase):
    def run_rule(self, rows):
        return stealth_scan.evaluate(rows, min_ports=3, window_ns=1000)

    def test_null_fin_and_xmas_probes_to_distinct_ports(self):
        rows = [row(1, flags=NULL, port=21), row(2, flags=FIN, port=22), row(3, flags=XMAS, port=23)]
        finding, = self.run_rule(rows).candidates
        self.assertEqual((finding.source, finding.destination), (Endpoint(SOURCE.ip), Endpoint(TARGET.ip)))
        # ECN bits do not hide a probe.
        self.assertEqual(len(self.run_rule([row(n, flags=0x1c0 | FIN, port=n) for n in (1, 2, 3)]).candidates), 1)

    def test_one_port_probed_repeatedly_is_one_port(self):
        result = self.run_rule([row(n, flags=XMAS, port=80) for n in range(1, 6)])
        self.assertEqual((result.status, result.candidates, result.evaluated_count), ("evaluated", (), 5))

    def test_a_refreshed_port_is_represented_by_its_latest_packet(self):
        rows = [row(1, flags=FIN, port=1), row(2, flags=FIN, port=2), row(3, flags=FIN, port=1), row(4, flags=FIN, port=3)]
        finding, = self.run_rule(rows).candidates
        self.assertEqual(finding.evidence_refs, refs(2, 3, 4))

    def test_ordinary_flags_and_other_pairs_do_not_qualify(self):
        for flags in (SYN, SYN_ACK, ACK, RST, FIN_ACK, PSH_ACK, 0x09, 0x21):
            result = self.run_rule([row(n, flags=flags, port=n) for n in (1, 2, 3)])
            self.assertEqual((result.status, result.candidates), ("insufficient_evidence", ()), hex(flags))
        spread = [row(n, flags=NULL, port=n, source=f"192.0.2.{n}") for n in (1, 2, 3)]
        self.assertEqual(self.run_rule(spread).candidates, ())
        self.assertEqual(stealth_scan.PROBES, (0x00, 0x01, 0x29))
        self.assertEqual(stealth_scan.FLAGS, 0x3f)


class LoginPortBurstTests(unittest.TestCase):
    def run_rule(self, rows):
        return login_port_burst.evaluate(rows, min_requests=3, window_ns=1000)

    def test_requests_to_ssh_telnet_and_remote_desktop_count_together(self):
        finding, = self.run_rule([row(1, port=22), row(2, port=23), row(3, port=3389)]).candidates
        self.assertEqual((finding.source, finding.destination), (Endpoint(SOURCE.ip), Endpoint(TARGET.ip)))
        self.assertEqual(login_port_burst.PORTS, (22, 23, 3389))

    def test_other_ports_other_flags_and_other_pairs_do_not_count(self):
        self.assertEqual(self.run_rule([row(n, port=443) for n in (1, 2, 3)]).status, "insufficient_evidence")
        self.assertEqual(self.run_rule([row(n, port=22, flags=SYN_ACK) for n in (1, 2, 3)]).status, "insufficient_evidence")
        mixed = [row(1, port=22), row(2, port=22), row(3, port=2222), row(4, port=22, source="192.0.2.77"),
                 row(5, port=22, target="198.51.100.77")]
        result = self.run_rule(mixed)
        self.assertEqual((result.candidates, result.evaluated_count, result.excluded_count), ((), 4, 1))

    def test_helper_names_the_connection_request(self):
        self.assertTrue(packet_window.connection_request(row(1)))
        self.assertFalse(packet_window.connection_request(row(1, flags=SYN_ACK)))


if __name__ == "__main__":
    unittest.main()
