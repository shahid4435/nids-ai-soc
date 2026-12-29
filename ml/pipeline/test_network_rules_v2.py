"""Configuration version 2: the three TCP rules through NET-02 execution and NET-03 review."""
import unittest
from unittest.mock import patch

from scapy.all import IP, TCP, UDP

from ml.detection.network_rules import syn_flood
from ml.detection.network_rules.contracts import EvaluationResult
from . import network_review
from . import test_network_observations as fixtures
from .network_detection import execute, parse_config
from .schema import digest
from .test_network_detection import settings
from .test_network_observations import BASE, ETH, OTHER, V4

V2 = {"N03": "min_ports", "N04": "min_packets", "HOST_SWEEP": "min_hosts", "CONNECTION_RATE": "min_connections",
      "SYN_FLOOD": "min_requests", "STEALTH_SCAN": "min_ports", "LOGIN_PORT_BURST": "min_requests"}
NEW = ("SYN_FLOOD", "STEALTH_SCAN", "LOGIN_PORT_BURST")


def settings_v2(*enabled, window_ns=100, minimum=3):
    rules = {}
    for name, parameter in V2.items():
        rule = rules[name] = dict(rule_version="1", enabled=name in enabled)
        if rule["enabled"]:
            rule.update(window_ns=window_ns, **{parameter: minimum})
    return dict(schema_version="network-detection-config-v2", experimental=True, rules=rules)


def tcp(flags, dport, *, src=V4.src, dst=V4.dst, sport=40000):
    return ETH / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


class VersionTwoTests(unittest.TestCase):
    setUp = fixtures.ObservationTests.setUp
    retain = fixtures.ObservationTests.retain

    def review(self, frames, *enabled, **kwargs):
        bundle = self.retain(frames)
        config = settings_v2(*enabled, **kwargs)
        record = network_review.publish(**self.context, bundle=bundle, config=config)
        self.assertEqual(network_review.load(**self.context, bundle=bundle, config=config), record)
        self.assertEqual(record["config_id"], digest(config))
        return record

    def test_version_one_is_unchanged_and_version_two_is_closed(self):
        old = parse_config(settings("N03"))
        self.assertEqual((old.schema_version, tuple(old.rules)),
                         ("network-detection-config-v1", ("N03", "N04", "HOST_SWEEP", "CONNECTION_RATE")))
        new = parse_config(settings_v2(*NEW))
        self.assertEqual((new.schema_version, tuple(new.rules)), ("network-detection-config-v2", tuple(V2)))
        self.assertEqual({name: (t.metric, t.unit, t.value, t.window_ns) for name, t in new.rules.items() if t}, {
            "SYN_FLOOD": ("connection_request_count", "packets", 3, 100),
            "STEALTH_SCAN": ("distinct_probed_ports", "ports", 3, 100),
            "LOGIN_PORT_BURST": ("login_port_request_count", "packets", 3, 100)})
        mixed = settings("N03")
        mixed["rules"]["SYN_FLOOD"] = dict(rule_version="1", enabled=False)
        missing = settings_v2()
        del missing["rules"]["SYN_FLOOD"]
        unknown = dict(settings_v2(), schema_version="network-detection-config-v3")
        too_many_ports = settings_v2("STEALTH_SCAN", minimum=65537)
        for bad in (mixed, missing, unknown, too_many_ports):
            with self.assertRaises(ValueError):
                parse_config(bad)
        self.assertEqual(parse_config(settings_v2("STEALTH_SCAN", minimum=65536)).rules["STEALTH_SCAN"].value, 65536)

    def test_each_new_rule_is_found_replayed_and_reviewed(self):
        cases = {
            "SYN_FLOOD": ([tcp("S", 80 + n, src=f"203.0.113.{n + 1}") for n in range(3)], (None, V4.dst)),
            "STEALTH_SCAN": ([tcp(flags, 21 + n) for n, flags in enumerate(("", "F", "FPU"))], (V4.src, V4.dst)),
            "LOGIN_PORT_BURST": ([tcp("S", port, sport=40000 + n) for n, port in enumerate((22, 23, 3389))], (V4.src, V4.dst)),
        }
        for run, (name, (frames, (source, destination))) in zip(("c" * 32, "d" * 32, "e" * 32), cases.items()):
            with self.subTest(rule=name):
                self.context = dict(workspace=self.workspace, run_id=run)
                bundle = self.retain(frames, run=run)
                config = settings_v2(name)
                record = network_review.publish(**self.context, bundle=bundle, config=config)
                self.assertEqual(network_review.load(**self.context, bundle=bundle, config=config), record)
                outcome = record["outcomes"][name]
                finding, = outcome["candidates"]
                self.assertEqual((outcome["status"], outcome["evaluated_count"], outcome["excluded_count"]),
                                 ("evaluated", 3, 0))
                self.assertEqual(finding["source"], source and dict(ip=source, port=None))
                self.assertEqual(finding["destination"], dict(ip=destination, port=None))
                self.assertEqual(finding["evidence_refs"], [f"{record['capture_id']}#packet={n}" for n in (1, 2, 3)])
                self.assertEqual((finding["observed_value"], finding["status"], finding["severity"], finding["protocol"]),
                                 (3, "NEEDS_REVIEW", None, "TCP"))
                self.assertEqual(finding["window_end_ns"], BASE + 2)
                self.assertTrue(finding["explanation"].startswith("Observed 3 "))
                self.assertEqual(set(record["outcomes"]), set(V2))
                self.assertEqual({record["outcomes"][other]["status"] for other in V2 if other != name}, {"disabled"})

    def test_ordinary_connection_and_other_traffic_report_nothing(self):
        handshake = [tcp("S", 443), tcp("SA", 40000, src=V4.dst, dst=V4.src, sport=443), tcp("A", 443),
                     tcp("PA", 443), tcp("FA", 443), tcp("FA", 40000, src=V4.dst, dst=V4.src, sport=443), tcp("A", 443)]
        record = self.review(handshake, *NEW, minimum=2)
        self.assertEqual({name: len(record["outcomes"][name]["candidates"]) for name in NEW}, dict.fromkeys(NEW, 0))
        self.assertEqual({name: record["outcomes"][name]["status"] for name in NEW},
                         {"SYN_FLOOD": "partial", "STEALTH_SCAN": "insufficient_evidence",
                          "LOGIN_PORT_BURST": "insufficient_evidence"})

    def test_capture_without_tcp_is_reported_as_insufficient_evidence(self):
        self.context = dict(workspace=self.workspace, run_id=OTHER)
        bundle = self.retain([ETH / V4 / UDP(dport=port) for port in (53, 54, 55)], run=OTHER)
        config = settings_v2(*NEW)
        record = network_review.publish(**self.context, bundle=bundle, config=config)
        for name in NEW:
            self.assertEqual((record["outcomes"][name]["status"], record["outcomes"][name]["evaluated_count"],
                              record["outcomes"][name]["excluded_count"], record["outcomes"][name]["candidates"]),
                             ("insufficient_evidence", 0, 3, []))

    def test_evaluator_that_disagrees_with_the_replay_is_refused(self):
        bundle = self.retain([tcp("S", 80 + n, src=f"203.0.113.{n + 1}") for n in range(3)])
        config = settings_v2("SYN_FLOOD")
        silent = lambda rows, **kwargs: EvaluationResult("evaluated", (), 3, 0)
        with patch.object(syn_flood, "evaluate", silent), self.assertRaisesRegex(ValueError, "SYN_FLOOD"):
            network_review.publish(**self.context, bundle=bundle, config=config)
        real = syn_flood.evaluate

        def shifted(rows, **kwargs):
            return real(rows[1:], **dict(kwargs, min_requests=2))
        with patch.object(syn_flood, "evaluate", shifted):
            run = execute(**self.context, bundle=bundle, config=config)
        self.assertEqual(run.outcomes["SYN_FLOOD"].status, "failed")
        self.assertFalse((self.workspace / fixtures.RUN / "network-review-v1.json").exists())


if __name__ == "__main__":
    unittest.main()
