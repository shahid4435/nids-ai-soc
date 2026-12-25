"""NET-02 experimental thresholds and isolated, synthetic retained PCAPs only."""
from copy import deepcopy
from dataclasses import replace
import unittest
from unittest.mock import patch

from scapy.all import ICMP, IP, TCP, UDP

from ml.detection.network_rules import connection_rate, dos_like, host_sweep, port_scan
from ml.detection.network_rules.contracts import EvaluationResult
from . import network_observations, offline, test_network_observations as fixtures
from .network_detection import execute, parse_config
from .schema import digest
from .test_network_observations import BASE, ETH, OTHER, RUN, V4, V6


MINIMUM = {"N03": "min_ports", "N04": "min_packets", "HOST_SWEEP": "min_hosts",
           "CONNECTION_RATE": "min_connections"}


def settings(*enabled, window_ns=100, minimum=2):
    rules = {}
    for name, parameter in MINIMUM.items():
        rule = rules[name] = dict(rule_version="1", enabled=name in enabled)
        if rule["enabled"]:
            rule.update(window_ns=window_ns, **{parameter: minimum})
    return dict(schema_version="network-detection-config-v1", experimental=True, rules=rules)


class DetectionTests(unittest.TestCase):
    setUp = fixtures.ObservationTests.setUp
    retain = fixtures.ObservationTests.retain
    reseal = fixtures.ObservationTests.reseal

    def detect(self, bundle, *enabled, **kwargs):
        return execute(**self.context, bundle=bundle, config=settings(*enabled, **kwargs))

    def test_config_snapshot_and_canonical_identity(self):
        config = settings("N03", "N04")
        parsed = parse_config(config)
        self.assertEqual(parsed.config_id, digest(config))
        self.assertEqual(parsed.schema_version, config["schema_version"])
        self.assertTrue(parsed.experimental)
        self.assertEqual(parsed.rule_version, "1")
        config["rules"] = dict(reversed(config["rules"].items()))
        self.assertEqual(parsed, parse_config(config))
        config["rules"]["N03"]["window_ns"] += 1
        self.assertEqual(parsed.rules["N03"].window_ns, 100)
        with self.assertRaises(TypeError):
            parsed.rules["N03"] = None
        for changed in (config, settings("N03"), settings("N03", "N04", minimum=3)):
            self.assertNotEqual(parsed.config_id, parse_config(changed).config_id)

    def test_explicit_bounds(self):
        for name, limit in (("N03", 65536), ("N04", offline.MAX_PACKETS)):
            parsed = parse_config(settings(name, minimum=limit, window_ns=(1 << 63) - 1))
            self.assertEqual(parsed.rules[name].value, limit)
            for invalid in (settings(name, minimum=limit + 1), settings(name, window_ns=1 << 63)):
                with self.assertRaises(ValueError):
                    parse_config(invalid)

    def test_invalid_configuration_rejected_before_access(self):
        valid = settings("N03")
        rules = valid["rules"]
        n03 = rules["N03"]
        invalid = [None, {}, dict(valid, schema_version="v2"), dict(valid, experimental=1),
                   dict(valid, experimental=False), dict(valid, severity="high"),
                   dict(valid, rules={}), dict(valid, rules=list(rules)),
                   dict(valid, rules=dict(rules, OTHER=n03)),
                   dict(valid, rules=dict(rules, N04=dict(rule_version="2", enabled=False)))]
        for change in (dict(enabled=False), dict(enabled=1), dict(rule_version=1),
                       dict(rule_version="2"), dict(min_ports=65537), dict(min_hosts=2)):
            invalid.append(dict(valid, rules=dict(rules, N03=dict(n03, **change))))
        for key in n03:
            incomplete = n03.copy()
            del incomplete[key]
            invalid.append(dict(valid, rules=dict(rules, N03=incomplete)))
        for name, parameter in MINIMUM.items():
            for key in (parameter, "window_ns"):
                for value in (0, -1, True, 1.0, "1", None, 1 << 20000):
                    config = settings(name)
                    config["rules"][name][key] = value
                    invalid.append(config)
        with patch.object(network_observations, "load_observations") as load:
            for config in invalid:
                with self.assertRaises(ValueError):
                    execute(**self.context, bundle=None, config=config)
            load.assert_not_called()

    def test_one_pass_replay_first_crossings_and_resolution(self):
        frames = [ETH / V4 / TCP(dport=81, flags="S"), ETH / V4 / ICMP(),
                  ETH / V4 / TCP(dport=80, flags="S"),
                  ETH / IP(src="192.0.2.1", dst="198.51.100.3") / TCP(flags="S")]
        times = [BASE + 100, BASE, BASE, BASE + 101]
        bundle = self.retain(frames, times)
        before = deepcopy(bundle)
        files = {p: p.read_bytes() for p in self.store.iterdir()}
        with patch.object(network_observations, "load_observations",
                          wraps=network_observations.load_observations) as load:
            run = self.detect(bundle, *MINIMUM)
            load.assert_called_once()
        self.assertEqual(run, self.detect(bundle, *reversed(MINIMUM)))
        self.assertEqual(run.batch.exclusions, {"unsupported": 1})
        for name, ordinals in (("N03", (3, 1)), ("N04", (3, 1)), ("HOST_SWEEP", (1, 4))):
            result = run.outcomes[name]
            self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                             ("partial", 3, 1))
            self.assertEqual(result, self.detect(bundle, name).outcomes[name])
            candidate, = result.candidates
            self.assertEqual((candidate.rule_id, candidate.rule_version), (name, "1"))
            self.assertEqual(candidate.schema_version, "network-candidate-v1")
            self.assertEqual(candidate.status, "NEEDS_REVIEW")
            self.assertIsNone(candidate.severity)
            self.assertTrue(candidate.limitations)
            self.assertEqual(candidate.capture_id, bundle["capture"]["capture_id"])
            self.assertEqual(candidate.observed_value, 2)
            self.assertEqual(candidate.threshold, run.config.rules[name])
            self.assertEqual(candidate.window_end_ns, times[ordinals[-1] - 1])
            for ref, ordinal in zip(candidate.evidence_refs, ordinals, strict=True):
                self.assertEqual(ref, f"{candidate.capture_id}#packet={ordinal}")
                row = run.batch.resolve(ref, **self.context)
                self.assertEqual((row.timestamp_ns, row.timestamp_resolution_ns), (times[ordinal - 1], 1))
        self.assertEqual(bundle, before)
        self.assertEqual({p: p.read_bytes() for p in self.store.iterdir()}, files)
        self.assertFalse(hasattr(run, "incidents"))

    def test_ipv6_udp_inclusive_window_and_no_findings(self):
        bundle = self.retain([ETH / V6 / UDP(dport=p) for p in (80, 81)], scale=1000)
        for window, minimum, count in ((999, 2, 0), (1000, 2, 1), (1001, 2, 1), (1000, 3, 0)):
            run = self.detect(bundle, "N03", "N04", window_ns=window, minimum=minimum)
            self.assertEqual(run.batch.timestamp_resolution_ns, 1000)
            for name in ("N03", "N04"):
                result = run.outcomes[name]
                self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                                 ("evaluated", 2, 0))
                self.assertEqual(len(result.candidates), count)
                for candidate in result.candidates:
                    self.assertEqual(candidate.protocol, "UDP")
                    self.assertEqual(candidate.destination.ip, "2001:db8::2")

    def test_disabled_and_packet_only_connection_rate(self):
        bundle = self.retain([ETH / V6 / TCP(flags="S")] * 2)
        self.assertTrue(all(out.status == "disabled" for out in self.detect(bundle).outcomes.values()))
        with patch.object(port_scan, "evaluate") as disabled, patch.object(
                connection_rate, "evaluate", wraps=connection_rate.evaluate) as rate:
            run = self.detect(bundle, "CONNECTION_RATE", minimum=1)
            disabled.assert_not_called()
            rate.assert_called_once()
        for name, result in run.outcomes.items():
            expected = "insufficient_evidence" if name == "CONNECTION_RATE" else "disabled"
            self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                             (expected, 0, 2))
            self.assertFalse(result.candidates)
        self.assertTrue(run.outcomes["CONNECTION_RATE"].limitations)
        udp = self.retain([ETH / V4 / UDP()], run=OTHER)
        run = execute(self.workspace, OTHER, bundle=udp, config=settings("CONNECTION_RATE"))
        self.assertEqual(run.outcomes["CONNECTION_RATE"].status, "unsupported")
        self.assertTrue(run.outcomes["CONNECTION_RATE"].limitations)

    def test_partial_without_findings_and_unsupported_success(self):
        bundle = self.retain([ETH / V4 / TCP(flags=flag) for flag in ("S", "A")])
        with patch.object(connection_rate, "evaluate", return_value=EvaluationResult("evaluated", (), 2)):
            run = self.detect(bundle, "N03", "CONNECTION_RATE")
        result = run.outcomes["N03"]
        self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                         ("partial", 1, 1))
        self.assertFalse(result.candidates)
        self.assertTrue(result.limitations)
        self.assertEqual(run.outcomes["CONNECTION_RATE"].status, "failed")

    def test_empty_unsupported_and_ineligible_are_not_negative_evidence(self):
        for i, (frames, status) in enumerate((([], "insufficient_evidence"),
                                             ([ETH / V4 / ICMP()], "unsupported"),
                                             ([ETH / V4 / TCP(flags="A")], "insufficient_evidence"))):
            run_id = f"{i:032x}"
            bundle = self.retain(frames, run=run_id)
            run = execute(self.workspace, run_id, bundle=bundle, config=settings("N03"))
            result = run.outcomes["N03"]
            self.assertEqual((result.status, result.evaluated_count, result.excluded_count),
                             (status, 0, len(frames)))
            self.assertFalse(result.candidates)

    def test_missing_contradictory_and_non_network_evidence(self):
        bundle = self.retain([ETH / V4 / TCP(dport=21, flags="S")])
        for invalid in (dict(bundle, source_kind="web_auth"), {"login": "failed"}):
            with self.assertRaises(ValueError):
                self.detect(invalid, "N04")
        bundle["packets"][0]["flags"] = 0
        self.reseal(bundle)
        with self.assertRaises(ValueError):
            self.detect(bundle, "N04")
        (self.store / "capture.pcap").unlink()
        with self.assertRaises(ValueError):
            self.detect(bundle, "N04")

    def test_distinct_ordinals_and_duplicate_observations(self):
        bundle = self.retain([ETH / V4 / UDP()] * 2, [BASE, BASE])
        run = self.detect(bundle, "N04")
        candidate, = run.outcomes["N04"].candidates
        self.assertEqual(len(set(candidate.evidence_refs)), 2)
        first, second = run.batch.observations
        for rows in ((first, first), (first,), (first, replace(second, timestamp_ns=BASE + 1))):
            with patch.object(network_observations, "load_observations",
                              return_value=replace(run.batch, observations=rows)):
                with self.assertRaises(ValueError):
                    self.detect(bundle, "N04")
        with patch.object(offline, "MAX_PACKETS", 1), self.assertRaises(ValueError):
            self.detect(bundle, "N04", minimum=1)

    def test_capture_and_run_isolation(self):
        frames = [ETH / V4 / UDP()]
        run = self.detect(self.retain(frames), "N04")
        ref, = run.batch.observations[0].evidence_refs
        for other, packets in ((OTHER, frames), ("c" * 32, [ETH / V6 / UDP()])):
            bundle = self.retain(packets, run=other)
            result = execute(self.workspace, other, bundle=bundle, config=settings("N04"))
            self.assertFalse(result.outcomes["N04"].candidates)
            with self.assertRaises(ValueError):
                run.batch.resolve(ref, workspace=self.workspace, run_id=other)
        with self.assertRaises(ValueError):
            execute(self.workspace, RUN, bundle=bundle, config=settings("N04"))

    def test_distinct_refs_do_not_establish_distinct_ports_or_hosts(self):
        repeated = ETH / V4 / UDP(dport=80)
        frames = [repeated, repeated, ETH / V4 / UDP(dport=81),
                  ETH / IP(src="192.0.2.1", dst="198.51.100.3") / UDP(dport=80)]
        bundle = self.retain(frames, [BASE] * 4)
        run = self.detect(bundle, "N03", "HOST_SWEEP")
        refs = tuple(row.evidence_refs[0] for row in run.batch.observations[:2])
        for name, module in (("N03", port_scan), ("HOST_SWEEP", host_sweep)):
            with self.subTest(rule=name):
                candidate, = run.outcomes[name].candidates
                forged = replace(candidate, evidence_refs=refs)
                result = EvaluationResult("evaluated", (forged,), 4)
                with patch.object(module, "evaluate", return_value=result):
                    outcome = self.detect(bundle, name).outcomes[name]
                self.assertEqual((outcome.status, outcome.evaluated_count, outcome.candidates),
                                 ("failed", 0, ()))

    def test_out_of_order_and_over_threshold_claims_fail(self):
        bundle = self.retain([ETH / V4 / UDP()] * 3)
        run = self.detect(bundle, "N04", minimum=3)
        candidate, = run.outcomes["N04"].candidates
        a, b, c = candidate.evidence_refs
        for forged in (replace(candidate, evidence_refs=(b, a, c)),
                       replace(candidate, threshold=replace(candidate.threshold, value=2))):
            result = EvaluationResult("evaluated", (forged,), 3)
            with patch.object(dos_like, "evaluate", return_value=result):
                outcome = self.detect(bundle, "N04", minimum=forged.threshold.value).outcomes["N04"]
            self.assertEqual((outcome.status, outcome.evaluated_count, outcome.candidates),
                             ("failed", 0, ()))

    def test_failed_rule_cannot_claim_coverage_or_hide_other_results(self):
        bundle = self.retain([ETH / V4 / UDP(dport=p) for p in (80, 81)])
        good = self.detect(bundle, "N04").outcomes["N04"]
        candidate, = good.candidates
        foreign = replace(candidate, evidence_refs=("opaque", "foreign"))
        wrong_type = replace(candidate, detection_type="port_scan")
        wrong_target = replace(candidate, destination=replace(candidate.destination, ip="192.0.2.55"))
        for failure in (RuntimeError("private detail"), None, EvaluationResult("invalid_input"),
                        EvaluationResult("evaluated", evaluated_count=1),
                        EvaluationResult("evaluated", excluded_count=2),
                        EvaluationResult("evaluated", (foreign,), 2),
                        EvaluationResult("evaluated", (wrong_type,), 2),
                        EvaluationResult("evaluated", (wrong_target,), 2),
                        EvaluationResult("evaluated", (candidate, candidate), 2)):
            with patch.object(dos_like, "evaluate", side_effect=[failure]):
                run = self.detect(bundle, "N03", "N04")
            failed = run.outcomes["N04"]
            self.assertEqual((failed.status, failed.evaluated_count, failed.excluded_count),
                             ("failed", 0, 2))
            self.assertFalse(failed.candidates)
            self.assertNotIn("private detail", repr(failed))
            self.assertTrue(run.outcomes["N03"].candidates)
