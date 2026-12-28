"""NET-07 synthetic TCP reset diagnostic tests."""

from dataclasses import FrozenInstanceError, replace
import unittest

from ml.detection.network_rules.contracts import Endpoint, Observation

from .diagnostics import (
    calculate_tcp_resets,
    diagnose_retained_tcp_resets,
)


CAPTURE = "capture:sha256:" + "a" * 64
FOREIGN = "capture:sha256:" + "b" * 64
BASE_NS = 1767225600123456789

SOURCE = Endpoint("192.0.2.1", 12345)
DESTINATION = Endpoint("198.51.100.2", 443)


def packet(
    ordinal,
    flags=4,
    *,
    protocol="TCP",
    capture_id=CAPTURE,
    timestamp_ns=BASE_NS,
    resolution=1,
):
    return Observation(
        capture_id=capture_id,
        observation_id=f"synthetic:{ordinal}",
        evidence_refs=(f"{capture_id}#packet={ordinal}",),
        observation_type="packet",
        timestamp_ns=timestamp_ns,
        timestamp_resolution_ns=resolution,
        source=SOURCE,
        destination=DESTINATION,
        protocol=protocol,
        packet_bytes=60,
        tcp_flags=flags,
        direction_basis="packet_direction",
    )


class PortableResetTests(unittest.TestCase):

    def calculate(self, *rows):
        return calculate_tcp_resets(
            tuple(rows),
            capture_id=CAPTURE,
        )

    def test_rst(self):
        result = self.calculate(packet(1, 4))
        self.assertEqual(result.reset_count, 1)
        self.assertEqual(result.tcp_examined, 1)
        self.assertEqual(result.records[0].packet_ordinal, 1)
        self.assertEqual(
            result.records[0].packet_ref,
            CAPTURE + "#packet=1",
        )

    def test_rst_ack(self):
        self.assertEqual(
            self.calculate(packet(1, 20)).reset_count,
            1,
        )

    def test_multiple_resets(self):
        result = self.calculate(packet(1), packet(2), packet(3))
        self.assertEqual(result.reset_count, 3)
        self.assertEqual(result.eligible_observations, 3)

    def test_syn(self):
        self.assertEqual(self.calculate(packet(1, 2)).reset_count, 0)

    def test_ack(self):
        self.assertEqual(self.calculate(packet(1, 16)).reset_count, 0)

    def test_syn_ack(self):
        self.assertEqual(self.calculate(packet(1, 18)).reset_count, 0)

    def test_fin_ack(self):
        self.assertEqual(self.calculate(packet(1, 17)).reset_count, 0)

    def test_zero_flags(self):
        self.assertEqual(self.calculate(packet(1, 0)).reset_count, 0)

    def test_udp_only(self):
        result = self.calculate(packet(1, None, protocol="UDP"))
        self.assertEqual(result.reset_count, 0)
        self.assertEqual(result.tcp_examined, 0)
        self.assertEqual(result.non_tcp_observations, 1)
        self.assertEqual(result.eligible_observations, 1)

    def test_mixed_tcp_udp(self):
        result = self.calculate(
            packet(1),
            packet(2, 16),
            packet(3, None, protocol="UDP"),
        )
        self.assertEqual(result.reset_count, 1)
        self.assertEqual(result.tcp_examined, 2)
        self.assertEqual(result.non_tcp_observations, 1)
        self.assertEqual(result.eligible_observations, 3)

    def test_exact_duplicate(self):
        row = packet(1)
        result = self.calculate(row, replace(row))
        self.assertEqual(result.reset_count, 1)
        self.assertEqual(result.tcp_examined, 1)
        self.assertEqual(result.eligible_observations, 1)

    def test_distinct_equal_time_packets(self):
        result = self.calculate(packet(1), packet(2))
        self.assertEqual(result.reset_count, 2)
        self.assertNotEqual(
            result.records[0].packet_ref,
            result.records[1].packet_ref,
        )

    def test_conflicting_flags(self):
        with self.assertRaises(ValueError):
            self.calculate(packet(1, 4), packet(1, 17))

    def test_conflicting_timestamp(self):
        with self.assertRaises(ValueError):
            self.calculate(
                packet(1),
                packet(1, timestamp_ns=BASE_NS + 1),
            )

    def test_foreign_capture(self):
        with self.assertRaises(ValueError):
            self.calculate(packet(1, capture_id=FOREIGN))

    def test_foreign_reference(self):
        row = replace(
            packet(1),
            evidence_refs=(FOREIGN + "#packet=1",),
        )
        with self.assertRaises(ValueError):
            self.calculate(row)

    def test_missing_reference(self):
        with self.assertRaises(ValueError):
            self.calculate(replace(packet(1), evidence_refs=()))

    def test_multiple_references(self):
        row = replace(
            packet(1),
            evidence_refs=(
                CAPTURE + "#packet=1",
                CAPTURE + "#packet=2",
            ),
        )
        with self.assertRaises(ValueError):
            self.calculate(row)

    def test_missing_tcp_flags(self):
        with self.assertRaises(ValueError):
            self.calculate(packet(1, None))

    def test_reset_and_missing_flags(self):
        with self.assertRaises(ValueError):
            self.calculate(packet(1), packet(2, None))

    def test_invalid_flags(self):
        for flags in (-1, 512, True, "4", 4.0):
            with self.subTest(flags=flags):
                with self.assertRaises(ValueError):
                    self.calculate(packet(1, flags))

    def test_empty_observations(self):
        result = self.calculate()
        self.assertEqual(result.reset_count, 0)
        self.assertEqual(result.tcp_examined, 0)
        self.assertEqual(result.eligible_observations, 0)
        self.assertEqual(result.non_tcp_observations, 0)
        self.assertEqual(result.records, ())

    def test_deterministic_replay(self):
        rows = (packet(3), packet(1, 16), packet(2))
        self.assertEqual(
            self.calculate(*rows),
            self.calculate(*rows),
        )

    def test_numeric_packet_order(self):
        first = self.calculate(packet(10), packet(2))
        second = self.calculate(packet(2), packet(10))
        self.assertEqual(first, second)
        self.assertEqual(
            tuple(r.packet_ordinal for r in first.records),
            (2, 10),
        )

    def test_invalid_ordinals(self):
        for ordinal in ("0", "-1", "01", "+1", "1.0", "1 ", "1\n"):
            with self.subTest(ordinal=ordinal):
                row = replace(
                    packet(1),
                    evidence_refs=(CAPTURE + "#packet=" + ordinal,),
                )
                with self.assertRaises(ValueError):
                    self.calculate(row)

    def test_invalid_capture_identity(self):
        for identity in ("", "invalid", "capture:sha256:abc"):
            with self.subTest(identity=identity):
                with self.assertRaises(ValueError):
                    calculate_tcp_resets((), capture_id=identity)

    def test_nanosecond_precision(self):
        record = self.calculate(packet(1)).records[0]
        self.assertEqual(record.timestamp_epoch_ns, str(BASE_NS))
        self.assertIsInstance(record.timestamp_epoch_ns, str)
        self.assertEqual(record.timestamp_resolution_ns, 1)

    def test_microsecond_precision(self):
        stamp = 1767225600123456000
        result = self.calculate(
            packet(1, timestamp_ns=stamp, resolution=1000)
        )
        self.assertEqual(
            result.records[0].timestamp_epoch_ns,
            str(stamp),
        )
        self.assertEqual(result.records[0].timestamp_resolution_ns, 1000)

    def test_invalid_resolution(self):
        for resolution in (None, 10, 100):
            with self.subTest(resolution=resolution):
                with self.assertRaises(ValueError):
                    self.calculate(packet(1, resolution=resolution))

    def test_timestamp_resolution_mismatch(self):
        with self.assertRaises(ValueError):
            self.calculate(packet(1, resolution=1000))

    def test_immutable_output(self):
        result = self.calculate(packet(1))
        with self.assertRaises(FrozenInstanceError):
            result.records[0].packet_ordinal = 2

    def test_non_tuple_input(self):
        with self.assertRaises(ValueError):
            calculate_tcp_resets(
                [packet(1)],
                capture_id=CAPTURE,
            )

    def test_non_observation_input(self):
        with self.assertRaises(ValueError):
            self.calculate({"tcp_flags": 4})

    def test_extended_flags_containing_rst(self):
        result = self.calculate(packet(1, 0x104))
        self.assertEqual(result.reset_count, 1)

    def test_no_authoritative_run_claim(self):
        result = self.calculate(packet(1))
        self.assertFalse(hasattr(result, "run_id"))
        self.assertFalse(hasattr(result, "exclusions_by_reason"))


class RetainedResetTests(unittest.TestCase):
    """Central Mac gate using genuine retained synthetic evidence."""

    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.run_id = "a" * 32

    def retain(self, frames, times=None, **kwargs):
        from . import offline
        from .test_network_observations import capture

        path = self.workspace / "synthetic.pcap"
        path.write_bytes(capture(frames, times, **kwargs))
        return offline.run(
            path,
            self.workspace / self.run_id / "evidence",
        )

    def diagnose(self, bundle):
        return diagnose_retained_tcp_resets(
            self.workspace,
            self.run_id,
            bundle=bundle,
        )

    def test_retained_reset_and_exclusions(self):
        from .test_network_observations import ETH, V4, TCP, UDP, ICMP

        frames = [
            ETH / V4 / TCP(sport=12345, dport=443, flags=4),
            ETH / V4 / ICMP(),
            ETH / V4 / TCP(sport=12345, dport=443, flags=20),
            ETH / V4 / UDP(sport=12345, dport=53),
        ]
        report = self.diagnose(self.retain(frames))

        self.assertEqual(report.completeness, "partial")
        self.assertEqual(report.total_records, 4)
        self.assertEqual(report.excluded_records, 1)
        self.assertEqual(report.calculation.tcp_examined, 2)
        self.assertEqual(report.calculation.non_tcp_observations, 1)
        self.assertEqual(report.calculation.reset_count, 2)
        self.assertEqual(
            tuple(r.packet_ordinal for r in report.records),
            (1, 3),
        )
        self.assertEqual(
            dict(report.exclusions_by_reason),
            {"unsupported": 1},
        )

    def test_retained_all_excluded(self):
        from .test_network_observations import ETH, V4, ICMP

        report = self.diagnose(
            self.retain([ETH / V4 / ICMP()])
        )

        self.assertEqual(report.completeness, "partial")
        self.assertEqual(report.total_records, 1)
        self.assertEqual(report.excluded_records, 1)
        self.assertEqual(report.calculation.tcp_examined, 0)
        self.assertEqual(report.calculation.reset_count, 0)

    def test_foreign_run_rejected(self):
        from .test_network_observations import ETH, V4, TCP

        bundle = self.retain([
            ETH / V4 / TCP(sport=12345, dport=443, flags=4)
        ])

        with self.assertRaises(ValueError):
            diagnose_retained_tcp_resets(
                self.workspace,
                "b" * 32,
                bundle=bundle,
            )

    def test_retained_complete_replay(self):
        from .test_network_observations import ETH, V4, TCP

        frames = [
            ETH / V4 / TCP(sport=12345, dport=443, flags=4),
            ETH / V4 / TCP(sport=12345, dport=443, flags=16),
        ]

        bundle = self.retain(frames)
        first = self.diagnose(bundle)
        second = self.diagnose(bundle)

        self.assertEqual(first, second)
        self.assertEqual(first.completeness, "complete")
        self.assertEqual(first.calculation.reset_count, 1)
        self.assertEqual(first.total_records, 2)