"""Packet-grounded regression tests for the separate native integration extractor.

These fixtures assert packet facts, not historical CICFlowMeter compatibility or
benign/attack labels. No traffic is sent and no model is loaded.
"""

import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest

from scapy.all import ARP, CookedLinux, Ether, IP, IPv6, Raw, TCP, UDP

from ml.preprocessing.deterministic_flows import extract_capture


BASE_NS = 1_455_754_000_658_518_123


def frame(*, reverse=False, protocol="tcp", payload=b"abc", flags="PA", port=40000,
          cooked=False, ip_options=None):
    src, dst = ("192.0.2.1", "192.0.2.2")
    sport, dport = port, 21
    if reverse:
        src, dst, sport, dport = dst, src, dport, sport
    network = IP(src=src, dst=dst, options=ip_options or [])
    transport = TCP(sport=sport, dport=dport, flags=flags) if protocol == "tcp" else UDP(sport=sport, dport=dport)
    link = CookedLinux(proto=0x0800) if cooked else Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    return bytes(link / network / transport / Raw(payload))


def write_capture(path, packets, *, linktype=1, nanosecond=True):
    """Write explicit classic-PCAP records without float timestamp conversion."""
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    with path.open("wb") as target:
        target.write(struct.pack("<IHHIIII", magic, 2, 4, 0, 0, 65535, linktype))
        for timestamp_ns, data in packets:
            seconds, fraction = divmod(timestamp_ns, 1_000_000_000)
            if not nanosecond:
                fraction //= 1000
            target.write(struct.pack("<IIII", seconds, fraction, len(data), len(data)))
            target.write(data)


class DeterministicFlowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nids-native-flows-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pcap = self.root / "input.pcap"

    def extract(self, packets=None, *, destination="output", **capture_options):
        if packets is not None:
            write_capture(self.pcap, packets, **capture_options)
        output = self.root / destination
        manifest = extract_capture(self.pcap, output)
        rows = [json.loads(line) for line in (output / "flows.jsonl").read_text().splitlines()]
        return manifest, rows, output

    def test_bidirectional_packet_byte_and_payload_facts(self):
        packets = [(BASE_NS, frame(payload=b"abc", flags="S")),
                   (BASE_NS + 2_000_000_005, frame(reverse=True, payload=b"defg", flags="SA"))]
        manifest, rows, output = self.extract(packets)
        self.assertEqual(manifest["packets_read"], 2)
        self.assertEqual(manifest["packets_accepted"], 2)
        self.assertEqual(manifest["flow_count"], 1)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["source"], {"ip": "192.0.2.1", "port": 40000})
        self.assertEqual(row["destination"], {"ip": "192.0.2.2", "port": 21})
        self.assertEqual(row["protocol"], 6)
        self.assertEqual(row["packet_ranges"], [[1, 2]])
        self.assertEqual(row["start_epoch_ns"], BASE_NS)
        self.assertEqual(row["end_epoch_ns"], BASE_NS + 2_000_000_005)
        self.assertEqual(row["features"], {
            "duration_seconds": 2.000000005,
            "fwd_packets": 1, "bwd_packets": 1,
            "fwd_ip_bytes": 43, "bwd_ip_bytes": 44,
            "fwd_payload_bytes": 3, "bwd_payload_bytes": 4,
            "fwd_tcp_flag_or": 2, "bwd_tcp_flag_or": 18,
        })
        self.assertNotIn("label", row)
        self.assertNotIn("prediction", row)
        with (output / "features.csv").open(newline="") as source:
            reader = csv.DictReader(source)
            table = list(reader)
        self.assertEqual(len(table), 1)
        self.assertEqual(table[0]["flow_id"], row["flow_id"])
        self.assertEqual(reader.fieldnames, [
            "flow_id", "duration_seconds", "fwd_packets", "bwd_packets",
            "fwd_ip_bytes", "bwd_ip_bytes", "fwd_payload_bytes", "bwd_payload_bytes",
            "fwd_tcp_flag_or", "bwd_tcp_flag_or",
        ])
        self.assertEqual(manifest["feature_order"], reader.fieldnames[1:])

    def test_repeated_runs_and_host_timezone_are_byte_identical(self):
        packets = [(BASE_NS, frame()), (BASE_NS + 11_000, frame(reverse=True))]
        _, rows, one = self.extract(packets, destination="one")
        old_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "Pacific/Honolulu"
            if hasattr(time, "tzset"):
                time.tzset()
            _, _, two = self.extract(destination="two")
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            if hasattr(time, "tzset"):
                time.tzset()
        for name in ("flows.jsonl", "features.csv", "manifest.json"):
            self.assertEqual((one / name).read_bytes(), (two / name).read_bytes(), name)
        for field in ("start_utc", "end_utc"):
            self.assertRegex(rows[0][field], r"\.\d{9}(?:Z|\+00:00)$")
        expected_date = datetime.fromtimestamp(BASE_NS // 1_000_000_000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        self.assertTrue(rows[0]["start_utc"].startswith(expected_date))
        self.assertIn("658518123", rows[0]["start_utc"])

    def test_linux_cooked_protocol_uses_ip_not_ethertype(self):
        _, rows, _ = self.extract([(BASE_NS, frame(cooked=True)),
                                  (BASE_NS + 1, frame(protocol="udp", cooked=True))], linktype=113)
        self.assertEqual({row["protocol"] for row in rows}, {6, 17})
        self.assertNotIn(2048, [row["protocol"] for row in rows])
        self.assertEqual(len(rows), 2)

    def test_same_tuple_different_transport_is_separate(self):
        _, rows, _ = self.extract([(BASE_NS, frame()),
                                  (BASE_NS + 1, frame(protocol="udp")),
                                  (BASE_NS + 2, frame(protocol="udp", reverse=True))])
        self.assertEqual(len(rows), 2)
        udp = next(row for row in rows if row["protocol"] == 17)
        self.assertEqual(udp["features"]["fwd_packets"], 1)
        self.assertEqual(udp["features"]["bwd_packets"], 1)
        self.assertEqual(udp["features"]["fwd_ip_bytes"], 31)
        self.assertEqual(udp["features"]["fwd_payload_bytes"], 3)
        self.assertEqual(udp["features"]["fwd_tcp_flag_or"], 0)
        self.assertEqual(udp["features"]["bwd_tcp_flag_or"], 0)

    def test_first_observed_orientation_does_not_assume_client(self):
        _, rows, _ = self.extract([(BASE_NS, frame(reverse=True)),
                                  (BASE_NS + 1, frame())])
        self.assertEqual(rows[0]["source"], {"ip": "192.0.2.2", "port": 21})
        self.assertEqual(rows[0]["destination"], {"ip": "192.0.2.1", "port": 40000})
        self.assertEqual(rows[0]["features"]["fwd_packets"], 1)
        self.assertEqual(rows[0]["features"]["bwd_packets"], 1)

    def test_active_expiration_uses_capture_time_and_inclusive_boundary(self):
        packets = [(BASE_NS, frame()),
                   (BASE_NS + 89_999_999_999, frame(reverse=True)),
                   (BASE_NS + 90_000_000_000, frame()),
                   (BASE_NS + 90_000_000_001, frame(reverse=True))]
        _, rows, _ = self.extract(packets)
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["packet_ranges"] for row in rows], [[[1, 2]], [[3, 4]]])
        self.assertEqual(sum(r["features"]["fwd_packets"] + r["features"]["bwd_packets"] for r in rows), 4)

    def test_original_packet_ordinals_and_excluded_packets_accounted(self):
        ignored = bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ARP())
        link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        fragmented = bytes(link / IP(src="192.0.2.1", dst="192.0.2.2", flags="MF") / TCP(sport=40000, dport=21))
        noninitial = bytes(link / IP(src="192.0.2.1", dst="192.0.2.2", frag=2, proto=6) / Raw(b"12345678"))
        ipv6 = bytes(link / IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP())
        manifest, rows, _ = self.extract([(BASE_NS, frame()), (BASE_NS + 1, ignored),
                                         (BASE_NS + 2, fragmented), (BASE_NS + 3, noninitial),
                                         (BASE_NS + 4, ipv6), (BASE_NS + 5, frame(reverse=True))])
        self.assertEqual(manifest["packets_read"], 6)
        self.assertEqual(manifest["packets_accepted"], 2)
        self.assertEqual(sum(manifest["excluded_packets"].values()), 4)
        self.assertEqual(rows[0]["packet_ranges"], [[1, 1], [6, 6]])

    def test_ip_options_and_ethernet_padding_are_not_payload(self):
        original = frame(payload=b"xyz", ip_options=b"\x01\x01\x01\x01")
        _, rows, _ = self.extract([(BASE_NS, original + b"\x00" * 16)])
        self.assertEqual(rows[0]["features"]["fwd_ip_bytes"], 47)
        self.assertEqual(rows[0]["features"]["fwd_payload_bytes"], 3)

    def test_microsecond_capture_preserves_declared_resolution(self):
        _, rows, _ = self.extract([(BASE_NS, frame())], nanosecond=False)
        self.assertEqual(rows[0]["start_epoch_ns"], BASE_NS // 1000 * 1000)
        self.assertIn("658518000", rows[0]["start_utc"])

    def test_big_endian_capture_has_same_packet_semantics(self):
        data = frame()
        seconds, fraction = divmod(BASE_NS, 1_000_000_000)
        with self.pcap.open("wb") as target:
            target.write(struct.pack(">IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
            target.write(struct.pack(">IIII", seconds, fraction, len(data), len(data)))
            target.write(data)
        manifest, rows, _ = self.extract()
        self.assertEqual(manifest["packets_accepted"], 1)
        self.assertEqual(rows[0]["start_epoch_ns"], BASE_NS)
        self.assertEqual(rows[0]["protocol"], 6)
        self.assertEqual(rows[0]["features"]["fwd_payload_bytes"], 3)

    def test_malformed_transport_lengths_are_excluded_and_accounted(self):
        bad_tcp = bytearray(frame())
        bad_tcp[14 + 20 + 12] = 0x10  # Invalid TCP data offset: four bytes.
        bad_udp = bytearray(frame(protocol="udp"))
        bad_udp[14 + 20 + 4:14 + 20 + 6] = struct.pack("!H", 999)
        manifest, rows, _ = self.extract([(BASE_NS, bytes(bad_tcp)),
                                         (BASE_NS + 1, bytes(bad_udp))])
        self.assertEqual(rows, [])
        self.assertEqual(manifest["packets_read"], 2)
        self.assertEqual(manifest["packets_accepted"], 0)
        self.assertEqual(sum(manifest["excluded_packets"].values()), 2)

    def test_packet_snaplen_truncation_is_not_a_complete_flow(self):
        data = frame()
        seconds, fraction = divmod(BASE_NS, 1_000_000_000)
        with self.pcap.open("wb") as target:
            target.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
            target.write(struct.pack("<IIII", seconds, fraction, len(data), len(data) + 10))
            target.write(data)
        manifest, rows, _ = self.extract()
        self.assertEqual(rows, [])
        self.assertEqual(manifest["packets_read"], 1)
        self.assertEqual(manifest["packets_accepted"], 0)
        self.assertEqual(sum(manifest["excluded_packets"].values()), 1)

    def test_backwards_timestamps_are_not_silently_reordered(self):
        write_capture(self.pcap, [(BASE_NS + 1, frame()), (BASE_NS, frame(reverse=True))])
        output = self.root / "backwards"
        with self.assertRaisesRegex(ValueError, "[Bb]ackwards"):
            extract_capture(self.pcap, output)
        self.assertFalse((output / "manifest.json").exists())

    def test_invalid_subsecond_timestamp_fails_closed(self):
        data = frame()
        with self.pcap.open("wb") as target:
            target.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
            target.write(struct.pack("<IIII", 1_455_754_000, 1_000_000_000, len(data), len(data)))
            target.write(data)
        output = self.root / "bad-fraction"
        with self.assertRaises(ValueError):
            extract_capture(self.pcap, output)
        self.assertFalse((output / "manifest.json").exists())

    def test_capture_and_output_integrity_and_stable_references(self):
        manifest, rows, output = self.extract([(BASE_NS, frame()), (BASE_NS + 1, frame(reverse=True))])
        source_sha = hashlib.sha256(self.pcap.read_bytes()).hexdigest()
        self.assertEqual(rows[0]["capture_id"], manifest["capture_id"])
        self.assertIn(source_sha, json.dumps(manifest))
        for name in ("flows.jsonl", "features.csv"):
            self.assertEqual(manifest["files"][name], hashlib.sha256((output / name).read_bytes()).hexdigest())
        copied = self.root / "renamed.pcap"
        copied.write_bytes(self.pcap.read_bytes())
        renamed_output = self.root / "renamed-output"
        extract_capture(copied, renamed_output)
        renamed_rows = [json.loads(line) for line in (renamed_output / "flows.jsonl").read_text().splitlines()]
        self.assertEqual(rows, renamed_rows)

    def test_existing_output_is_never_overwritten(self):
        _, _, output = self.extract([(BASE_NS, frame())])
        before = {path.name: path.read_bytes() for path in output.iterdir() if path.is_file()}
        with self.assertRaises(FileExistsError):
            extract_capture(self.pcap, output)
        self.assertEqual(before, {path.name: path.read_bytes() for path in output.iterdir() if path.is_file()})

    def test_truncated_capture_never_gets_success_manifest(self):
        write_capture(self.pcap, [(BASE_NS, frame())])
        with self.pcap.open("ab") as target:
            target.write(b"partial")
        output = self.root / "broken"
        with self.assertRaises((ValueError, OSError)):
            extract_capture(self.pcap, output)
        self.assertFalse((output / "manifest.json").exists())

    def test_pcapng_is_rejected_explicitly_without_success_manifest(self):
        self.pcap.write_bytes(bytes.fromhex("0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000"))
        output = self.root / "unsupported"
        with self.assertRaises((ValueError, OSError)):
            extract_capture(self.pcap, output)
        self.assertFalse((output / "manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
