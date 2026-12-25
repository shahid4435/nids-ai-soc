"""Retained synthetic PCAPs only. No acquisition, application startup or model use."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scapy.all import Ether, ICMP, IP, IPv6, IPv6ExtHdrFragment, TCP, UDP

from ml.detection.network_rules import connection_rate, dos_like, host_sweep, port_scan
from ml.detection.pcap_time import NS, iso_ns
from . import offline
from .network_observations import load_observations
from .schema import digest, encode
from .store import DirectoryStore
from .test_offline import conversation

BASE = 1767225600 * NS
RUN = "a" * 32
OTHER = "b" * 32
ETH = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
V4 = IP(src="192.0.2.1", dst="198.51.100.2")
V6 = IPv6(src="2001:db8::1", dst="2001:db8::2")


def capture(frames, times=None, *, scale=1, link=1, endian="<"):
    magic = 0xa1b23c4d if scale == 1 else 0xa1b2c3d4
    raw = bytearray(pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link))
    if times is None:
        times = [BASE + i * scale for i in range(len(frames))]
    for frame, stamp in zip(frames, times, strict=True):
        data = bytes(frame)
        sec, fraction = divmod(stamp, NS)
        assert not fraction % scale
        raw.extend(pack(endian + "IIII", sec, fraction // scale, len(data), len(data)))
        raw.extend(data)
    return bytes(raw)


class ObservationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.workspace = Path(tmp.name)
        self.context = dict(workspace=self.workspace, run_id=RUN)
        self.store = self.workspace / RUN / "evidence"

    def retain(self, frames, times=None, *, run=RUN, workspace=None, **kwargs):
        root = workspace or self.workspace
        root.mkdir(exist_ok=True)
        path = root / "synthetic.pcap"
        path.write_bytes(capture(frames, times, **kwargs))
        return offline.run(path, root / run / "evidence")

    def load(self, bundle):
        return load_observations(**self.context, bundle=bundle)

    def reseal(self, bundle, raw=None):
        """Make checksummed contradictions to test beyond file-integrity checks."""
        if raw is not None:
            (self.store / "capture.pcap").write_bytes(raw)
            checksum = sha256(raw).hexdigest()
            bundle["capture"].update(size_bytes=len(raw), sha256=checksum,
                                     capture_id="capture:sha256:" + checksum)
            for event in bundle["events"]:
                event["capture_id"] = bundle["capture"]["capture_id"]
                event["evidence_refs"] = [event["capture_id"]]
                del event["event_id"]
                event["event_id"] = "event:" + digest(event)
        (self.store / "records.json").write_bytes(encode(bundle))
        manifest = dict(schema_version=bundle["schema_version"], records_sha256=digest(bundle),
                        capture_sha256=bundle["capture"]["sha256"], capture_id=bundle["capture"]["capture_id"])
        (self.store / "manifest.json").write_bytes(encode(manifest))

    def test_wire_fields_ordinal_gaps_and_replay(self):
        frames = [ETH / V4 / TCP(sport=0, dport=65535, flags=0x102), ETH / V4 / ICMP(),
                  ETH / V6 / UDP(sport=40, dport=53), ETH / V6 / TCP(flags=0),
                  ETH / V4 / UDP(sport=53, dport=0)]
        times = [BASE + 1, BASE + 100, BASE, BASE, (1 << 32) * NS - 1]
        bundle = self.retain(frames, times, endian=">")
        self.assertFalse(bundle["packets"])
        batch = self.load(bundle)
        self.assertEqual(batch, self.load(DirectoryStore(self.store).load()))
        self.assertEqual(batch.exclusions, {"unsupported": 1})
        self.assertEqual(batch.capture_id, bundle["capture"]["capture_id"])
        for row, ordinal in zip(batch.observations, (1, 3, 4, 5), strict=True):
            ref = f"{batch.capture_id}#packet={ordinal}"
            self.assertEqual(row.evidence_refs, (ref,))
            self.assertIs(batch.resolve(ref, **self.context), row)
            self.assertEqual(row.schema_version, "network-observation-v1")
            self.assertEqual(row.observation_type, "packet")
            self.assertEqual(row.direction_basis, "packet_direction")
            self.assertIsNone(row.connection_id)
            self.assertEqual(row.timestamp_ns, times[ordinal - 1])
            self.assertEqual(row.timestamp_resolution_ns, 1)
            self.assertEqual(row.packet_bytes, len(bytes(frames[ordinal - 1])))
        tcp, udp6, tcp6, udp = batch.observations
        self.assertEqual((tcp.source.ip, tcp.source.port, tcp.destination.ip, tcp.destination.port),
                         ("192.0.2.1", 0, "198.51.100.2", 65535))
        self.assertEqual((udp6.source.ip, udp6.source.port, udp6.destination.ip, udp6.destination.port),
                         ("2001:db8::1", 40, "2001:db8::2", 53))
        self.assertEqual((tcp.tcp_flags, tcp6.tcp_flags, udp6.tcp_flags, udp.tcp_flags), (258, 0, None, None))
        self.assertEqual(udp.destination.port, 0)

    def test_normalize_ipv4_mapped_and_preserve_microseconds(self):
        packet = ETH / IPv6(src="::ffff:192.0.2.1", dst="::ffff:198.51.100.2") / UDP()
        times = [0, BASE + NS - 1000, BASE + NS]
        rows = self.load(self.retain([packet] * 3, times, scale=1000)).observations
        self.assertEqual([row.timestamp_ns for row in rows], times)
        for row in rows:
            self.assertEqual(row.timestamp_resolution_ns, 1000)
            self.assertEqual((row.source.ip, row.destination.ip), ("192.0.2.1", "198.51.100.2"))

    def test_supported_link_encodings(self):
        ip = bytes(V4 / UDP())
        for link, prefix in ((0, pack("<I", 2)), (108, pack(">I", 2)),
                             (113, bytes(14) + b"\x08\x00"), (276, b"\x08\x00" + bytes(18)),
                             (1, bytes(12) + b"\x81\x00\x00\x01\x08\x00")):
            with self.subTest(link=link):
                run = f"{link:032x}"
                bundle = self.retain([prefix + ip], run=run, link=link)
                row, = load_observations(self.workspace, run, bundle=bundle).observations
                self.assertEqual(row.protocol, "UDP")
                self.assertEqual(row.source.ip, "192.0.2.1")

    def test_rule_compatibility_and_resolution(self):
        frames = [ETH / V4 / TCP(dport=80, flags="S"), ETH / V4 / ICMP(),
                  ETH / V4 / TCP(dport=81, flags="S"),
                  ETH / IP(src="192.0.2.1", dst="198.51.100.3") / TCP(dport=80, flags="S")]
        batch = self.load(self.retain(frames, [BASE, BASE, BASE + 100, BASE + 101]))
        rows = batch.observations
        for rule, kwargs, rule_id, ordinals in (
                (port_scan, dict(min_ports=2), "N03", (1, 3)),
                (dos_like, dict(min_packets=2), "N04", (1, 3)),
                (host_sweep, dict(min_hosts=2), "HOST_SWEEP", (3, 4))):
            with self.subTest(rule=rule_id):
                result = rule.evaluate(rows, window_ns=100, **kwargs)
                finding, = result.candidates
                self.assertEqual((finding.rule_id, finding.observed_value), (rule_id, 2))
                self.assertEqual(finding.status, "NEEDS_REVIEW")
                self.assertEqual(finding.evidence_refs, tuple(f"{batch.capture_id}#packet={n}" for n in ordinals))
                for ref in finding.evidence_refs:
                    self.assertIn(batch.resolve(ref, **self.context), rows)
        self.assertFalse(port_scan.evaluate(rows, min_ports=2, window_ns=99).candidates)
        result = connection_rate.evaluate(rows, min_connections=1, window_ns=100)
        self.assertEqual(result.status, "insufficient_evidence")
        self.assertFalse(result.candidates)

    def test_invalid_references_duplicates_and_conflicting_observations(self):
        batch = self.load(self.retain([ETH / V4 / ICMP(), ETH / V4 / UDP()], scale=1000))
        row, = batch.observations
        batch.verify([row], **self.context)
        ref, = row.evidence_refs
        for invalid in ("opaque", ref + "0", ref[:-1] + "1", ref[:-1] + "02", ref[:-1] + "0"):
            with self.assertRaises(ValueError):
                batch.resolve(invalid, **self.context)
        for rows in ([row, row], [replace(row, timestamp_ns=row.timestamp_ns + 1)],
                     [replace(row, timestamp_ns=row.timestamp_ns + 1000)],
                     [replace(row, timestamp_resolution_ns=1)], [replace(row, observation_id="alias")],
                     [replace(row, evidence_refs=(ref, "opaque"))], [replace(row, source=row.destination)]):
            with self.assertRaises(ValueError):
                batch.verify(rows, **self.context)

    def test_distinct_ordinals_are_distinct_even_at_equal_times(self):
        frames = [ETH / V4 / UDP()] * 2
        rows = self.load(self.retain(frames, [BASE, BASE])).observations
        self.assertNotEqual(rows[0].observation_id, rows[1].observation_id)
        result = dos_like.evaluate(rows + rows, min_packets=2, window_ns=1)
        self.assertEqual(result.evaluated_count, 2)
        self.assertEqual(len(result.candidates[0].evidence_refs), 2)

    def test_exclusions_no_inner_packets_or_padding_as_transport(self):
        frames = [ETH / IP(src="192.0.2.1", dst="198.51.100.2", flags="MF") / UDP(),
                  ETH / IP(src="192.0.2.1", dst="198.51.100.2", frag=1) / TCP(),
                  ETH / V6 / IPv6ExtHdrFragment() / TCP(), ETH / V4 / V6 / TCP(),
                  ETH / V4 / UDP(len=19), ETH / V6 / TCP(dataofs=4), ETH / V4 / TCP(dataofs=15),
                  bytes(ETH / V4 / UDP())[:-1], b"short",
                  ETH / IP(src="192.0.2.1", dst="198.51.100.2", len=20) / TCP()]
        batch = self.load(self.retain(frames))
        self.assertFalse(batch.observations)
        self.assertEqual(batch.exclusions, dict(fragmented=3, unsupported=1, malformed=3, incomplete=3))

    def test_workspace_run_and_capture_isolation(self):
        frames = [ETH / V4 / UDP()]
        bundle = self.retain(frames)
        first = self.load(bundle)
        ref, = first.observations[0].evidence_refs
        for workspace, run_id in ((self.workspace, OTHER), (self.workspace / "other", RUN)):
            other_bundle = self.retain(frames, run=run_id, workspace=workspace)
            other = load_observations(workspace, run_id, bundle=other_bundle)
            self.assertEqual(first.capture_id, other.capture_id)
            with self.assertRaises(ValueError):
                first.resolve(ref, workspace=workspace, run_id=run_id)
            with self.assertRaises(ValueError):
                first.verify(other.observations, **self.context)
        foreign = self.retain([ETH / V6 / UDP()], run="c" * 32)
        with self.assertRaises(ValueError):
            self.load(foreign)
        with self.assertRaises(ValueError):
            first.resolve(foreign["capture"]["capture_id"] + "#packet=1", **self.context)

    def test_path_and_file_aliases(self):
        bundle = self.retain([ETH / V4 / UDP()])
        (self.workspace / OTHER).symlink_to(self.store.parent, target_is_directory=True)
        for run in ("../" + RUN, OTHER, "auth:" + RUN, ""):
            with self.assertRaises(ValueError):
                load_observations(self.workspace, run, bundle=bundle)
        path = self.store / "capture.pcap"
        original = path.rename(self.store / "original")
        path.symlink_to(original)
        with self.assertRaises(ValueError):
            self.load(bundle)
        path.unlink()
        os.link(original, path)
        with self.assertRaises(ValueError):
            self.load(bundle)

    def test_missing_or_changed_evidence(self):
        bundle = self.retain([ETH / V4 / TCP()])
        for name in ("records.json", "manifest.json", "capture.pcap"):
            path = self.store / name
            data = path.read_bytes()
            path.unlink()
            with self.assertRaises(ValueError):
                self.load(bundle)
            path.write_bytes(bytes(len(data)))
            with self.assertRaises(ValueError):
                self.load(bundle)
            path.write_bytes(data)

    def test_login_and_web_auth_cannot_supply_observations(self):
        bundle = self.retain([ETH / V4 / UDP()])
        for invalid in ({"login": "failed"}, dict(bundle, source_kind="web_auth"),
                        dict(bundle, pipeline_version="web-auth-evidence-v1")):
            with self.assertRaises(ValueError):
                self.load(invalid)

    def test_resealed_packet_contradictions(self):
        valid = self.retain(conversation([530]), scale=1000)
        for updates in ({"packet_index": 999}, {"packet_ref": "opaque"}, {"flags": 0},
                        {"protocol": "UDP"}, {"sequence": 999}, {"payload_bytes": False},
                        {"source": {"ip": "192.0.2.99", "port": 40000}},
                        {"timestamp_epoch_ns": BASE + 1},
                        {"timestamp_epoch_ns": BASE + 1000, "timestamp": iso_ns(BASE + 1000, 6),
                         "timestamp_epoch_seconds": "1767225600.000001"}):
            with self.subTest(fields=list(updates)):
                bundle = deepcopy(valid)
                bundle["packets"][0].update(updates)
                self.reseal(bundle)
                with self.assertRaises(ValueError):
                    self.load(bundle)

    def test_resealed_coverage_and_header_contradictions(self):
        valid = self.retain([ETH / V4 / TCP(dport=21)])
        for key in ("duplicate", "missing", "resolution", "count"):
            bundle = deepcopy(valid)
            if key == "duplicate":
                bundle["packets"] *= 2
            elif key == "missing":
                bundle["packets"].clear()
            elif key == "resolution":
                bundle["capture"]["timestamp_resolution"] = "microseconds"
                bundle["packets"][0].update(timestamp=iso_ns(BASE, 6), timestamp_epoch_seconds="1767225600.000000")
            else:
                bundle["capture"]["packet_statistics"]["packets_read"] = 99
            self.reseal(bundle)
            with self.assertRaises(ValueError):
                self.load(bundle)

    def test_malformed_container_even_after_resealing(self):
        frames = [ETH / V4 / UDP()] * 2
        bundle = self.retain(frames)
        raw = capture(frames)
        for malformed in (raw[:-1], raw + b"x", raw[:28] + pack("<I", NS) + raw[32:],
                          raw[:36] + pack("<I", 99) + raw[40:], b"pcapng"):
            self.reseal(bundle, malformed)
            with self.assertRaises(ValueError):
                self.load(bundle)

    def test_resource_limits(self):
        bundle = self.retain([ETH / V6 / TCP()] * 2)
        for limit in ("MAX_CAPTURE_BYTES", "MAX_PACKETS"):
            with patch.object(offline, limit, 1), self.assertRaises(ValueError):
                self.load(bundle)

    def test_retained_ftp_evidence_still_matches_and_is_bounded(self):
        frames = [frame for i in range(30) for frame in conversation([530], port=40000 + i)]
        bundle = self.retain(frames, scale=1000)
        batch = self.load(bundle)
        self.assertEqual(len(batch.observations), len(frames))
        self.assertEqual(bundle["summary"], dict(sessions=30, attempts=30, rule_alerts=2,
                                                pairing_excluded_sessions=0))
        self.assertEqual({event["detection_name"] for event in bundle["events"]
                          if event["category"] == "rule_alert"},
                         {"FTP_LOGIN_SESSION_BURST_V1", "FTP_PASS_FAILURE_BURST_V1"})
        for packet in bundle["packets"]:
            row = batch.resolve(packet["packet_ref"], **self.context)
            self.assertEqual(row.timestamp_ns, packet["timestamp_epoch_ns"])
        with patch.object(offline, "MAX_FTP_PAYLOAD_BYTES", 1), self.assertRaises(ValueError):
            self.load(bundle)

    def test_historical_float_records_stay_unchanged(self):
        bundle = self.retain(conversation([530]))
        del bundle["capture"]["timestamp_resolution"]
        for packet in bundle["packets"]:
            seconds = packet.pop("timestamp_epoch_ns") / NS
            packet.update(timestamp_epoch_seconds=repr(seconds),
                          timestamp=datetime.fromtimestamp(seconds, timezone.utc).isoformat())
        self.reseal(bundle)
        before = (self.store / "records.json").read_bytes()
        rows = self.load(DirectoryStore(self.store).load()).observations
        self.assertEqual([row.timestamp_ns for row in rows], list(range(BASE, BASE + 9)))
        self.assertEqual((self.store / "records.json").read_bytes(), before)
        self.assertNotIn("timestamp_resolution", bundle["capture"])
