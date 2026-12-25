"""Offline evidence integration tests; no traffic sent and no models loaded."""

import copy
import json
from pathlib import Path
import shutil
import struct
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

from ml.pipeline.offline import process_capture, run, ROOT
from ml.pipeline.schema import encode, make_event, validate, digest
from ml.pipeline.store import DirectoryStore, file_sha256
from ml.peelsight.capture import CaptureError, MAGIC, inspect_pcap


def conversation(outcomes, port=40000):
    """Real PCAP fixture with known command/reply ordering and disposable payloads."""
    packets, sequence = [], [101, 501]

    def add(direction, flags, payload=b"", seq=None):
        src, dst = ("192.0.2.1", "192.0.2.2") if direction == 0 else ("192.0.2.2", "192.0.2.1")
        frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst)
        frame /= TCP(sport=port if direction == 0 else 21, dport=21 if direction == 0 else port,
                     seq=sequence[direction] if seq is None else seq, flags=flags)
        if payload:
            frame /= Raw(payload)
        frame.time = 1767225600 + .1 * len(packets)
        packets.append(frame)
        sequence[direction] += len(payload)

    add(0, "S", seq=100)
    add(1, "SA", seq=500)
    add(1, "PA", b"220 Ready\r\n")
    for code in outcomes:
        add(0, "PA", b"USER disposable\r\n")
        add(1, "PA", b"331 Password\r\n")
        add(0, "PA", b"PASS secret-fixture\r\n")
        add(1, "PA", f"{code} Reply\r\n".encode())
    add(0, "PA", b"QUIT\r\n")
    add(1, "PA", b"221 Bye\r\n")
    return packets


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nids-pipeline-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pcap = self.root / "input.pcap"
        wrpcap(str(self.pcap), conversation([530] * 5 + [230]))
        self.bundle = process_capture(self.pcap)

    def test_observations_and_attempt_rule(self):
        self.assertEqual(self.bundle["summary"], dict(sessions=1, attempts=6,
                         pairing_excluded_sessions=0, rule_alerts=1))
        observed = [e for e in self.bundle["events"] if e["event_type"] == "ftp_authentication_attempt"]
        self.assertEqual([e["details"]["outcome"] for e in observed], ["failure"] * 5 + ["success"])
        self.assertTrue(all(e["category"] == "observed_fact" for e in observed))
        alerts = [e for e in self.bundle["events"] if e["category"] == "rule_alert"]
        self.assertEqual(alerts[0]["detection_name"], "FTP_PASS_FAILURE_BURST_V1")
        self.assertIsNone(alerts[0]["severity"])
        self.assertIsNone(alerts[0]["confidence"])
        self.assertEqual(alerts[0]["details"]["status"], "NEEDS_REVIEW")

    def test_stable_ids_ignore_capture_path(self):
        renamed = self.root / "renamed.pcap"
        shutil.copyfile(self.pcap, renamed)
        other = process_capture(renamed)
        self.assertEqual([e["event_id"] for e in self.bundle["events"]],
                         [e["event_id"] for e in other["events"]])
        self.assertEqual(self.bundle["capture"]["capture_id"], other["capture"]["capture_id"])
        self.assertNotEqual(self.bundle["capture"]["original_path"], other["capture"]["original_path"])

    def test_alert_to_attempt_to_session_to_packets(self):
        by_id = {e["event_id"]: e for e in self.bundle["events"]}
        alert = next(e for e in by_id.values() if e["category"] == "rule_alert")
        self.assertEqual(len(alert["evidence_refs"]), 5)
        for ref in alert["evidence_refs"]:
            observed = by_id[ref]
            session = by_id[observed["session_ref"]]
            self.assertEqual(session["event_type"], "ftp_session")
            self.assertTrue(all("#packet=" in p for p in session["evidence_refs"]))
            self.assertTrue(all(p.startswith(self.bundle["capture"]["capture_id"]) for p in session["evidence_refs"]))

    def test_original_packet_ordinals_include_unsupported_packets(self):
        path = self.root / "mixed.pcap"
        unrelated = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP() / UDP()
        wrpcap(str(path), [unrelated] + conversation([530]))
        bundle = process_capture(path)
        self.assertEqual(bundle["packets"][0]["packet_index"], 2)
        self.assertEqual(bundle["capture"]["packet_statistics"]["packets_read"], len(bundle["packets"]) + 1)

    def test_no_credentials_in_json_but_raw_preserved(self):
        self.assertNotIn("secret-fixture", encode(self.bundle).decode())
        self.assertNotIn("disposable", encode(self.bundle).decode())
        out = self.root / "store"
        result = run(self.pcap, out)
        self.assertEqual(result, self.bundle)
        self.assertEqual((out / "capture.pcap").read_bytes(), self.pcap.read_bytes())

    def test_provenance_and_timing(self):
        self.assertEqual(self.bundle["capture"]["sha256"], file_sha256(self.pcap))
        for event in self.bundle["events"]:
            self.assertTrue(event["provenance"]["source_sha256"])
            for path, checksum in event["provenance"]["source_sha256"].items():
                self.assertEqual(file_sha256(ROOT / path), checksum)
            self.assertIsNone(event["original_timezone"])
        auth = next(e for e in self.bundle["events"] if e["event_type"] == "ftp_authentication_attempt")
        self.assertTrue(auth["timestamp"].endswith("+00:00"))
        self.assertTrue(auth["original_timestamp"])
        self.assertEqual(auth["clock_quality"], "capture_clock_unverified")

    def test_complete_container_required_before_publication(self):
        raw = self.pcap.read_bytes()
        self.assertGreater(inspect_pcap(self.pcap)["packet_count"], 0)
        store = self.root / "intact"
        self.assertEqual(run(self.pcap, store), self.bundle)
        self.assertEqual(file_sha256(store / "capture.pcap"), file_sha256(self.pcap))
        endian, scale = MAGIC[raw[:4]]

        def replace_word(offset, value):
            return raw[:offset] + struct.pack(endian + "I", value) + raw[offset + 4:]

        for name, data in {
            "short": raw[:-1], "extra": raw + b"x", "header": raw[:23],
            "fraction": replace_word(28, 1_000_000_000 // scale),
            "wire": replace_word(36, 0), "snaplen": replace_word(16, 1),
            "truncated": replace_word(36, 5000), "zero": replace_word(32, 0),
        }.items():
            with self.subTest(case=name):
                path = self.root / (name + ".pcap")
                path.write_bytes(data)
                with self.assertRaises(CaptureError):
                    inspect_pcap(path)
                with self.assertRaises(ValueError):
                    run(path, self.root / name)
                self.assertFalse((self.root / name).exists())

    def test_serialization_and_reload_without_original(self):
        out = self.root / "store"
        DirectoryStore(out).save(self.bundle, self.pcap)
        self.pcap.unlink()
        self.assertEqual(DirectoryStore(out).load(), self.bundle)
        self.assertEqual(json.loads(encode(self.bundle)), self.bundle)

    def test_tampered_records_rejected(self):
        out = self.root / "store"
        DirectoryStore(out).save(self.bundle, self.pcap)
        (out / "records.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "records digest"):
            DirectoryStore(out).load()

    def test_tampered_capture_rejected(self):
        out = self.root / "store"
        DirectoryStore(out).save(self.bundle, self.pcap)
        (out / "capture.pcap").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "raw capture digest"):
            DirectoryStore(out).load()

    def test_refuse_overwrite_and_changed_source(self):
        out = self.root / "store"
        run(self.pcap, out)
        with self.assertRaises(FileExistsError):
            run(self.pcap, out)
        self.pcap.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Capture changed"):
            DirectoryStore(self.root / "other").save(self.bundle, self.pcap)

    def test_dangling_alert_reference_rejected(self):
        bad = copy.deepcopy(self.bundle)
        alert = next(e for e in bad["events"] if e["category"] == "rule_alert")
        alert["evidence_refs"] = ["event:missing"]
        alert["event_id"] = "event:" + digest({k: v for k, v in alert.items() if k != "event_id"})
        with self.assertRaisesRegex(ValueError, "Dangling"):
            validate(bad)

    def test_bad_schema_or_identity_rejected(self):
        for mode in ("schema", "identity"):
            bad = copy.deepcopy(self.bundle)
            if mode == "schema":
                bad["schema_version"] = "unknown"
            else:
                bad["events"][0]["details"]["session"] = 999
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                validate(bad)

    def test_no_model_loading_and_explicit_blocked_status(self):
        with patch("joblib.load", side_effect=AssertionError("Must never load a model")):
            bundle = process_capture(self.pcap)
        self.assertEqual(bundle["ml"]["status"], "pcap_unvalidated")
        self.assertFalse(bundle["ml"]["inference_attempted"])
        self.assertIsNone(bundle["ml"]["prediction"])
        status = next(e for e in bundle["events"] if e["detection_source"] == "ml")
        self.assertEqual(status["category"], "pipeline_status")
        bad = copy.deepcopy(bundle)
        bad["ml"]["prediction"] = "BENIGN"
        with self.assertRaisesRegex(ValueError, "ML must remain blocked"):
            validate(bad)

    def test_unsupported_traffic_is_not_benign(self):
        path = self.root / "udp.pcap"
        wrpcap(str(path), [Ether()/IP()/UDP()])
        bundle = process_capture(path)
        self.assertEqual(bundle["summary"]["attempts"], 0)
        self.assertTrue(any(e["event_type"] == "unsupported_traffic" for e in bundle["events"]))
        self.assertEqual(bundle["ml"]["status"], "pcap_unvalidated")

    def test_incomplete_session_has_explicit_exclusion(self):
        path = self.root / "incomplete.pcap"
        wrpcap(str(path), conversation([530])[1:])
        bundle = process_capture(path)
        self.assertEqual(bundle["summary"]["pairing_excluded_sessions"], 1)
        self.assertEqual(bundle["summary"]["rule_alerts"], 0)
        self.assertTrue(any(e["event_type"] == "ftp_pairing_excluded" for e in bundle["events"]))

    def test_existing_real_capture(self):
        path = ROOT / "data/pcap/bruteforce.pcap"
        if not path.exists():
            self.skipTest("Local PCAP fixture missing")
        bundle = process_capture(path)
        self.assertEqual(bundle["summary"], dict(sessions=30, attempts=30,
                         pairing_excluded_sessions=0, rule_alerts=2))
        self.assertEqual(len(bundle["events"]), 63)
        self.assertEqual({e["detection_name"] for e in bundle["events"] if e["category"] == "rule_alert"},
                         {"FTP_PASS_FAILURE_BURST_V1", "FTP_LOGIN_SESSION_BURST_V1"})

    def test_five_sessions_support_both_rules_without_merging_alerts(self):
        path = self.root / "five-sessions.pcap"
        packets = []
        for i in range(5):
            packets.extend(conversation([530], port=40000 + i))
        wrpcap(str(path), packets)
        bundle = process_capture(path)
        self.assertEqual(bundle["summary"]["sessions"], 5)
        self.assertEqual(bundle["summary"]["rule_alerts"], 2)
        session_alert = next(e for e in bundle["events"] if e["detection_name"] == "FTP_LOGIN_SESSION_BURST_V1")
        self.assertEqual(len(session_alert["evidence_refs"]), 5)
        self.assertEqual(session_alert["timing_basis"], "session_end_proxy")
        by_id = {e["event_id"]: e for e in bundle["events"]}
        self.assertTrue(all(by_id[ref]["event_type"] == "ftp_session" for ref in session_alert["evidence_refs"]))

    def test_saved_capture_scenarios(self):
        base = ROOT / "ml/results/localhost_ftp"
        runs = (base / "20260923T174916_687756Z", base / "20260923T175935_819561Z")
        expected = {
            "successful_logins": (10, 10, 0, 0),
            "few_login_mistakes": (3, 3, 0, 0),
            "rapid_failure_burst": (10, 10, 1, 1),
            "slow_failures": (5, 5, 0, 0),
            "multiple_failures_one_connection": (1, 10, 0, 1),
            "two_failures_then_success": (1, 3, 0, 0),
            "five_failures_then_success": (1, 6, 0, 1),
        }
        for name, (sessions, attempts, session_alerts, attempt_alerts) in expected.items():
            path = next((p / name / "capture.pcap" for p in runs if (p / name / "capture.pcap").exists()), None)
            if path is None:
                self.skipTest("Local saved capture fixtures are required")
            with self.subTest(scenario=name):
                bundle = process_capture(path)
                self.assertEqual(bundle["summary"]["sessions"], sessions)
                self.assertEqual(bundle["summary"]["attempts"], attempts)
                self.assertEqual(bundle["summary"]["pairing_excluded_sessions"], 0)
                self.assertEqual(sum(e["detection_name"] == "FTP_LOGIN_SESSION_BURST_V1" for e in bundle["events"]), session_alerts)
                self.assertEqual(sum(e["detection_name"] == "FTP_PASS_FAILURE_BURST_V1" for e in bundle["events"]), attempt_alerts)

    def test_cross_parser_disagreement_refuses_persistence(self):
        from ml.pipeline import offline
        original = offline.attempts.extract

        def conflicting(records):
            events, excluded, count = original(records)
            events[0]["client_port"] += 1
            return events, excluded, count

        out = self.root / "invalid-store"
        with patch.object(offline.attempts, "extract", side_effect=conflicting):
            with self.assertRaisesRegex(ValueError, "evidence links refused"):
                run(self.pcap, out)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
