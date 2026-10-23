"""Observable extraction uses verified incident evidence without enrichment."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import Ether, IP, IPv6, TCP, wrpcap

from ml.pipeline.offline import run, ROOT
from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.pipeline.test_offline import conversation
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.observables import ObservableExtractor, normalize


class ObservableTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nids-observables-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pcap = self.root / "input.pcap"
        packets = []
        for number in range(5):
            packets.extend(conversation([530], port=40000 + number))
        wrpcap(str(self.pcap), packets)
        self.evidence = self.root / "evidence"
        run(self.pcap, self.evidence)
        self.repository = IncidentRepository.create(self.evidence, self.root / "incidents")
        self.identity = self.repository.list_incidents()[0]["incident_id"]
        self.extractor = ObservableExtractor(self.repository)

    def extract(self):
        return self.extractor.extract(self.identity)

    def test_network_and_ftp_values_are_observed_candidates(self):
        collection = self.extract()
        values = {(c["observable_type"], c["normalized_value"]) for c in collection["candidates"]}
        self.assertEqual({v for k, v in values if k == "ip_address"}, {"192.0.2.1", "192.0.2.2"})
        self.assertEqual({v for k, v in values if k == "port"}, {21, 40000, 40001, 40002, 40003, 40004})
        self.assertIn(("protocol", "FTP/TCP"), values)
        self.assertIn(("ftp_reply_code", 530), values)
        self.assertIn(("ftp_authentication_outcome", "failure"), values)
        self.assertEqual(sum(k == "session_identifier" for k, _ in values), 5)
        self.assertEqual(len(collection["candidates"]), 16)
        for candidate in collection["candidates"]:
            self.assertEqual(candidate["status"], "observed")
            self.assertEqual(candidate["classification"], "ioc_candidate")
            self.assertEqual(candidate["maliciousness"], "not_assessed")
            self.assertIsNone(candidate["confidence"])

    def test_normalization(self):
        self.assertEqual(normalize("ip_address", " 2001:0DB8:0000:0000::0001 "), "2001:db8::1")
        self.assertEqual(normalize("ip_address", "192.0.2.1"), "192.0.2.1")
        self.assertEqual(normalize("port", "00021"), 21)
        self.assertEqual(normalize("protocol", " ftp/tcp "), "FTP/TCP")
        self.assertEqual(normalize("ftp_reply_code", "530"), 530)

    def test_invalid_or_unsupported_normalizations_rejected(self):
        bad = [("ip_address", "example.com"), ("ip_address", "999.1.1.1"),
               ("ip_address", "fe80::1%en0"), ("port", True), ("port", 65536),
               ("port", -1), ("port", 21.5), ("port", "21/tcp"),
               ("protocol", "malicious"), ("domain", "example.com"),
               ("ftp_reply_code", 999), ("ftp_authentication_outcome", "attacker")]
        for kind, value in bad:
            with self.subTest(kind=kind, value=value), self.assertRaises(ValueError):
                normalize(kind, value)

    def test_dedup_preserves_all_events_sessions_and_occurrences(self):
        collection = self.extract()
        candidates = [c for c in collection["candidates"] if c["observable_type"] == "port" and c["normalized_value"] == 21]
        self.assertEqual(len(candidates), 1)
        candidate = candidates[0]
        self.assertEqual(len(candidate["source_session_ids"]), 5)
        self.assertEqual(len(candidate["source_event_ids"]), 10)
        self.assertEqual(len(candidate["occurrences"]), 10)
        self.assertEqual(candidate["endpoint_roles"], ["destination"])

    def test_timestamp_bounds_and_reply_times(self):
        investigation = Investigator(self.repository).investigate(self.identity)
        collection = self.extract()
        endpoint = next(c for c in collection["candidates"] if c["observable_type"] == "ip_address")
        self.assertEqual(endpoint["first_observed"], min(s["details"]["first_seen_utc"] for s in investigation["sessions"]))
        self.assertEqual(endpoint["last_observed"], max(s["details"]["last_seen_utc"] for s in investigation["sessions"]))
        self.assertTrue(any("interval_bounds" in t for t in endpoint["timestamp_basis"]))
        reply = next(c for c in collection["candidates"] if c["observable_type"] == "ftp_reply_code")
        self.assertEqual(reply["first_observed"], min(e["timestamp"] for e in investigation["observations"]))
        self.assertEqual(reply["last_observed"], max(e["timestamp"] for e in investigation["observations"]))
        self.assertEqual(reply["timestamp_basis"], ["reply_line_completion_capture_time"])

    def test_complete_incident_event_session_packet_capture_provenance(self):
        investigation = Investigator(self.repository).investigate(self.identity)
        events = {e["event_id"]: e for e in investigation["sessions"] + investigation["observations"]}
        packets = {p["packet_ref"] for p in investigation["packets"]}
        sessions = {s["event_id"] for s in investigation["sessions"]}
        for candidate in self.extract()["candidates"]:
            self.assertEqual(candidate["incident_id"], self.identity)
            self.assertTrue(set(candidate["source_event_ids"]) <= events.keys())
            self.assertTrue(set(candidate["source_session_ids"]) <= sessions)
            self.assertTrue(packets & set(candidate["source_evidence_refs"]))
            self.assertIn(investigation["capture"]["capture_id"], candidate["capture_refs"])
            self.assertEqual(candidate["original_capture_reference"]["sha256"], file_sha256(self.pcap))
            self.assertTrue(candidate["provenance"]["extractor_source_sha256"])
            for occurrence in candidate["occurrences"]:
                event = events[occurrence["source_event_id"]]
                value = event
                for field in occurrence["field"].split("."):
                    value = value[field]
                self.assertEqual(value, occurrence["raw_value"])
                self.assertEqual(normalize(candidate["observable_type"], value), candidate["normalized_value"])

    def test_deterministic_ids_and_order_independence(self):
        first = self.extract()
        result = Investigator(self.repository).investigate(self.identity)
        result["sessions"].reverse()
        result["observations"].reverse()
        with patch.object(self.extractor.investigator, "investigate", return_value=result):
            second = self.extract()
        self.assertEqual(first, second)
        self.assertEqual(len({c["observable_id"] for c in first["candidates"]}), len(first["candidates"]))

    def test_ignores_alert_notes_and_unstructured_hostname_strings(self):
        result = Investigator(self.repository).investigate(self.identity)
        result["alerts"][0]["details"]["note"] = "malicious.example 203.0.113.88 password secret-fixture"
        result["incident"]["hypotheses"] = ["198.51.100.9"]
        with patch.object(self.extractor.investigator, "investigate", return_value=result):
            collection = self.extract()
        text = encode(collection).decode()
        self.assertNotIn("203.0.113.88", text)
        self.assertNotIn("malicious.example", text)
        self.assertNotIn("secret-fixture", text)
        self.assertFalse(any(c["observable_type"] == "domain" for c in collection["candidates"]))

    def test_unverified_query_rejected(self):
        result = Investigator(self.repository).investigate(self.identity)
        result["integrity"]["verified"] = False
        with patch.object(self.extractor.investigator, "investigate", return_value=result):
            with self.assertRaisesRegex(ValueError, "requires verified"):
                self.extract()

    def test_missing_packet_provenance_omits_candidates(self):
        result = Investigator(self.repository).investigate(self.identity)
        result["packets"] = []
        with patch.object(self.extractor.investigator, "investigate", return_value=result):
            collection = self.extract()
        self.assertEqual(collection["candidates"], [])
        self.assertTrue(collection["omissions"])

    def test_invalid_typed_values_omitted(self):
        result = Investigator(self.repository).investigate(self.identity)
        for event in result["sessions"] + result["observations"]:
            event["source"]["ip"] = "not-an-ip"
            event["source"]["port"] = 90000
        with patch.object(self.extractor.investigator, "investigate", return_value=result):
            collection = self.extract()
        self.assertFalse(any(c["normalized_value"] in ("not-an-ip", 90000) for c in collection["candidates"]))
        self.assertTrue(collection["omissions"])

    def test_persistence_reload_and_investigation_api(self):
        saved = self.repository.save_observables(self.identity)
        self.assertEqual(saved, self.repository.load_observables(self.identity))
        self.assertEqual(saved, Investigator(self.repository).observables(self.identity, persisted=True))
        self.assertEqual(saved, Investigator(self.repository).observables(self.identity))
        self.assertEqual(saved, self.repository.save_observables(self.identity))

    def test_lifecycle_does_not_invalidate_evidence_candidates(self):
        before = self.repository.save_observables(self.identity)
        self.repository.set_status(self.identity, "REVIEWED")
        self.assertEqual(before, self.repository.load_observables(self.identity))

    def test_tampered_observable_file_rejected(self):
        self.repository.save_observables(self.identity)
        path = next(self.repository.directory.glob("observables-v1-*.json"))
        wrapper = json.loads(path.read_bytes())
        wrapper["collection"]["candidates"][0]["maliciousness"] = "confirmed"
        path.write_bytes(encode(wrapper))
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.repository.load_observables(self.identity)

    def test_rehashed_fabricated_observable_rejected(self):
        self.repository.save_observables(self.identity)
        path = next(self.repository.directory.glob("observables-v1-*.json"))
        wrapper = json.loads(path.read_bytes())
        wrapper["collection"]["candidates"][0]["normalized_value"] = "fabricated"
        wrapper["sha256"] = digest(wrapper["collection"])
        path.write_bytes(encode(wrapper))
        with self.assertRaisesRegex(ValueError, "does not match verified"):
            self.repository.load_observables(self.identity)

    def test_tampered_raw_capture_blocks_saved_and_fresh_extraction(self):
        self.repository.save_observables(self.identity)
        (self.evidence / "capture.pcap").write_bytes(b"tampered")
        for function in (self.extract, lambda: self.repository.load_observables(self.identity)):
            with self.assertRaisesRegex(ValueError, "raw capture digest"):
                function()

    def test_unknown_incident_rejected(self):
        with self.assertRaises(KeyError):
            self.extractor.extract("incident:unknown")

    def test_no_model_loading_and_source_artifacts_unchanged(self):
        paths = list(self.evidence.iterdir()) + list(self.repository.directory.glob("revision-*.json"))
        before = {p: file_sha256(p) for p in paths}
        with patch("joblib.load", side_effect=AssertionError("No ML loading allowed")):
            collection = self.repository.save_observables(self.identity)
        self.assertEqual(collection["ml"]["status"], "pcap_unvalidated")
        self.assertFalse(collection["ml"]["inference_attempted"])
        self.assertEqual(before, {p: file_sha256(p) for p in paths})

    def test_existing_real_incident(self):
        path = ROOT / "data/pcap/bruteforce.pcap"
        if not path.exists():
            self.skipTest("Local PCAP fixture required")
        evidence = self.root / "real-evidence"
        run(path, evidence)
        repository = IncidentRepository.create(evidence, self.root / "real-incidents")
        identity = repository.list_incidents()[0]["incident_id"]
        collection = ObservableExtractor(repository).extract(identity)
        self.assertEqual(len(collection["candidates"]), 16)
        addresses = {c["normalized_value"] for c in collection["candidates"] if c["observable_type"] == "ip_address"}
        self.assertEqual(addresses, {"192.168.56.1", "192.168.56.101"})
        ports = {c["normalized_value"] for c in collection["candidates"] if c["observable_type"] == "port"}
        self.assertEqual(ports, {21, 54017, 54018, 54019, 54020, 54021})

    def test_successful_recovery_is_preserved_as_observation(self):
        path = self.root / "recovery.pcap"
        wrpcap(str(path), conversation([530] * 5 + [230]))
        evidence = self.root / "recovery-evidence"
        run(path, evidence)
        repository = IncidentRepository.create(evidence, self.root / "recovery-incidents")
        identity = repository.list_incidents()[0]["incident_id"]
        collection = ObservableExtractor(repository).extract(identity)
        values = {(c["observable_type"], c["normalized_value"]) for c in collection["candidates"]}
        self.assertIn(("ftp_reply_code", 230), values)
        self.assertIn(("ftp_authentication_outcome", "success"), values)
        self.assertIn(("ftp_reply_code", 530), values)

    def test_real_ipv6_packet_evidence_normalizes_addresses(self):
        packets = []
        for frame in conversation([530] * 5):
            client = frame[IP].src == "192.0.2.1"
            packet = Ether(src=frame.src, dst=frame.dst) / IPv6(
                src="2001:0DB8::0001" if client else "2001:0DB8::0002",
                dst="2001:0DB8::0002" if client else "2001:0DB8::0001") / frame[TCP].copy()
            packet.time = frame.time
            packets.append(packet)
        path = self.root / "ipv6.pcap"
        wrpcap(str(path), packets)
        evidence = self.root / "ipv6-evidence"
        run(path, evidence)
        repository = IncidentRepository.create(evidence, self.root / "ipv6-incidents")
        identity = repository.list_incidents()[0]["incident_id"]
        collection = ObservableExtractor(repository).extract(identity)
        addresses = {c["normalized_value"] for c in collection["candidates"] if c["observable_type"] == "ip_address"}
        self.assertEqual(addresses, {"2001:db8::1", "2001:db8::2"})


if __name__ == "__main__":
    unittest.main()
