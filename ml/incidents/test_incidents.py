"""Deterministic correlation, lifecycle persistence and verified evidence retrieval."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import IP, wrpcap

from ml.pipeline.offline import run, ROOT
from ml.pipeline.schema import make_event, digest, encode
from ml.pipeline.store import DirectoryStore, file_sha256
from ml.pipeline.test_offline import conversation
from ml.incidents.correlation import correlate
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator


class IncidentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nids-incident-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pcap = self.root / "input.pcap"
        packets = []
        for number in range(5):
            packets.extend(conversation([530], port=40000 + number))
        wrpcap(str(self.pcap), packets)
        self.evidence = self.root / "evidence"
        self.bundle = run(self.pcap, self.evidence)

    def repository(self):
        return IncidentRepository.create(self.evidence, self.root / "incidents")

    def add_fixture_alert(self, bundle, session, name):
        """Explicit test-only alert, not a new detector or production rule."""
        alert = make_event(capture_id=bundle["capture"]["capture_id"], event_type="rule_alert",
                           category="rule_alert", detection_source="rule", detection_name=name,
                           timestamp=session["timestamp"], source=dict(ip=session["source"]["ip"], port=None),
                           destination=session["destination"], protocol=session["protocol"],
                           evidence_refs=[session["event_id"]], details=dict(status="NEEDS_REVIEW"),
                           provenance=dict(fixture="test-only correlation input"))
        bundle["events"].append(alert)
        return alert

    def test_related_rules_merge_by_shared_session_evidence(self):
        incidents = correlate(self.bundle)
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertEqual(len(incident["alert_ids"]), 2)
        self.assertEqual(len(incident["related_session_ids"]), 5)
        self.assertEqual(len(incident["related_event_ids"]), 12)
        self.assertEqual(len(incident["correlations"]["edges"]), 1)
        self.assertEqual(incident["hypotheses"], [])
        self.assertEqual(incident["analyst_decisions"], [])
        self.assertIsNone(incident["created_at"])

    def test_deterministic_order_independent_ids(self):
        other = copy.deepcopy(self.bundle)
        other["events"].reverse()
        other["packets"].reverse()
        self.assertEqual(correlate(other), correlate(self.bundle))
        first = correlate(self.bundle)[0]
        self.assertEqual(first["incident_id"], correlate(self.bundle)[0]["incident_id"])

    def test_same_endpoints_and_time_without_shared_session_do_not_merge(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["events"] = [e for e in bundle["events"] if e["category"] != "rule_alert"]
        sessions = [e for e in bundle["events"] if e["event_type"] == "ftp_session"]
        self.add_fixture_alert(bundle, sessions[0], "FIXTURE_A")
        self.add_fixture_alert(bundle, sessions[0], "FIXTURE_B")
        self.add_fixture_alert(bundle, sessions[1], "FIXTURE_C")
        result = correlate(bundle)
        self.assertEqual(len(result), 2)
        self.assertEqual(sorted(len(i["alert_ids"]) for i in result), [1, 2])
        self.assertFalse(set(result[0]["related_session_ids"]) & set(result[1]["related_session_ids"]))

    def test_different_endpoints_are_separate(self):
        packets = conversation([530] * 5, port=45000)
        more = conversation([530] * 5, port=46000)
        for packet in more:
            if packet[IP].src == "192.0.2.2":
                packet[IP].src = "192.0.2.3"
            if packet[IP].dst == "192.0.2.2":
                packet[IP].dst = "192.0.2.3"
        path = self.root / "endpoints.pcap"
        wrpcap(str(path), packets + more)
        bundle = run(path, self.root / "more-evidence")
        result = correlate(bundle)
        self.assertEqual(len(result), 2)
        self.assertNotEqual(result[0]["incident_id"], result[1]["incident_id"])

    def test_different_captures_have_distinct_incident_ids(self):
        path = self.root / "other.pcap"
        packets = conversation([530] * 5)
        wrpcap(str(path), packets)
        other = run(path, self.root / "other-evidence")
        self.assertNotEqual(correlate(other)[0]["incident_id"], correlate(self.bundle)[0]["incident_id"])

    def test_no_alerts_no_incidents(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["events"] = [e for e in bundle["events"] if e["category"] != "rule_alert"]
        self.assertEqual(correlate(bundle), [])

    def test_persistence_reload_and_original_capture_removal(self):
        repository = self.repository()
        first = repository.list_incidents()
        self.pcap.unlink()
        self.assertEqual(IncidentRepository(repository.directory).list_incidents(), first)
        result = Investigator(repository).investigate(first[0]["incident_id"])
        self.assertTrue(Path(result["stored_capture_path"]).exists())
        self.assertTrue(result["integrity"]["verified"])

    def test_investigation_complete_chain_and_provenance(self):
        repository = self.repository()
        incident = repository.list_incidents()[0]
        result = Investigator(repository).investigate(incident["incident_id"])
        self.assertEqual(len(result["alerts"]), 2)
        self.assertEqual(len(result["sessions"]), 5)
        self.assertEqual(len(result["observations"]), 5)
        originals = {e["event_id"]: e for e in self.bundle["events"]}
        for event in result["alerts"] + result["observations"] + result["sessions"]:
            self.assertEqual(event, originals[event["event_id"]])
        nodes = {incident["incident_id"], self.bundle["capture"]["capture_id"]}
        nodes.update(incident["related_event_ids"])
        nodes.update(p["packet_ref"] for p in result["packets"])
        self.assertTrue(all(e["source"] in nodes and e["target"] in nodes for e in result["evidence_chain"]))
        self.assertEqual(result["capture"], self.bundle["capture"])
        self.assertEqual(result["integrity"]["capture_sha256"], file_sha256(self.pcap))
        json.dumps(result, allow_nan=False)
        self.assertNotIn("secret-fixture", encode(result).decode())

    def test_lifecycle_retains_id_evidence_and_history(self):
        repository = self.repository()
        incident = repository.list_incidents()[0]
        identity = incident["incident_id"]
        repository.set_status(identity, "REVIEWED")
        closed = repository.set_status(identity, "CLOSED")
        self.assertEqual(closed["incident_id"], identity)
        self.assertEqual(closed["related_event_ids"], incident["related_event_ids"])
        reloaded = repository.list_incidents()[0]
        self.assertEqual(reloaded["status"], "CLOSED")
        self.assertEqual([h["status"] for h in reloaded["lifecycle_history"]], ["OPEN", "REVIEWED", "CLOSED"])
        self.assertEqual(len(list(repository.directory.glob("revision-*.json"))), 3)
        self.assertTrue(Investigator(repository).investigate(identity)["integrity"]["verified"])
        self.assertEqual(reloaded["analyst_decisions"], [])

    def test_lifecycle_rejects_skips_reopening_or_unknown_incident(self):
        repository = self.repository()
        identity = repository.list_incidents()[0]["incident_id"]
        for status in ("CLOSED", "OPEN", "APPROVED"):
            with self.subTest(status=status), self.assertRaises(ValueError):
                repository.set_status(identity, status)
        with self.assertRaises(KeyError):
            repository.set_status("incident:unknown", "REVIEWED")
        with self.assertRaises(KeyError):
            Investigator(repository).investigate("incident:unknown")

    def test_incident_tamper_rejected(self):
        repository = self.repository()
        path = repository.directory / "revision-00000000.json"
        data = json.loads(path.read_text())
        data["snapshot"]["incidents"][0]["status"] = "CLOSED"
        path.write_bytes(encode(data))
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            repository.load()

    def test_rehashed_but_invalid_membership_rejected(self):
        repository = self.repository()
        path = repository.directory / "revision-00000000.json"
        data = json.loads(path.read_text())
        data["snapshot"]["incidents"][0]["related_event_ids"].pop()
        data["sha256"] = digest(data["snapshot"])
        path.write_bytes(encode(data))
        with self.assertRaisesRegex(ValueError, "evidence/provenance mismatch"):
            repository.load()

    def test_raw_capture_tamper_blocks_query(self):
        repository = self.repository()
        identity = repository.list_incidents()[0]["incident_id"]
        (self.evidence / "capture.pcap").write_bytes(b"altered")
        with self.assertRaisesRegex(ValueError, "raw capture digest"):
            Investigator(repository).investigate(identity)

    def test_records_tamper_blocks_query(self):
        repository = self.repository()
        (self.evidence / "records.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "records digest"):
            repository.load()

    def test_revision_chain_gap_rejected(self):
        repository = self.repository()
        identity = repository.list_incidents()[0]["incident_id"]
        repository.set_status(identity, "REVIEWED")
        (repository.directory / "revision-00000000.json").unlink()
        with self.assertRaisesRegex(ValueError, "Missing"):
            repository.load()

    def test_evidence_unchanged_and_no_model_loading(self):
        before = {p.name: file_sha256(p) for p in self.evidence.iterdir()}
        with patch("joblib.load", side_effect=AssertionError("No models may be loaded")):
            repository = self.repository()
            identity = repository.list_incidents()[0]["incident_id"]
            result = Investigator(repository).investigate(identity)
        self.assertEqual(result["ml"]["status"], "pcap_unvalidated")
        self.assertIsNone(result["ml"]["prediction"])
        self.assertFalse(result["ml"]["inference_attempted"])
        self.assertEqual(before, {p.name: file_sha256(p) for p in self.evidence.iterdir()})

    def test_refuse_repository_overwrite(self):
        repository = self.repository()
        with self.assertRaises(FileExistsError):
            IncidentRepository.create(self.evidence, repository.directory)

    def test_endpoint_context_mismatch_is_rejected(self):
        bundle = copy.deepcopy(self.bundle)
        alert = next(e for e in bundle["events"] if e["category"] == "rule_alert")
        alert["source"]["ip"] = "192.0.2.99"
        alert["event_id"] = "event:" + digest({k: v for k, v in alert.items() if k != "event_id"})
        with self.assertRaisesRegex(ValueError, "context disagrees"):
            correlate(bundle)

    def test_persist_empty_incident_collection(self):
        pcap = self.root / "successful.pcap"
        wrpcap(str(pcap), conversation([230]))
        evidence = self.root / "success-evidence"
        run(pcap, evidence)
        repository = IncidentRepository.create(evidence, self.root / "empty-incidents")
        self.assertEqual(repository.list_incidents(), [])

    def test_transitive_components_keep_explicit_relationship_edges(self):
        bundle = copy.deepcopy(self.bundle)
        bundle["events"] = [e for e in bundle["events"] if e["category"] != "rule_alert"]
        sessions = [e for e in bundle["events"] if e["event_type"] == "ftp_session"]
        self.add_fixture_alert(bundle, sessions[0], "FIXTURE_A")
        bridge = self.add_fixture_alert(bundle, sessions[0], "FIXTURE_BRIDGE")
        bridge["evidence_refs"].append(sessions[1]["event_id"])
        bridge["event_id"] = "event:" + digest({k: v for k, v in bridge.items() if k != "event_id"})
        self.add_fixture_alert(bundle, sessions[1], "FIXTURE_B")
        result = correlate(bundle)
        self.assertEqual(len(result), 1)
        self.assertEqual(len(result[0]["alert_ids"]), 3)
        self.assertEqual(len(result[0]["correlations"]["edges"]), 2)

    def test_real_capture_bounded_membership(self):
        path = ROOT / "data/pcap/bruteforce.pcap"
        if not path.exists():
            self.skipTest("Local PCAP required")
        bundle = run(path, self.root / "real-evidence")
        incidents = correlate(bundle)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(len(incidents[0]["alert_ids"]), 2)
        self.assertEqual(len(incidents[0]["related_session_ids"]), 5)
        self.assertEqual(len(incidents[0]["related_event_ids"]), 12)
        self.assertEqual(bundle["summary"]["sessions"], 30)


if __name__ == "__main__":
    unittest.main()
