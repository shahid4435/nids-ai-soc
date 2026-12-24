"""Timeline precision/partial-order tests and real verified incident integration."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import wrpcap

from ml.pipeline.offline import run, ROOT
from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.pipeline.test_offline import conversation
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.timeline import TimelineGenerator, temporal_relation, time_range, order_entries, render_text


T0 = "2026-01-01T00:00:00+00:00"
T1 = "2026-01-01T00:00:01+00:00"
T2 = "2026-01-01T00:00:02+00:00"


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nids-timeline-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pcap = self.root / "input.pcap"
        packets = []
        for i in range(5):
            packets.extend(conversation([530], port=40000 + i))
        wrpcap(str(self.pcap), packets)
        self.evidence = self.root / "evidence"
        run(self.pcap, self.evidence)
        self.repository = IncidentRepository.create(self.evidence, self.root / "incidents")
        self.identity = self.repository.list_incidents()[0]["incident_id"]
        self.generator = TimelineGenerator(self.repository)

    def generate(self):
        return self.generator.generate(self.identity)

    def point(self, timestamp):
        return time_range("exact_timestamp", timestamp, timestamp, basis="capture_timestamp")

    def test_exact_timestamp_ordering(self):
        early, late = self.point(T0), self.point(T1)
        self.assertEqual(temporal_relation(early, late), "left_before_recorded_range")
        self.assertEqual(temporal_relation(late, early), "right_before_recorded_range")
        entries, _ = order_entries([dict(timeline_event_id="b", timing=late), dict(timeline_event_id="a", timing=early)])
        self.assertEqual([e["timeline_event_id"] for e in entries], ["a", "b"])

    def test_ties_are_indeterminate_not_proven_concurrent(self):
        self.assertEqual(temporal_relation(self.point(T0), self.point(T0)), "indeterminate_equal_recorded_time")
        entries, relations = order_entries([dict(timeline_event_id="b", timing=self.point(T0)),
                                           dict(timeline_event_id="a", timing=self.point(T0))])
        self.assertEqual([e["timeline_event_id"] for e in entries], ["a", "b"])
        self.assertTrue(relations[0]["relation"].startswith("indeterminate"))

    def test_timezone_normalization_does_not_change_recorded_instant(self):
        shifted = self.point("2026-01-01T01:00:00+01:00")
        self.assertEqual(shifted["timestamp"], T0)
        self.assertEqual(temporal_relation(shifted, self.point(T0)), "indeterminate_equal_recorded_time")

    def test_intervals_overlap_touch_or_definitely_precede(self):
        interval = time_range("interval", T0, T1, basis="session coverage")
        self.assertEqual(temporal_relation(interval, self.point(T2)), "left_before_recorded_range")
        self.assertTrue(temporal_relation(interval, self.point(T1)).startswith("indeterminate"))
        self.assertTrue(temporal_relation(interval, self.point(T0)).startswith("indeterminate"))

    def test_unbounded_session_start_and_end(self):
        start = time_range("session_start_bound", latest=T1, basis="first observation")
        end = time_range("session_end_bound", earliest=T1, basis="last observation")
        self.assertIsNone(start["earliest"])
        self.assertIsNone(end["latest"])
        self.assertIsNone(start["timestamp"])
        self.assertIsNone(end["timestamp"])
        self.assertTrue(temporal_relation(start, self.point(T0)).startswith("indeterminate"))
        self.assertEqual(temporal_relation(start, self.point(T2)), "left_before_recorded_range")
        self.assertTrue(temporal_relation(end, self.point(T2)).startswith("indeterminate"))

    def test_unknown_times_last_without_fabricated_time(self):
        unknown = time_range("unknown", basis="insufficient")
        entries, relations = order_entries([dict(timeline_event_id="a", timing=unknown),
                                           dict(timeline_event_id="b", timing=self.point(T0))])
        self.assertEqual(entries[-1]["timing"]["state"], "unknown")
        self.assertIsNone(entries[-1]["timing"]["display_anchor"])
        self.assertEqual(relations[0]["relation"], "indeterminate_unknown_time")

    def test_invalid_bounds_or_naive_timestamp_rejected(self):
        for function in (lambda: time_range("interval", T2, T0, basis="bad"),
                         lambda: self.point("2026-01-01T00:00:00"),
                         lambda: time_range("exact_timestamp", T0, T1, basis="bad"),
                         lambda: time_range("unknown", T0, T1, basis="bad")):
            with self.assertRaises(ValueError):
                function()

    def test_real_event_kinds_and_proxy_not_exact(self):
        timeline = self.generate()
        self.assertEqual(len(timeline["entries"]), 22)
        for state in ("session_start_bound", "session_end_bound", "interval", "exact_timestamp"):
            self.assertTrue(any(e["timing"]["state"] == state for e in timeline["entries"]))
        proxy = next(e for e in timeline["entries"] if e["category"] == "rule_alert" and e["source_timing"]["timing_basis"] == "session_end_proxy")
        self.assertEqual(proxy["timing"]["state"], "interval")
        self.assertIsNone(proxy["timing"]["timestamp"])
        self.assertFalse(timeline["display_order_is_temporal_assertion"])

    def test_session_only_authentication_never_promoted_to_point(self):
        result = Investigator(self.repository).investigate(self.identity)
        event = result["observations"][0]
        event["timestamp"] = None
        event["timing_basis"] = "session_context_only"
        with patch.object(self.generator.investigator, "investigate", return_value=result):
            timeline = self.generate()
        entry = next(e for e in timeline["entries"] if e["source_event_id"] == event["event_id"])
        self.assertEqual(entry["timing"]["state"], "interval")
        self.assertIsNone(entry["timing"]["timestamp"])
        self.assertEqual(timeline["observable_link_status"], "unavailable_incomplete_authentication_timing")

    def test_unknown_session_status_is_retained_without_time(self):
        result = Investigator(self.repository).investigate(self.identity)
        extra = copy.deepcopy(result["observations"][0])
        extra.update(event_id="test-only-status", event_type="pairing_exclusion", category="pipeline_status",
                     detection_source="pipeline", timestamp=None, timing_basis="not_applicable")
        result["pipeline_status"].append(extra)
        result["incident"]["related_event_ids"].append(extra["event_id"])
        from ml.incidents.observables import ObservableExtractor
        observables = ObservableExtractor(self.repository).extract(self.identity)
        observables["integrity_reference"]["incident_context_sha256"] = digest({k: v for k, v in result["incident"].items() if k not in {"status", "created_at", "updated_at", "lifecycle_history"}})
        with patch.object(self.generator.investigator, "investigate", return_value=result), patch.object(ObservableExtractor, "extract", return_value=observables):
            timeline = self.generate()
        entry = next(e for e in timeline["entries"] if e["source_event_id"] == extra["event_id"])
        self.assertEqual(entry["timing"]["state"], "unknown")

    def test_deterministic_order_and_ids(self):
        first = self.generate()
        result = Investigator(self.repository).investigate(self.identity)
        for field in ("sessions", "observations", "alerts", "pipeline_status"):
            result[field].reverse()
        with patch.object(self.generator.investigator, "investigate", return_value=result):
            self.assertEqual(first, self.generate())
        self.assertEqual(len({e["timeline_event_id"] for e in first["entries"]}), len(first["entries"]))

    def test_source_values_provenance_and_evidence_links_preserved(self):
        result = Investigator(self.repository).investigate(self.identity)
        by_id = {e["event_id"]: e for e in result["sessions"] + result["observations"] + result["alerts"]}
        timeline = self.generate()
        for entry in timeline["entries"]:
            source = by_id[entry["source_event_id"]]
            self.assertEqual(entry["source_provenance"], source["provenance"])
            self.assertEqual(entry["source_timing"]["timestamp"], source["timestamp"])
            self.assertEqual(entry["source_timing"]["original_timestamp"], source["original_timestamp"])
            self.assertIn(result["capture"]["capture_id"], entry["capture_refs"])
            self.assertTrue(entry["related_session_ids"])
            self.assertTrue(any("#packet=" in ref for ref in entry["evidence_refs"]))
            self.assertTrue(set(entry["related_observable_ids"]) <= set(timeline["observable_refs"]))
        self.assertEqual(timeline["capture"], result["capture"])

    def test_persistence_reload_lifecycle_and_text(self):
        timeline = self.repository.save_timeline(self.identity)
        self.assertEqual(timeline, Investigator(self.repository).timeline(self.identity, persisted=True))
        self.assertEqual(timeline, self.repository.save_timeline(self.identity))
        self.repository.set_status(self.identity, "REVIEWED")
        self.assertEqual(timeline, self.repository.load_timeline(self.identity))
        text = render_text(timeline)
        self.assertIn("unknown", text)
        self.assertIn("not temporal assertions", text)
        self.assertIn("pcap_unvalidated", text)

    def test_tampered_timeline_rejected(self):
        self.repository.save_timeline(self.identity)
        path = next(self.repository.directory.glob("timeline-v1-*.json"))
        wrapper = json.loads(path.read_bytes())
        wrapper["timeline"]["entries"][0]["description"] = "invented"
        path.write_bytes(encode(wrapper))
        with self.assertRaisesRegex(ValueError, "Timeline digest"):
            self.repository.load_timeline(self.identity)

    def test_rehashed_invented_order_rejected(self):
        self.repository.save_timeline(self.identity)
        path = next(self.repository.directory.glob("timeline-v1-*.json"))
        wrapper = json.loads(path.read_bytes())
        wrapper["timeline"]["pairwise_ordering"][0]["relation"] = "caused"
        wrapper["sha256"] = digest(wrapper["timeline"])
        path.write_bytes(encode(wrapper))
        with self.assertRaisesRegex(ValueError, "does not match verified"):
            self.repository.load_timeline(self.identity)

    def test_raw_evidence_tamper_blocks_timeline(self):
        self.repository.save_timeline(self.identity)
        (self.evidence / "capture.pcap").write_bytes(b"tampered")
        for action in (self.generate, lambda: self.repository.load_timeline(self.identity)):
            with self.assertRaisesRegex(ValueError, "raw capture digest"):
                action()

    def test_no_model_load_or_source_changes(self):
        self.repository.save_observables(self.identity)
        paths = (list(self.evidence.iterdir()) + list(self.repository.directory.glob("revision-*.json"))
                 + list(self.repository.directory.glob("observables-v1-*.json")))
        before = {p: file_sha256(p) for p in paths}
        with patch("joblib.load", side_effect=AssertionError("No model loading")):
            timeline = self.repository.save_timeline(self.identity)
        self.assertEqual(before, {p: file_sha256(p) for p in paths})
        self.assertEqual(timeline["ml"]["status"], "pcap_unvalidated")
        self.assertFalse(timeline["ml"]["inference_attempted"])
        self.assertNotIn("secret-fixture", encode(timeline).decode())

    def test_bounded_output_no_silent_truncation(self):
        with patch("ml.incidents._ftp_timeline_v1.MAX_ENTRIES", 1):
            with self.assertRaisesRegex(ValueError, "no truncation"):
                self.generate()

    def test_unknown_incident_and_unverified_evidence_rejected(self):
        with self.assertRaises(KeyError):
            self.generator.generate("incident:missing")
        result = Investigator(self.repository).investigate(self.identity)
        result["integrity"]["verified"] = False
        with patch.object(self.generator.investigator, "investigate", return_value=result):
            with self.assertRaisesRegex(ValueError, "requires verified"):
                self.generate()

    def test_existing_pcap_incident(self):
        path = ROOT / "data/pcap/bruteforce.pcap"
        if not path.exists():
            self.skipTest("Local PCAP fixture required")
        evidence = self.root / "real-evidence"
        run(path, evidence)
        repository = IncidentRepository.create(evidence, self.root / "real-incidents")
        identity = repository.list_incidents()[0]["incident_id"]
        timeline = TimelineGenerator(repository).generate(identity)
        self.assertEqual(len(timeline["entries"]), 22)
        self.assertEqual(sum(e["timing"]["state"] == "exact_timestamp" for e in timeline["entries"]), 6)
        self.assertTrue(any(r["relation"] == "indeterminate_equal_recorded_time" for r in timeline["pairwise_ordering"]))


if __name__ == "__main__":
    unittest.main()
