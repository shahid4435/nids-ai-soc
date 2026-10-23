"""Focused annotation-search tests; no training or attack-label fabrication."""

import csv
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from ml.preprocessing.unsw_labels import AnnotationIndex, GT_FIELDS


class AnnotationIndexTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="nids-unsw-label-tests-")
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "gt.csv"

    def record(self, **changes):
        value = dict(zip(GT_FIELDS, (
            "100", "101", "Exploits", "HTTP", "tcp", "192.0.2.1", "12000",
            "198.51.100.2", "80", "supplied attack description", "supplied reference", ".",
        )))
        value.update(changes)
        return value

    def index(self, records):
        with self.path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=GT_FIELDS)
            writer.writeheader()
            writer.writerows(records)
        return AnnotationIndex(self.path)

    def flow(self, **changes):
        value = dict(
            flow_id="flow:fixture", capture_id="capture:sha256:" + "a" * 64,
            source={"ip": "192.0.2.1", "port": 12000},
            destination={"ip": "198.51.100.2", "port": 80}, protocol=6,
            start_epoch_ns=100_500_000_000, end_epoch_ns=101_500_000_000,
            packet_ranges=[[1, 2]],
        )
        value.update(changes)
        return value

    def test_forward_candidate_remains_unlabelled_with_source_reference(self):
        index = self.index([self.record()])
        result = index.assess(self.flow())
        self.assertEqual(result["status"], "candidate")
        self.assertIsNone(result["binary_label"])
        self.assertFalse(result["accepted_label"])
        candidate = result["candidates"][0]
        self.assertEqual(candidate["direction"], "forward")
        self.assertEqual(candidate["annotation_reference"],
                         "annotation:sha256:" + index.sha256 + "#data-row=1")
        self.assertTrue(candidate["full_flow_contained"])
        self.assertFalse(candidate["accepted_label"])

    def test_reverse_direction_search_is_explicit_not_accepted(self):
        index = self.index([self.record()])
        flow = self.flow()
        flow["source"], flow["destination"] = flow["destination"], flow["source"]
        result = index.assess(flow)
        self.assertEqual(result["candidates"][0]["direction"], "reverse")
        self.assertIsNone(result["binary_label"])

    def test_no_match_never_becomes_benign(self):
        result = self.index([self.record()]).assess(self.flow(protocol=17))
        self.assertEqual(result["status"], "unmatched")
        self.assertEqual(result["candidate_count"], 0)
        self.assertEqual(result["unmatched_interpretation"], "unknown_not_benign")
        self.assertEqual(result["benign_coverage"], "unresolved")
        self.assertIsNone(result["binary_label"])

    def test_same_second_annotation_uses_explicit_uncertainty_interval(self):
        index = self.index([self.record(**{"Last time": "100"})])
        result = index.assess(self.flow(start_epoch_ns=100_700_000_000,
                                        end_epoch_ns=100_900_000_000))
        interval = result["candidates"][0]["diagnostic_interval"]
        self.assertEqual(interval["start_epoch_ns"], 100_000_000_000)
        self.assertEqual(interval["end_exclusive_epoch_ns"], 101_000_000_000)
        self.assertIn("not_verified", interval["basis"])

    def test_exclusive_upper_bound_does_not_match(self):
        result = self.index([self.record()]).assess(
            self.flow(start_epoch_ns=102_000_000_000, end_epoch_ns=102_100_000_000))
        self.assertEqual(result["status"], "unmatched")

    def test_lower_bound_is_included(self):
        result = self.index([self.record()]).assess(
            self.flow(start_epoch_ns=99_000_000_000, end_epoch_ns=100_000_000_000))
        self.assertEqual(result["status"], "candidate")
        self.assertFalse(result["candidates"][0]["full_flow_contained"])

    def test_containment_does_not_grant_a_label(self):
        result = self.index([self.record()]).assess(self.flow())
        self.assertTrue(result["candidates"][0]["full_flow_contained"])
        self.assertIsNone(result["binary_label"])
        self.assertIn("tuple_interval_overlap_does_not_establish_packet_or_flow_attack_membership",
                      result["unresolved_reasons"])

    def test_duplicate_annotations_remain_separate_ambiguous_candidates(self):
        record = self.record()
        index = self.index([record, record])
        result = index.assess(self.flow())
        self.assertEqual(result["status"], "ambiguous")
        self.assertEqual([c["data_row"] for c in result["candidates"]], [1, 2])
        self.assertEqual(index.summary()["exact_duplicate_extra_records"], 1)
        self.assertEqual(index.summary()["repeated_tcp_udp_tuple_interval_groups"], 1)
        self.assertIsNone(result["binary_label"])

    def test_conflicting_categories_are_not_binary_label_conflicts(self):
        index = self.index([self.record(), self.record(**{"Attack category": "Fuzzers"})])
        result = index.assess(self.flow())
        self.assertEqual(result["status"], "conflicting")
        self.assertEqual(result["conflict_scope"],
                         "annotation_category_or_subcategory_only_not_binary_label")
        self.assertIsNone(result["binary_label"])
        self.assertEqual(index.summary()["differing_category_subcategory_tcp_udp_key_groups"], 1)

    def test_conflicting_subcategories_are_visible(self):
        index = self.index([self.record(), self.record(**{"Attack subcategory": "FTP"})])
        self.assertEqual(index.assess(self.flow())["status"], "conflicting")

    def test_unsupported_protocol_has_no_wildcard_behavior(self):
        index = self.index([self.record(**{"Protocol": "any"})])
        self.assertEqual(index.summary()["unsupported_protocol_counts"], {"any": 1})
        self.assertEqual(index.assess(self.flow())["status"], "unmatched")

    def test_udp_tcp_share_endpoints_but_are_distinct(self):
        index = self.index([self.record(**{"Protocol": "udp"})])
        self.assertEqual(index.assess(self.flow())["status"], "unmatched")
        self.assertEqual(index.assess(self.flow(protocol=17))["status"], "candidate")

    def test_repeated_processing_is_identical_and_does_not_mutate_flow(self):
        index = self.index([self.record(), self.record(**{"Attack subcategory": "FTP"})])
        flow = self.flow()
        before = deepcopy(flow)
        self.assertEqual(index.assess(flow), index.assess(flow))
        self.assertEqual(flow, before)

    def test_summary_returns_independent_values(self):
        index = self.index([self.record()])
        summary = index.summary()
        summary["fields"].clear()
        self.assertEqual(index.summary()["fields"], list(GT_FIELDS))

    def test_invalid_protocol_value_cannot_be_sll_ethertype(self):
        index = self.index([self.record()])
        with self.assertRaisesRegex(ValueError, "protocol"):
            index.assess(self.flow(protocol=2048))

    def test_invalid_flow_epoch_values_rejected(self):
        index = self.index([self.record()])
        for value in (1.5, float("nan"), -1, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                index.assess(self.flow(start_epoch_ns=value))

    def test_reversed_flow_timing_rejected(self):
        index = self.index([self.record()])
        with self.assertRaisesRegex(ValueError, "Reversed"):
            index.assess(self.flow(end_epoch_ns=1))

    def test_reversed_ground_truth_timing_rejected(self):
        with self.assertRaisesRegex(ValueError, "Reversed"):
            self.index([self.record(**{"Last time": "99"})])

    def test_ground_truth_schema_order_must_be_exact(self):
        self.path.write_text(",".join(reversed(GT_FIELDS)) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "schema/order"):
            AnnotationIndex(self.path)

    def test_invalid_endpoint_and_port_rejected(self):
        index = self.index([self.record()])
        for source in ({"ip": "invalid", "port": 80},
                       {"ip": "192.0.2.1", "port": 65536}):
            with self.subTest(source=source), self.assertRaises(ValueError):
                index.assess(self.flow(source=source))

    def test_capture_reference_required(self):
        index = self.index([self.record()])
        with self.assertRaisesRegex(ValueError, "capture"):
            index.assess(self.flow(capture_id="1.pcap"))


if __name__ == "__main__":
    unittest.main()
