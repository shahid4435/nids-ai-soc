"""Packet-grounded tests for diagnostic CSV joining, without label assignment.

The small labelled tables below are synthetic test fixtures. Their declared
labels test preservation of supplied values, never labels for repository PCAPs.
"""

import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from ml.preprocessing.audit_unsw_csv import audit_csvs
from ml.preprocessing.deterministic_flows import extract_capture
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame, write_capture


DICTIONARY = (Path(__file__).resolve().parents[2] / "data" / "external" /
              "unsw_nb15" / "metadata" / "UNSW-NB15_features.csv")


class AuditUnswCsvTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="nids-unsw-csv-tests-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        with DICTIONARY.open(encoding="cp1252", newline="") as source:
            self.names = [row["Name"] for row in csv.DictReader(source)]
        self.assertEqual(len(self.names), 49)
        self.seconds = BASE_NS // 1_000_000_000

    def row(self, **changes):
        value = dict.fromkeys(self.names, "0")
        value.update(srcip="192.0.2.1", sport="40000", dstip="192.0.2.2",
                     dsport="21", proto="tcp", Stime=str(self.seconds),
                     Ltime=str(self.seconds + 1), attack_cat="", Label="0")
        value.update(changes)
        return [value[name] for name in self.names]

    def table(self, rows, name="fixture.csv"):
        path = self.root / name
        with path.open("w", encoding="utf-8", newline="") as target:
            csv.writer(target).writerows(rows)
        return path

    def extraction(self, packets=None):
        pcap = self.root / "fixture.pcap"
        if packets is None:
            packets = [(BASE_NS, frame()), (BASE_NS + 100_000_000, frame(reverse=True))]
        write_capture(pcap, packets)
        destination = self.root / "native"
        extract_capture(pcap, destination)
        return destination

    def audit(self, rows, *, packets=None):
        path = self.table(rows)
        output = self.root / "audit"
        report = audit_csvs([path], DICTIONARY, self.extraction(packets), output)
        links = [json.loads(line) for line in
                 (output / "candidate_links.jsonl").read_text().splitlines()]
        self.assertEqual(json.loads((output / "comparison.json").read_text()), report)
        self.assertFalse(report["training_ready"])
        self.assertEqual(report["assigned_labels"], 0)
        for link in links:
            self.assertIsNone(link["assigned_label"])
        return report, links

    def test_headerless_first_record_and_raw_labels_are_preserved(self):
        report, links = self.audit([
            self.row(Label="0"), self.row(sport="12345", Label="1", attack_cat="Supplied category"),
        ])
        self.assertEqual(report["files"][0]["rows"], 2)
        self.assertEqual(report["files"][0]["schema_columns"], 49)
        self.assertEqual(report["files"][0]["label_counts"], {"0": 1, "1": 1})
        self.assertEqual(report["flow_status_counts"]["unique_candidate"], 1)
        candidate = links[0]["candidates"][0]
        self.assertEqual(candidate["source_label"], "0")
        expected_sha = hashlib.sha256((self.root / "fixture.csv").read_bytes()).hexdigest()
        self.assertIn(expected_sha, candidate["source_reference"])
        self.assertTrue(candidate["source_reference"].endswith("#data-row=1"))

    def test_reverse_orientation_and_transport_protocol_are_distinct(self):
        report, links = self.audit([
            self.row(srcip="192.0.2.2", sport="21", dstip="192.0.2.1", dsport="40000"),
        ], packets=[(BASE_NS, frame()), (BASE_NS + 1, frame(protocol="udp"))])
        self.assertEqual(report["flow_status_counts"]["unique_candidate"], 1)
        self.assertEqual(report["flow_status_counts"]["unmatched"], 1)
        matches = [link for link in links if link["candidates"]]
        self.assertEqual(matches[0]["candidates"][0]["direction"], "reverse")

    def test_unmatched_flow_does_not_become_benign(self):
        report, links = self.audit([self.row(proto="udp", Label="1")])
        self.assertEqual(report["flow_status_counts"]["unmatched"], 1)
        self.assertEqual(links[0]["status"], "unmatched")
        self.assertEqual(links[0]["candidates"], [])
        self.assertIsNone(links[0]["assigned_label"])

    def test_duplicate_candidates_retain_source_records_and_ambiguity(self):
        row = self.row(Label="1", attack_cat="Supplied category")
        report, links = self.audit([row, row])
        self.assertEqual(report["flow_status_counts"]["multiple_same_label"], 1)
        self.assertEqual(len(links[0]["candidates"]), 2)
        self.assertEqual([value["source_label"] for value in links[0]["candidates"]], ["1", "1"])
        self.assertEqual(len({value["source_reference"] for value in links[0]["candidates"]}), 2)

    def test_conflicting_labels_never_assign_a_flow_label(self):
        report, links = self.audit([
            self.row(Label="0"), self.row(Label="1", attack_cat="Supplied category"),
        ])
        self.assertEqual(report["flow_status_counts"]["conflicting_labels"], 1)
        self.assertEqual({value["source_label"] for value in links[0]["candidates"]}, {"0", "1"})
        self.assertIsNone(links[0]["assigned_label"])

    def test_second_bucket_overlap_does_not_claim_exact_time_bounds(self):
        report, links = self.audit([self.row(Ltime=str(self.seconds))])
        self.assertEqual(report["flow_status_counts"]["unique_candidate"], 1)
        self.assertFalse(links[0]["candidates"][0]["exact_time_bounds"])
        self.assertTrue(links[0]["candidates"][0]["floor_time_bounds_equal"])

    def test_repeated_comparison_is_byte_identical(self):
        path = self.table([self.row(), self.row(sport="12345", Label="1")])
        extraction = self.extraction()
        one, two = self.root / "one", self.root / "two"
        first = audit_csvs([path], DICTIONARY, extraction, one)
        second = audit_csvs([path], DICTIONARY, extraction, two)
        self.assertEqual(first, second)
        for name in ("comparison.json", "candidate_links.jsonl"):
            self.assertEqual((one / name).read_bytes(), (two / name).read_bytes())

    def test_explicit_hexadecimal_port_is_supported_without_label_inference(self):
        report, links = self.audit([self.row(sport=hex(40000), dsport=hex(21))])
        self.assertEqual(report["flow_status_counts"]["unique_candidate"], 1)
        self.assertEqual(len(links[0]["candidates"]), 1)

    def test_wrong_width_fails_without_a_completed_report(self):
        path = self.table([self.row()[:-1]])
        output = self.root / "bad-audit"
        with self.assertRaises(ValueError):
            audit_csvs([path], DICTIONARY, self.extraction(), output)
        self.assertFalse((output / "comparison.json").exists())


if __name__ == "__main__":
    unittest.main()
