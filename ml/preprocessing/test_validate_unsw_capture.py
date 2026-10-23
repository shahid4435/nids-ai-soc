"""Tiny packet/annotation fixtures test validation guards, never training labels."""

import csv
import json
from pathlib import Path
import tempfile
import unittest

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing.deterministic_flows import extract_capture
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame, write_capture
from ml.preprocessing.unsw_labels import GT_FIELDS
from ml.preprocessing.validate_unsw_capture import validate_runs


class UnswCaptureValidationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="nids-unsw-validation-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.pcap = self.root / "fixture.pcap"
        write_capture(self.pcap, [
            (BASE_NS, frame()),
            (BASE_NS + 10_000, frame(reverse=True)),
            (BASE_NS + 20_000, frame(protocol="udp", port=40001)),
        ])
        self.gt = self.root / "annotations.csv"
        second = str(BASE_NS // 1_000_000_000)
        with self.gt.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(GT_FIELDS)
            writer.writerow([second, second, "Exploits", "HTTP", "tcp",
                             "192.0.2.1", "40000", "192.0.2.2", "21",
                             "fixture annotation for search testing", "fixture", "."])
        self.first = self.root / "first"
        self.repeat = self.root / "repeat"
        extract_capture(self.pcap, self.first)
        extract_capture(self.pcap, self.repeat)
        self.output = self.root / "validation"

    def validate(self, output=None):
        return validate_runs(self.pcap, self.gt, self.first, self.repeat,
                             output or self.output)

    def mutate_flows(self, directory, change, *, repair_flow_ids=False):
        """Repair file digest after test corruption to exercise structural checks."""
        path = directory / "flows.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        original_ids = [row["flow_id"] for row in rows]
        change(rows)
        changed_ids = {}
        if repair_flow_ids:
            for original_id, row in zip(original_ids, rows):
                row["flow_id"] = "flow:" + digest({key: value for key, value in row.items()
                                                  if key != "flow_id"})
                changed_ids[original_id] = row["flow_id"]
        path.write_bytes(b"".join(encode(row) + b"\n" for row in rows))
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"]["flows.jsonl"] = file_sha256(path)
        if repair_flow_ids:
            csv_path = directory / "features.csv"
            with csv_path.open(newline="") as stream:
                table = list(csv.reader(stream))
            for csv_row in table[1:]:
                csv_row[0] = changed_ids[csv_row[0]]
            with csv_path.open("w", newline="") as stream:
                csv.writer(stream, lineterminator="\n").writerows(table)
            manifest["files"]["features.csv"] = file_sha256(csv_path)
        manifest_path.write_bytes(encode(manifest))

    def test_repeated_valid_extractions_emit_only_unaccepted_candidates(self):
        before = {path: file_sha256(path) for path in (self.pcap, self.gt)}
        report = self.validate()
        self.assertTrue(report["repeated_outputs_identical"])
        self.assertEqual(report["status_counts"]["candidate"], 1)
        self.assertEqual(report["status_counts"]["unmatched"], 1)
        self.assertEqual(report["accepted_labels"], 0)
        self.assertEqual(report["benign_coverage"], "unresolved")
        self.assertFalse(report["training_ready"])
        self.assertEqual(json.loads((self.output / "validation.json").read_text()), report)
        links = [json.loads(line) for line in (self.output / "label_links.jsonl").read_text().splitlines()]
        self.assertEqual(len(links), 2)
        self.assertTrue(all(link["binary_label"] is None for link in links))
        self.assertTrue(all(not link["accepted_label"] for link in links))
        self.assertEqual({link["status"] for link in links}, {"candidate", "unmatched"})
        flows = {row["flow_id"]: row for row in
                 (json.loads(line) for line in (self.first / "flows.jsonl").read_text().splitlines())}
        capture_id = "capture:sha256:" + file_sha256(self.pcap)
        for link in links:
            source_flow = flows[link["flow_id"]]
            self.assertEqual(link["capture_id"], capture_id)
            self.assertEqual(source_flow["capture_id"], capture_id)
            self.assertTrue(source_flow["packet_ranges"])
            for start, end in source_flow["packet_ranges"]:
                self.assertTrue(1 <= start <= end <= 3)
            for candidate in link["candidates"]:
                self.assertEqual(candidate["annotation_reference"],
                                 "annotation:sha256:" + file_sha256(self.gt) + "#data-row=1")
        self.assertEqual(report["files"]["label_links.jsonl"],
                         file_sha256(self.output / "label_links.jsonl"))
        self.assertEqual(before, {path: file_sha256(path) for path in before})

    def test_existing_validation_output_cannot_be_overwritten_or_reused(self):
        self.validate()
        original = (self.output / "validation.json").read_bytes()
        with self.assertRaises((ValueError, FileExistsError)):
            self.validate()
        self.assertEqual((self.output / "validation.json").read_bytes(), original)

    def test_changed_capture_rejects_old_extraction_manifests(self):
        with self.pcap.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaises(ValueError):
            self.validate()

    def test_changed_export_or_source_manifest_rejected(self):
        for filename in ("features.csv", "flows.jsonl", "manifest.json"):
            path = self.first / filename
            original = path.read_bytes()
            try:
                if filename == "manifest.json":
                    manifest = json.loads(original)
                    manifest["extractor_source_sha256"] = "0" * 64
                    path.write_bytes(encode(manifest))
                else:
                    path.write_bytes(original + b"corrupted\n")
                with self.subTest(filename=filename), self.assertRaises(ValueError):
                    self.validate(self.root / ("altered-" + filename))
            finally:
                path.write_bytes(original)

    def test_differing_repeated_outputs_reject_even_with_updated_file_digest(self):
        self.mutate_flows(self.repeat,
                          lambda rows: rows[0]["features"].update(fwd_packets=999))
        with self.assertRaises(ValueError):
            self.validate()

    def test_corrupt_flow_identity_rejects_rehashed_identical_exports(self):
        for directory in (self.first, self.repeat):
            self.mutate_flows(directory, lambda rows: rows[0].update(flow_id="flow:" + "0" * 64))
        with self.assertRaises(ValueError):
            self.validate()

    def test_rehashed_csv_feature_disagreement_with_flow_rows_rejected(self):
        for directory in (self.first, self.repeat):
            csv_path = directory / "features.csv"
            with csv_path.open(newline="") as stream:
                reader = csv.DictReader(stream)
                names, rows = reader.fieldnames, list(reader)
            rows[0]["fwd_packets"] = "999"
            with csv_path.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=names, lineterminator="\n")
                writer.writeheader()
                writer.writerows(rows)
            manifest_path = directory / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["files"]["features.csv"] = file_sha256(csv_path)
            manifest_path.write_bytes(encode(manifest))
        with self.assertRaises(ValueError):
            self.validate()

    def test_packet_range_counts_and_order_are_checked_after_rehashing(self):
        originals = {
            (directory, filename): (directory / filename).read_bytes()
            for directory in (self.first, self.repeat)
            for filename in ("flows.jsonl", "features.csv", "manifest.json")
        }
        for index, ranges in enumerate(([[1, 1]], [[2, 1]], [[2, 2], [1, 1]], [[1, 3]])):
            try:
                for directory in (self.first, self.repeat):
                    self.mutate_flows(directory,
                                      lambda rows: rows[0].update(packet_ranges=ranges),
                                      repair_flow_ids=True)
                with self.subTest(ranges=ranges), self.assertRaisesRegex(ValueError, "[Pp]acket lineage"):
                    self.validate(self.root / f"bad-ranges-{index}")
            finally:
                for (directory, filename), raw in originals.items():
                    (directory / filename).write_bytes(raw)


if __name__ == "__main__":
    unittest.main()
