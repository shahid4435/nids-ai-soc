"""Packet replay/source identity regressions. Labels below are test annotations."""

import csv
from decimal import Decimal
import json
from pathlib import Path
import tempfile
import unittest

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing.audit_unsw_csv import audit_csvs
from ml.preprocessing.deterministic_flows import extract_capture
from ml.preprocessing.test_audit_unsw_csv import DICTIONARY
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame, write_capture
from ml.preprocessing.validate_unsw_linkage import validate_linkage


class ActualLinkageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="nids-actual-link-tests-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pcap = self.root / "sample.pcap"
        self.native = self.root / "native"
        self.csv = self.root / "source.csv"
        self.audit = self.root / "audit"
        with DICTIONARY.open(encoding="cp1252", newline="") as stream:
            self.names = [r["Name"] for r in csv.DictReader(stream)]

    def prepare(self, changes=None, duplicate=False, conflicting=False, packets=None, forge_protocol=False):
        write_capture(self.pcap, packets or [(BASE_NS, frame()), (BASE_NS + 100_000_000, frame(reverse=True))])
        extract_capture(self.pcap, self.native)
        flows = [json.loads(line) for line in (self.native / "flows.jsonl").read_text().splitlines()]
        flow = flows[0]
        if forge_protocol:
            from ml.pipeline.schema import digest
            for f in flows:
                f["protocol"] = 17
                f["flow_id"] = "flow:" + digest({k: v for k, v in f.items() if k != "flow_id"})
            (self.native / "flows.jsonl").write_bytes(b"".join(encode(f) + b"\n" for f in flows))
            with (self.native / "features.csv").open("w", newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                from ml.preprocessing.deterministic_flows import FEATURES
                writer.writerow(["flow_id", *FEATURES])
                for f in flows:
                    writer.writerow([f["flow_id"], *(f["features"][n] for n in FEATURES)])
            m = json.loads((self.native / "manifest.json").read_bytes())
            m["files"] = {n: file_sha256(self.native / n) for n in m["files"]}
            (self.native / "manifest.json").write_bytes(encode(m))
        row = dict.fromkeys(self.names, "0")
        row.update(srcip=flow["source"]["ip"], sport=str(flow["source"]["port"]),
                   dstip=flow["destination"]["ip"], dsport=str(flow["destination"]["port"]),
                   proto="udp" if forge_protocol else "tcp", Stime=str(flow["start_epoch_ns"] // 1_000_000_000),
                   Ltime=str(flow["end_epoch_ns"] // 1_000_000_000),
                   Spkts=str(flow["features"]["fwd_packets"]), Dpkts=str(flow["features"]["bwd_packets"]),
                   sbytes=str(flow["features"]["fwd_ip_bytes"]), dbytes=str(flow["features"]["bwd_ip_bytes"]),
                   dur=str(Decimal(flow["end_epoch_ns"] - flow["start_epoch_ns"]) / 1_000_000_000),
                   Label="0", attack_cat="")
        row.update(changes or {})
        rows = [row]
        if duplicate:
            rows.append(dict(row))
        if conflicting:
            rows.append(dict(row, Label="1", attack_cat="fixture supplied attack"))
        with self.csv.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, self.names)
            writer.writerows(rows)  # deliberately headerless
        audit_csvs([self.csv], DICTIONARY, self.native, self.audit, pcap=self.pcap)

    def validate(self, name="result"):
        return validate_linkage(self.pcap, self.native, self.audit, DICTIONARY, self.root / name)

    def mutate_links(self, fn):
        path = self.audit / "candidate_links.jsonl"
        links = [json.loads(line) for line in path.read_text().splitlines()]
        fn(links)
        path.write_bytes(b"".join(encode(r) + b"\n" for r in links))
        summary = json.loads((self.audit / "comparison.json").read_bytes())
        summary["files_sha256"][path.name] = file_sha256(path)
        (self.audit / "comparison.json").write_bytes(encode(summary))

    def test_actual_packet_replay_corroborates_without_inventing_authority(self):
        self.prepare()
        r = self.validate()
        self.assertEqual(r["actual_packets_replayed"], 2)
        self.assertTrue(r["all_native_packet_facts_verified"])
        self.assertEqual(r["corroborated_flow_count"], 1)
        self.assertEqual(r["corroborated_checks"]["all_four_corroborators_and_one_to_one"], 1)
        self.assertEqual(r["trusted_benign_labelled_flows"], 0)
        self.assertFalse(r["training_ready"])
        link = json.loads((self.root / "result/flow_linkage_checks.jsonl").read_text())
        self.assertIsNone(link["assigned_label"])
        self.assertIsNone(link["assigned_attack_cat"])
        self.assertIn(file_sha256(self.csv), link["source_evidence"][0]["source_reference"])

    def test_repeated_validation_is_byte_identical(self):
        self.prepare()
        self.assertEqual(self.validate("a"), self.validate("b"))
        for name in ("validation.json", "flow_linkage_checks.jsonl"):
            self.assertEqual((self.root / "a" / name).read_bytes(), (self.root / "b" / name).read_bytes())

    def test_strong_attack_annotation_is_not_promoted_to_trusted_label(self):
        self.prepare(changes={"Label": "1", "attack_cat": "fixture supplied attack"})
        r = self.validate()
        self.assertEqual(r["corroborated_source_label_counts"], {"1": 1})
        self.assertEqual(r["corroborated_checks"]["all_four_corroborators_and_one_to_one"], 1)
        self.assertEqual(r["trusted_attack_labelled_flows"], 0)
        self.assertEqual(r["transferred_labels"], 0)

    def test_saved_flags_are_recomputed_not_trusted(self):
        self.prepare()
        self.mutate_links(lambda rows: rows[0]["candidates"][0].update(directional_packet_counts_equal=False))
        with self.assertRaisesRegex(ValueError, "corroboration"):
            self.validate()

    def test_changed_source_label_is_not_accepted_even_when_links_are_rehashed(self):
        self.prepare()
        self.mutate_links(lambda rows: rows[0]["candidates"][0].update(source_label="1"))
        with self.assertRaisesRegex(ValueError, "original CSV"):
            self.validate()

    def test_duplicate_source_records_remain_ambiguous(self):
        self.prepare(duplicate=True)
        r = self.validate()
        self.assertEqual(r["candidate_status_counts"]["multiple_same_label"], 1)
        self.assertEqual(r["mapping_graph"]["duplicate_key_groups_in_candidate_source_rows"], 1)
        self.assertEqual(r["mapping_graph"]["byte_equivalent_candidate_row_groups"], 1)
        self.assertEqual(r["transferred_labels"], 0)

    def test_conflicting_labels_never_get_majority_or_category_labels(self):
        self.prepare(conflicting=True)
        r = self.validate()
        self.assertEqual(r["candidate_status_counts"]["conflicting_labels"], 1)
        self.assertEqual(r["mapping_graph"]["duplicate_keys_with_binary_conflicts"], 1)
        self.assertEqual(r["trusted_label_distribution"], {})

    def test_one_source_record_to_multiple_native_windows_is_reported(self):
        packets = [(BASE_NS, frame()), (BASE_NS + 90_000_000_000, frame())]
        self.prepare(packets=packets, changes={"Ltime": str(BASE_NS // 1_000_000_000 + 91)})
        r = self.validate()
        self.assertEqual(r["mapping_graph"]["source_rows_to_multiple_native_flows"], 1)
        self.assertEqual(r["transferred_labels"], 0)

    def test_unmatched_is_unknown_not_a_benign_assignment(self):
        self.prepare(changes={"sport": "123"})
        r = self.validate()
        self.assertEqual(r["candidate_status_counts"]["unmatched"], 1)
        self.assertEqual(r["trusted_benign_labelled_flows"], 0)

    def test_duration_disagreement_is_measured_not_repaired(self):
        self.prepare(changes={"dur": "57"})
        r = self.validate()
        self.assertEqual(r["corroborated_flow_count"], 1)
        self.assertEqual(r["corroborated_checks"]["duration_exact_numeric_equal"], 0)

    def test_forged_flow_protocol_with_valid_hashes_fails_actual_packet_replay(self):
        self.prepare(forge_protocol=True)
        with self.assertRaisesRegex(ValueError, "Actual PCAP endpoint/protocol"):
            self.validate()

    def test_output_cannot_overwrite_previous_validation(self):
        self.prepare()
        self.validate()
        with self.assertRaises(FileExistsError):
            self.validate()


if __name__ == "__main__":
    unittest.main()
