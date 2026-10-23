"""IoT-23 parser/linkage tests with explicit synthetic publisher annotations."""

from decimal import Decimal
import json
from pathlib import Path
import tempfile
import unittest

from ml.pipeline.store import file_sha256
from ml.preprocessing.deterministic_flows import extract_capture
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame, write_capture
from ml.preprocessing.validate_iot23 import read_labels, validate, epoch_ns

FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents label det_label".split()


class Iot23Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="nids-iot23-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pcap = self.root / "input.pcap"
        self.labels = self.root / "conn.log.labeled"
        self.provenance = self.root / "provenance.json"
        self.first, self.repeat = self.root / "first", self.root / "repeat"

    def prepare(self, *, changes=None, second_row=None, packets=None, wrong_digest=False):
        write_capture(self.pcap, packets or [(BASE_NS, frame()), (BASE_NS + 100_000_000, frame(reverse=True))])
        extract_capture(self.pcap, self.first)
        extract_capture(self.pcap, self.repeat)
        flow = json.loads((self.first / "flows.jsonl").read_text().splitlines()[0])
        row = dict.fromkeys(FIELDS, "-")
        row.update(ts=str(Decimal(flow["start_epoch_ns"]) / 1_000_000_000), uid="fixture_uid", proto="tcp",
            duration=str(Decimal(flow["end_epoch_ns"] - flow["start_epoch_ns"]) / 1_000_000_000),
            orig_pkts=str(flow["features"]["fwd_packets"]), resp_pkts=str(flow["features"]["bwd_packets"]),
            orig_ip_bytes=str(flow["features"]["fwd_ip_bytes"]), resp_ip_bytes=str(flow["features"]["bwd_ip_bytes"]),
            label="Malicious", det_label="fixture detailed label")
        row.update({"id.orig_h": "192.0.2.1", "id.orig_p": "40000", "id.resp_h": "192.0.2.2", "id.resp_p": "21"})
        row.update(changes or {})
        rows = [row]
        if second_row is not None:
            rows.append(dict(row, **second_row))
        with self.labels.open("w") as stream:
            stream.write("#separator \\x09\n#fields\t" + "\t".join(FIELDS) + "\n#types\t" + "\t".join(["string"] * len(FIELDS)) + "\n")
            for r in rows:
                stream.write("\t".join(r[name] for name in FIELDS) + "\n")
        self.provenance.write_text(json.dumps(dict(publisher_pcap_sha256="0" * 64 if wrong_digest else file_sha256(self.pcap),
                                                   publisher_labels_sha256=file_sha256(self.labels))))

    def run_validation(self, name="result"):
        return validate(self.pcap, self.labels, self.first, self.repeat, self.provenance, self.root / name)

    def test_exact_unique_publisher_link_preserves_both_labels(self):
        self.prepare()
        result = self.run_validation()
        self.assertEqual(result["strong_one_to_one_flows"], 1)
        self.assertEqual(result["strong_publisher_label_counts"], {"Malicious": 1})
        row = json.loads((self.root / "result/flow_label_links.jsonl").read_text())
        self.assertEqual(row["linked_publisher_det_label"], "fixture detailed label")
        self.assertEqual(row["candidates"][0]["uid"], "fixture_uid")
        self.assertIn(file_sha256(self.labels), row["candidates"][0]["source_reference"])
        self.assertIsNone(row["binary_label"])
        self.assertFalse(result["training_ready"])

    def test_label_is_not_inferred_from_detail_or_ports(self):
        self.prepare(changes={"label": "Benign", "det_label": "DDoS"})
        result = self.run_validation()
        self.assertEqual(result["strong_publisher_label_counts"], {"Benign": 1})

    def test_unset_duration_is_not_imputed_but_single_packet_can_link(self):
        self.prepare(changes={"duration": "-"}, packets=[(BASE_NS, frame())])
        rows, _, _ = read_labels(self.labels)
        self.assertIsNone(rows[0]["end"])
        result = self.run_validation()
        self.assertEqual(result["strong_one_to_one_flows"], 1)
        self.assertEqual(result["empirical_edge_checks"]["verified_single_packet_unset_duration_edges"], 1)

    def test_unset_duration_with_multiple_packets_is_not_strong(self):
        self.prepare(changes={"duration": "-"})
        self.assertEqual(self.run_validation()["strong_one_to_one_flows"], 0)

    def test_zero_publisher_counters_are_not_filled_from_pcap(self):
        self.prepare(changes={"orig_pkts": "0", "resp_pkts": "0", "orig_ip_bytes": "0", "resp_ip_bytes": "0"})
        result = self.run_validation()
        self.assertEqual(result["strong_one_to_one_flows"], 0)
        self.assertEqual(result["official_zero_packet_counter_rows"], 1)

    def test_duplicate_uid_and_row_stay_ambiguous(self):
        self.prepare(second_row={})
        result = self.run_validation()
        self.assertEqual(result["native_flow_status_counts"]["ambiguous"], 1)
        self.assertEqual(result["official_duplicate_uid_extras"], 1)
        self.assertEqual(result["strong_one_to_one_flows"], 0)

    def test_conflicting_publisher_labels_are_not_resolved_by_voting(self):
        self.prepare(second_row={"uid": "other_uid", "label": "Benign"})
        result = self.run_validation()
        self.assertEqual(result["native_flow_status_counts"]["conflicting"], 1)
        self.assertEqual(result["strong_one_to_one_flows"], 0)

    def test_protocol_mismatch_is_unmatched_not_benign(self):
        self.prepare(changes={"proto": "udp"})
        result = self.run_validation()
        self.assertEqual(result["native_flow_status_counts"]["unmatched"], 1)
        self.assertEqual(result["native_tuple_without_any_publisher_tuple"], 1)
        self.assertEqual(result["same_tuple_but_no_temporal_candidate"], 0)

    def test_bad_publisher_digest_blocks_strong_links(self):
        self.prepare(wrong_digest=True)
        result = self.run_validation()
        self.assertFalse(result["publisher_pcap_digest_verified"])
        self.assertEqual(result["strong_one_to_one_flows"], 0)

    def test_timestamp_discrepancy_is_not_fixed_with_tolerance(self):
        self.prepare(changes={"duration": "0.100001"})
        result = self.run_validation()
        self.assertEqual(result["strong_one_to_one_flows"], 0)
        self.assertEqual(result["candidate_disagreements"]["candidate_known_end_disagreement"], 1)

    def test_epoch_parser_retains_precision_and_rejects_invalid_values(self):
        self.assertEqual(epoch_ns("1545403816.962094"), 1545403816962094000)
        for value in ("-", "NaN", "Infinity", "-1", "0.0000000001"):
            with self.assertRaises(ValueError):
                epoch_ns(value)

    def test_declared_schema_and_row_width_are_required(self):
        self.labels.write_text("#separator \\x09\n#fields\tts\tuid\n#types\ttime\tstring\n1\n")
        with self.assertRaises(ValueError):
            read_labels(self.labels)

    def test_repeated_validation_is_identical_and_non_overwriting(self):
        self.prepare()
        self.assertEqual(self.run_validation("a"), self.run_validation("b"))
        for name in ("flow_label_links.jsonl", "validation.json"):
            self.assertEqual((self.root / "a" / name).read_bytes(), (self.root / "b" / name).read_bytes())
        with self.assertRaises(FileExistsError):
            self.run_validation("a")


if __name__ == "__main__":
    unittest.main()
