"""Focused packet counterexamples; no model fitting or historical result writes."""

import json
import unittest

import numpy as np
import pandas as pd

from ml.inference.predict import CONTRACT_PATH, ROOT
from ml.preprocessing import audit_historical_compatibility as audit


class CompatibilityAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checks = {r["check"]: r for r in audit.diagnostic_checks()}

    def test_exact_78_feature_mapping_and_order(self):
        contract = json.loads(CONTRACT_PATH.read_text())
        names = [name for name, _ in audit.adapter.FEATURE_MAP]
        self.assertEqual(len(names), 78)
        self.assertEqual(len(set(names)), 78)
        self.assertEqual(names, contract["feature_names"])
        definitions = audit.formulas()
        for name, source in audit.adapter.FEATURE_MAP:
            with self.subTest(name=name):
                self.assertIn(source, definitions)
                status, reason = audit.feature_assessment(name, source)
                self.assertTrue(status)
                self.assertTrue(reason)

    def test_cwr_information_is_irrecoverably_lost_from_export(self):
        check = self.checks["cwr_information_loss"]
        self.assertTrue(check["observed"])  # Identical complete exported dictionaries.
        self.assertFalse(check["matches"])
        self.assertIn("no CSV-only adapter", check["reason"])

    def test_session_duplicates_first_packet(self):
        self.assertEqual(self.checks["session_first_packet_count"]["observed"], 2)
        self.assertFalse(self.checks["session_first_packet_count"]["matches"])

    def test_single_iat_and_idle_are_discarded(self):
        self.assertEqual(self.checks["two_packet_iat_total_seconds"]["observed"], 0)
        self.assertEqual(self.checks["idle_gap_seconds"]["observed"], 0)

    def test_representative_lengths_headers_and_std(self):
        self.assertEqual(self.checks["whole_frame_bytes"]["observed"], 118)
        self.assertEqual(self.checks["tcp_option_header_bytes"]["observed"], 40)
        self.assertEqual(self.checks["population_length_std"]["observed"], 1)

    def test_direction_duration_and_unit_transformation(self):
        for name in ("bidirectional_forward_packets", "bidirectional_backward_packets",
                     "duration_seconds", "packet_rate_per_second"):
            self.assertTrue(self.checks[name]["matches"], name)
        fwd, bwd = audit.Direction.FORWARD, audit.Direction.REVERSE
        raw = audit.flow_data([(audit.packet(0), fwd),
                               (audit.packet(1, direction=bwd), bwd),
                               (audit.packet(2, payload=6), fwd)])
        names = [name for name, _ in audit.adapter.FEATURE_MAP]
        features, _, rejected = audit.adapter.convert(pd.DataFrame([raw]), names)
        self.assertTrue(rejected.empty)
        self.assertEqual(list(features), names)
        self.assertEqual(features.shape, (1, 78))
        self.assertEqual(features.iloc[0]["Flow Duration"], 2_000_000)
        self.assertEqual(features.iloc[0]["Flow Packets/s"], 1.5)
        self.assertEqual(features.iloc[0]["Fwd Packets/s"], 1)
        self.assertEqual(features.iloc[0]["Bwd Packets/s"], .5)
        self.assertEqual(features.iloc[0]["Total Length of Fwd Packets"], 118)
        self.assertEqual(features.iloc[0]["Total Length of Bwd Packets"], 58)
        self.assertTrue(np.isfinite(features.to_numpy()).all())
        self.assertEqual(len(audit.adapter.TIME_SOURCES), 23)

    def test_actual_capture_packet_counts_expose_session_mismatch(self):
        pcap = ROOT / "data/pcap/bruteforce.pcap"
        if not pcap.exists():
            self.skipTest("Local PCAP fixture is required")
        names = json.loads(CONTRACT_PATH.read_text())["feature_names"]
        result = audit.real_capture(pcap, names)
        self.assertEqual(result["eligible_packets"], 606)
        self.assertEqual(result["exported_packet_total"], 636)
        self.assertEqual(result["exported_packet_total"] - result["eligible_packets"], result["extracted_flows"])
        self.assertEqual(result["valid_rows"], 30)
        self.assertEqual(result["rejected_rows"], 0)
        self.assertEqual(result["feature_count"], 78)
        self.assertTrue(result["exact_feature_order"])
        self.assertTrue(result["all_values_finite"])

    def test_saved_reference_is_limited_comparison_not_training_proof(self):
        if not audit.REFERENCE.exists():
            self.skipTest("Local saved reference comparison is required")
        reference = json.loads(audit.REFERENCE.read_text())
        self.assertEqual(len(reference["comparisons"]), 78)
        self.assertEqual(sum(r["matches"] for r in reference["comparisons"]), 54)
        self.assertEqual(len({r["feature"] for r in reference["comparisons"]}), 13)


if __name__ == "__main__":
    unittest.main()
