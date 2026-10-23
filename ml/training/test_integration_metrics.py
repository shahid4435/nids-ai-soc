"""Focused pure tests: no real holdout files or model fitting."""

import json
import unittest

import numpy as np

from ml.pipeline.schema import encode
from ml.training.integration_metrics import evaluate_predictions, feature_keys, metrics


def vector(duration=0, packets=1):
    return [duration, packets, 0, 40 * packets, 0, 0, 0, 2, 0]


class IntegrationMetricsTests(unittest.TestCase):
    def test_known_confusion_and_class_denominators(self):
        result = metrics([0, 0, 0, 1, 1], [0, 1, 0, 0, 1], [0.1, 0.8, 0.2, 0.4, 0.9])
        self.assertEqual(result["confusion_matrix"], [[2, 1], [1, 1]])
        self.assertEqual(result["accuracy"], 0.6)
        self.assertEqual(result["attack_precision"], 0.5)
        self.assertEqual(result["attack_recall"], 0.5)
        self.assertEqual(result["attack_f1"], 0.5)
        self.assertEqual(result["false_positive_rate"], 1 / 3)
        self.assertEqual(result["false_positive_rate_denominator"], 3)
        self.assertEqual(result["per_class"]["Benign"]["support"], 3)
        self.assertEqual(result["prediction_distribution"], {"Benign": 3, "Malicious": 2})

    def test_absent_class_ratios_remain_null(self):
        result = metrics([0, 0], [0, 0], [0, 0.1])
        attack = result["per_class"]["Malicious"]
        self.assertEqual(attack["support"], 0)
        self.assertIsNone(attack["precision"])
        self.assertIsNone(attack["recall"])
        self.assertIsNone(attack["f1"])
        self.assertEqual(result["false_positive_rate"], 0)
        only_attacks = metrics([1], [0], [0.1])
        self.assertIsNone(only_attacks["false_positive_rate"])
        self.assertIsNone(only_attacks["attack_precision"])
        self.assertEqual(only_attacks["attack_recall"], 0)

    def test_empty_stratum_is_explicit_and_json_safe(self):
        result = metrics([], [], [])
        self.assertEqual(result["confusion_matrix"], [[0, 0], [0, 0]])
        self.assertIsNone(result["accuracy"])
        self.assertIsNone(result["attack_recall"])
        self.assertIsNone(result["false_positive_rate"])
        self.assertIsNone(result["score_distribution"]["mean"])
        json.dumps(result, allow_nan=False)

    def test_score_histogram_preserves_both_endpoints(self):
        result = metrics([0, 0, 1, 1], [0, 0, 1, 1], [0, 0.1, 0.9, 1])
        counts = result["score_distribution"]["histogram"]["counts"]
        self.assertEqual(sum(counts), 4)
        self.assertEqual(counts[0], 1)
        self.assertEqual(counts[1], 1)
        self.assertEqual(counts[-1], 2)
        self.assertFalse(result["score_is_calibrated"])

    def test_invalid_labels_scores_and_lengths_are_rejected(self):
        for actual, prediction, scores in [
                ([2], [1], [0.8]), ([0], [3], [0.8]),
                ([True], [1], [0.8]), ([0.0], [1], [0.8]),
                ([0], [1], [float("nan")]), ([0], [1], [float("inf")]),
                ([0], [1], [-0.1]), ([0], [1], [1.1]),
                ([0], [1], ["0.8"]), ([0], [], [0.8]),
                ([[0]], [1], [0.8])]:
            with self.subTest(actual=actual, prediction=prediction, scores=scores):
                with self.assertRaises(ValueError):
                    metrics(actual, prediction, scores)

    def test_duration_normalization_is_exact_without_rounding(self):
        self.assertEqual(feature_keys([vector(0)]), feature_keys([vector(0.0)]))
        self.assertNotEqual(feature_keys([vector(0.1)]), feature_keys([vector(0.10000000001)]))
        self.assertNotEqual(feature_keys([vector(0, 1)]), feature_keys([vector(0, 2)]))
        self.assertEqual(feature_keys([vector(0.1)]), feature_keys(np.array([vector(0.1)])))

    def test_invalid_vectors_fail_instead_of_coercion(self):
        invalid = [vector()[:-1], vector() + [0]]
        for value in [float("nan"), float("inf"), -1, True, "0"]:
            row = vector()
            row[0] = value
            invalid.append(row)
        for index, value in [(1, 1.1), (7, 256), (8, -1)]:
            row = vector()
            row[index] = value
            invalid.append(row)
        for row in invalid:
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    feature_keys([row])

    def test_collisions_retain_both_labels_and_full_population(self):
        features = [vector(0), vector(0), vector(1)]
        result = evaluate_predictions([0, 1, 1], [0, 0, 1], [0.1, 0.1, 0.9],
                                      features, [vector(0)], validation_feature_rows=[vector(1)])
        self.assertEqual(result["full"]["count"], 3)
        self.assertEqual(result["mixed_label_exact_vectors"], 1)
        self.assertEqual(result["unique_exact_vectors"], 2)
        self.assertEqual(result["repeated_exact_vector_rows"], 1)
        self.assertEqual(result["strata"]["train_seen"]["count"], 2)
        self.assertEqual(result["strata"]["train_unseen"]["count"], 1)
        self.assertEqual(result["pattern_membership"]["train_seen"]["original_label_counts"],
                         {"Benign": 1, "Malicious": 1})
        self.assertEqual(result["strata"]["seen_in_validation"]["count"], 1)

    def test_deterministic_machine_readable_reproduction(self):
        args = ([0, 1], [0, 1], [0.2, 0.9], [vector(), vector(1)], [vector()])
        first = evaluate_predictions(*args)
        second = evaluate_predictions(*args)
        self.assertEqual(encode(first), encode(second))
        self.assertEqual(first["strata"]["train_seen"]["count"]
                         + first["strata"]["train_unseen"]["count"], first["full"]["count"])

    def test_empty_membership_and_alignment(self):
        result = evaluate_predictions([1], [1], [1], [vector()], [])
        self.assertEqual(result["strata"]["train_seen"]["count"], 0)
        self.assertIsNone(result["strata"]["train_seen"]["attack_recall"])
        self.assertNotIn("seen_in_validation", result["strata"])
        with self.assertRaises(ValueError):
            evaluate_predictions([1], [1], [1], [], [])


if __name__ == "__main__":
    unittest.main()
