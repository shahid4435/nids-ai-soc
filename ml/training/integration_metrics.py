"""Pure evaluation of already frozen integration-RF predictions.

No model is fitted or called here. Full retained-population metrics remain the
primary result; exact-vector strata are supplementary and never filter rows.
Undefined ratios are JSON null, with supports/denominators kept explicitly.
"""

from collections import defaultdict
from numbers import Real

import numpy as np

from ml.pipeline.schema import encode


LABELS = {0: "Benign", 1: "Malicious"}
SCORE_SEMANTICS = "uncalibrated RF positive-class score; not deployment probability"


def _inputs(y_true, y_pred, attack_scores):
    arrays = []
    for values, name in ((y_true, "true labels"), (y_pred, "predicted labels")):
        array = np.asarray(values)
        if (array.ndim != 1 or array.dtype.kind not in "iu"
                or not np.isin(array, [0, 1]).all()):
            # An empty Python list has float dtype but no invalid labels.
            if array.ndim != 1 or array.size:
                raise ValueError(f"Expected one-dimensional binary integer {name}")
        arrays.append(array.astype(np.int64))
    scores = np.asarray(attack_scores)
    if scores.ndim != 1 or scores.dtype.kind not in "iuf":
        raise ValueError("Attack scores must be a one-dimensional real numeric array")
    scores = scores.astype(np.float64)
    if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
        raise ValueError("Attack scores must be finite and in [0, 1]")
    if len({len(arrays[0]), len(arrays[1]), len(scores)}) != 1:
        raise ValueError("True labels, predictions and scores must align")
    return *arrays, scores


def _ratio(numerator, denominator):
    return float(numerator / denominator) if denominator else None


def _scores(scores):
    edges = [i / 10 for i in range(11)]
    histogram = np.histogram(scores, bins=edges)[0]
    return {
        "count": len(scores),
        "minimum": float(scores.min()) if len(scores) else None,
        "maximum": float(scores.max()) if len(scores) else None,
        "mean": float(scores.mean()) if len(scores) else None,
        "median": float(np.median(scores)) if len(scores) else None,
        "quantile_05": float(np.quantile(scores, 0.05)) if len(scores) else None,
        "quantile_95": float(np.quantile(scores, 0.95)) if len(scores) else None,
        "histogram": {
            "edges": edges,
            "counts": [int(value) for value in histogram],
            "interval_policy": "left-inclusive/right-exclusive; last includes 1.0",
        },
    }


def metrics(y_true, y_pred, attack_scores):
    """Return fixed-[0,1] confusion, per-class ratios and score distributions.

    Precision is undefined with no predicted members of a class; recall is
    undefined with no actual members. F1 is undefined when 2TP+FP+FN is zero.
    Neither absent classes nor empty strata are silently converted to zeros.
    """
    truth, prediction, scores = _inputs(y_true, y_pred, attack_scores)
    matrix = [[int(((truth == actual) & (prediction == predicted)).sum())
               for predicted in (0, 1)] for actual in (0, 1)]
    per_class = {}
    for value, name in LABELS.items():
        tp = matrix[value][value]
        fp = matrix[1 - value][value]
        fn = matrix[value][1 - value]
        support, predicted_support = tp + fn, tp + fp
        per_class[name] = {
            "label_value": value,
            "support": support,
            "predicted_support": predicted_support,
            "precision": _ratio(tp, predicted_support),
            "recall": _ratio(tp, support),
            "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        }
    benign, attack = per_class["Benign"], per_class["Malicious"]
    return {
        "count": len(truth),
        "class_order": ["Benign", "Malicious"],
        "confusion_matrix": matrix,
        "confusion_matrix_axes": {"rows": "actual", "columns": "predicted"},
        "accuracy": _ratio(matrix[0][0] + matrix[1][1], len(truth)),
        "attack_precision": attack["precision"],
        "attack_recall": attack["recall"],
        "attack_f1": attack["f1"],
        "false_positive_rate": _ratio(matrix[0][1], benign["support"]),
        "false_positive_rate_denominator": benign["support"],
        "per_class": per_class,
        "prediction_distribution": {
            name: per_class[name]["predicted_support"] for name in LABELS.values()
        },
        "score_distribution": _scores(scores),
        "scores_by_actual_class": {
            name: _scores(scores[truth == value]) for value, name in LABELS.items()
        },
        "score_is_calibrated": False,
        "score_semantics": SCORE_SEMANTICS,
    }


def feature_keys(feature_rows):
    """Exact ordered native-vector keys; only duration is normalized to float.

    Integer counters remain exact. Integer-valued numpy floating counters are
    accepted because DataFrame.to_numpy combines duration and integer columns.
    No rounding, tolerance, hashing-only comparison, or near-duplicate removal.
    """
    result = []
    for row in feature_rows:
        if len(row) != 9:
            raise ValueError("Expected nine ordered native feature values")
        values = []
        for index, value in enumerate(row):
            if (isinstance(value, (bool, np.bool_)) or not isinstance(value, Real)
                    or not np.isfinite(value) or value < 0):
                raise ValueError("Native vector values must be finite nonnegative real numbers")
            if index == 0:
                values.append(float(value))
            else:
                if int(value) != value or (index >= 7 and value > 255):
                    raise ValueError("Native counters/masks must be integers with valid flag masks")
                values.append(int(value))
        result.append(encode(values))
    return result


def evaluate_predictions(y_true, y_pred, attack_scores, feature_rows,
                         training_feature_rows, *, validation_feature_rows=None):
    """Summarize one previously produced prediction vector and exact strata.

    Final-test predictions can be evaluated once, persisted, and independently
    summarized again without calling the model or exposing labels for tuning.
    The optional validation membership flag is diagnostic, never a selector.
    """
    truth, prediction, scores = _inputs(y_true, y_pred, attack_scores)
    keys = feature_keys(feature_rows)
    if len(keys) != len(truth):
        raise ValueError("Feature rows must align with labels and predictions")
    training = set(feature_keys(training_feature_rows))
    seen = np.asarray([key in training for key in keys], dtype=bool)
    masks = {"train_seen": seen, "train_unseen": ~seen}
    if validation_feature_rows is not None:
        validation = set(feature_keys(validation_feature_rows))
        validation_seen = np.asarray([key in validation for key in keys], dtype=bool)
        masks.update(seen_in_validation=validation_seen,
                     not_seen_in_validation=~validation_seen)
    labels_by_vector = defaultdict(set)
    for key, label in zip(keys, truth):
        labels_by_vector[key].add(int(label))
    membership = {
        name: {
            "count": int(mask.sum()),
            "original_label_counts": {
                label: int(((truth == value) & mask).sum())
                for value, label in LABELS.items()
            },
        } for name, mask in masks.items()
    }
    return {
        "full": metrics(truth, prediction, scores),
        "strata": {
            name: metrics(truth[mask], prediction[mask], scores[mask])
            for name, mask in masks.items()
        },
        "pattern_membership": membership,
        "unique_exact_vectors": len(set(keys)),
        "repeated_exact_vector_rows": len(keys) - len(set(keys)),
        "mixed_label_exact_vectors": sum(len(labels) > 1 for labels in labels_by_vector.values()),
        "strata_policy": "supplementary exact-vector membership; all retained rows remain in full metrics",
        "score_semantics": SCORE_SEMANTICS,
    }
