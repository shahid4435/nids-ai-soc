"""Identify the source labels of seed 44 old attacks lost after cycle-2 retraining.

Place beside grouped_policy_validation.py in ml/training and run from the
project root:
    python ml/training/seed44_group_label_diagnostic.py

This diagnostic reproduces the grouped split and adaptive cycle-2 update. It
then maps newly missed old-test feature fingerprints back to the original
CICIDS2017 labels in the three historical CSV files.
"""

from pathlib import Path
import sys

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

import grouped_policy_validation as experiment

SEED = 44
OLD_FILES = (
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
)


def labelled_old_rows(model_module):
    """Load old rows using the experiment's cleaning while retaining labels."""
    frames = []
    for filename in OLD_FILES:
        path = Path(model_module.DATA_DIR) / filename
        df = pd.read_csv(path, low_memory=False)
        df.columns = df.columns.str.strip()
        label_column = df.columns[-1]
        original_label = df[label_column].astype(str).str.strip().str.upper()
        clean = df.replace([np.inf, -np.inf], np.nan).dropna()
        original_label = original_label.loc[clean.index]
        features = clean.drop(columns=[label_column]).select_dtypes(include=[np.number])
        if tuple(features.columns) != tuple(model_module.FEATURE_COLUMNS):
            raise ValueError(f"Feature columns differ in {filename}")
        frame = pd.DataFrame({
            "Fingerprint": experiment.fingerprints(features.to_numpy()),
            "Source File": filename,
            "Original Label": original_label.to_numpy(),
        })
        frames.append(frame)
    return pd.concat(frames, ignore_index=True)


def main():
    model_module = experiment.fixed.old_module(SEED)
    splits, _, cycles = experiment.inputs(model_module, SEED)
    train_X, train_y, test_X, test_y = splits["Grouped exact-feature split"]

    before_model, _ = model_module.train_model(train_X, train_y)
    before_prediction = before_model.predict(test_X)

    cycle_X, cycle_y = cycles[1]
    attack_positions = np.flatnonzero(cycle_y == 1)
    sample_count = max(
        1, int(len(attack_positions) * model_module.NEW_SAMPLE_PERCENT / 100)
    )
    sampled = np.random.RandomState(SEED + 2).choice(
        attack_positions, size=sample_count, replace=False
    )
    after_model, _ = model_module.train_model(
        np.vstack([train_X, cycle_X[sampled]]),
        np.concatenate([train_y, cycle_y[sampled]]),
    )
    after_prediction = after_model.predict(test_X)

    lost = (test_y == 1) & (before_prediction == 1) & (after_prediction == 0)
    gained = (test_y == 1) & (before_prediction == 0) & (after_prediction == 1)
    lost_hashes = experiment.fingerprints(test_X[lost])
    group_counts = pd.Series(lost_hashes).value_counts().rename("Newly Missed Test Rows")

    before_probability = before_model.predict_proba(test_X[lost])[:, 1]
    after_probability = after_model.predict_proba(test_X[lost])[:, 1]
    probability = pd.DataFrame({
        "Fingerprint": lost_hashes,
        "Before Attack Probability": before_probability,
        "After Attack Probability": after_probability,
    }).groupby("Fingerprint").agg(
        **{
            "Before Attack Probability": ("Before Attack Probability", "mean"),
            "After Attack Probability": ("After Attack Probability", "mean"),
        }
    )

    source = labelled_old_rows(model_module)
    source_matches = source[source["Fingerprint"].isin(group_counts.index)]
    labels = (
        source_matches.groupby(["Fingerprint", "Source File", "Original Label"])
        .size().rename("Rows in Full Cleaned Source").reset_index()
    )
    summary = labels.merge(group_counts, left_on="Fingerprint", right_index=True)
    summary = summary.merge(probability, left_on="Fingerprint", right_index=True)
    rank = group_counts.rank(method="first", ascending=False).astype(int).rename("Group Rank")
    summary = summary.merge(rank, left_on="Fingerprint", right_index=True)
    summary = summary[[
        "Group Rank", "Fingerprint", "Newly Missed Test Rows",
        "Source File", "Original Label", "Rows in Full Cleaned Source",
        "Before Attack Probability", "After Attack Probability",
    ]].sort_values(["Group Rank", "Source File", "Original Label"])

    output = ROOT / "ml" / "results" / "grouped_policy_validation" / "seed_44"
    output.mkdir(parents=True, exist_ok=True)
    destination = output / "missed_group_labels.csv"
    summary.to_csv(destination, index=False)

    print("SEED 44 CYCLE-2 OLD-ATTACK LOSS")
    print("Old test attacks:", int((test_y == 1).sum()))
    print("Correct before, missed after:", int(lost.sum()))
    print("Missed before, correct after:", int(gained.sum()))
    print("Distinct newly missed feature groups:", len(group_counts))
    print("\nSOURCE LABELS AND MODEL PROBABILITIES")
    print(summary.round({
        "Before Attack Probability": 4,
        "After Attack Probability": 4,
    }).to_string(index=False))
    print("\nSaved:", destination)


if __name__ == "__main__":
    main()
