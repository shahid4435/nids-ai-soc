import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier

base_files = [
    "ml/data/raw/MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
]

new_files = [
    "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
]


def load_data(files):

    frames = []

    for file in files:
        df = pd.read_csv(file)
        df.columns = df.columns.str.strip()
        frames.append(df)

    df = pd.concat(frames, ignore_index=True)

    df["Label"] = df["Label"].str.strip()

    df["Label"] = np.where(
        df["Label"] == "BENIGN",
        0,
        1
    )

    df = df.replace(
        [np.inf, -np.inf],
        np.nan
    )

    df = df.dropna()

    return df


print("Loading data...")

base = load_data(base_files)
new = load_data(new_files)

print("Base traffic:", len(base))
print("New traffic:", len(new))


features = [
    c for c in base.columns
    if c != "Label"
    and pd.api.types.is_numeric_dtype(base[c])
]

base = base[features + ["Label"]]
new = new[features + ["Label"]]

print("Number of features:", len(features))


# --------------------------------------------------
# Train baseline model
# --------------------------------------------------

train = base.sample(
    100000,
    random_state=42
)

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

print("\nTraining baseline model...")

model.fit(
    train[features],
    train["Label"]
)

print("Baseline model trained.")


# --------------------------------------------------
# PSI
# --------------------------------------------------

def calculate_psi(
    expected,
    actual,
    bins=10
):

    expected = np.asarray(expected)
    actual = np.asarray(actual)

    breakpoints = np.percentile(
        expected,
        np.linspace(0, 100, bins + 1)
    )

    breakpoints = np.unique(
        breakpoints
    )

    if len(breakpoints) < 3:
        return 0

    expected_counts, _ = np.histogram(
        expected,
        bins=breakpoints
    )

    actual_counts, _ = np.histogram(
        actual,
        bins=breakpoints
    )

    expected_pct = (
        expected_counts
        / len(expected)
    )

    actual_pct = (
        actual_counts
        / len(actual)
    )

    expected_pct = np.where(
        expected_pct == 0,
        0.0001,
        expected_pct
    )

    actual_pct = np.where(
        actual_pct == 0,
        0.0001,
        actual_pct
    )

    return np.sum(
        (actual_pct - expected_pct)
        * np.log(
            actual_pct
            / expected_pct
        )
    )


def mean_psi(
    reference,
    current
):

    values = []

    for feature in features[:20]:

        values.append(
            calculate_psi(
                reference[feature],
                current[feature]
            )
        )

    return np.mean(values)


# --------------------------------------------------
# Prediction distribution
# --------------------------------------------------

def prediction_distribution(
    probabilities,
    bins=10
):

    edges = np.linspace(
        0,
        1,
        bins + 1
    )

    counts, _ = np.histogram(
        probabilities,
        bins=edges
    )

    return counts / len(probabilities)


def distribution_difference(
    reference_dist,
    current_dist
):

    return np.sum(
        np.abs(
            reference_dist
            - current_dist
        )
    ) / 2


# --------------------------------------------------
# Reference behavior
# --------------------------------------------------

reference = base.sample(
    20000,
    random_state=42
).reset_index(drop=True)

reference_probabilities = model.predict_proba(
    reference[features]
)[:, 1]

reference_distribution = prediction_distribution(
    reference_probabilities
)


# --------------------------------------------------
# Pools
# --------------------------------------------------

old_pool = base.sample(
    50000,
    random_state=10
).reset_index(drop=True)

new_pool = new.sample(
    50000,
    random_state=20
).reset_index(drop=True)


new_percentages = [
    0, 5, 10, 20, 30,
    40, 50, 70, 85, 100
]

batch_size = 5000


# --------------------------------------------------
# Hybrid trigger settings
# --------------------------------------------------

PSI_THRESHOLD = 0.10

CUMULATIVE_THRESHOLD = 0.30

PREDICTION_CHANGE_THRESHOLD = 0.10

CONFIDENCE_CHANGE_THRESHOLD = 0.03

CONSECUTIVE_REQUIRED = 2

cumulative_drift = 0
consecutive_signal = 0


print("\nHybrid retraining trigger")
print("--------------------------------")


for batch_number, new_percentage in enumerate(
    new_percentages,
    1
):

    new_count = int(
        batch_size
        * new_percentage
        / 100
    )

    old_count = (
        batch_size
        - new_count
    )


    old_start = (
        batch_number - 1
    ) * 5000

    new_start = (
        batch_number - 1
    ) * 5000


    old_data = old_pool.iloc[
        old_start:
        old_start + old_count
    ]

    new_data = new_pool.iloc[
        new_start:
        new_start + new_count
    ]


    batch = pd.concat(
        [
            old_data,
            new_data
        ],
        ignore_index=True
    )


    # --------------------------------------------------
    # 1. PSI
    # --------------------------------------------------

    current_psi = mean_psi(
        reference,
        batch
    )


    # --------------------------------------------------
    # 2. Cumulative drift
    # --------------------------------------------------

    if current_psi >= PSI_THRESHOLD:

        cumulative_drift += (
            current_psi
            - PSI_THRESHOLD
        )

    else:

        cumulative_drift = max(
            0,
            cumulative_drift - 0.02
        )


    cumulative_signal = (
        cumulative_drift
        >= CUMULATIVE_THRESHOLD
    )


    # --------------------------------------------------
    # 3. Prediction distribution
    # --------------------------------------------------

    probabilities = model.predict_proba(
        batch[features]
    )[:, 1]

    current_distribution = (
        prediction_distribution(
            probabilities
        )
    )

    prediction_change = (
        distribution_difference(
            reference_distribution,
            current_distribution
        )
    )


    prediction_signal = (
        prediction_change
        >= PREDICTION_CHANGE_THRESHOLD
    )


    # --------------------------------------------------
    # 4. Confidence
    # --------------------------------------------------

    confidence = np.maximum(
        probabilities,
        1 - probabilities
    )

    mean_confidence = np.mean(
        confidence
    )

    reference_confidence = np.mean(
        np.maximum(
            reference_probabilities,
            1 - reference_probabilities
        )
    )

    confidence_change = abs(
        mean_confidence
        - reference_confidence
    )

    confidence_signal = (
        confidence_change
        >= CONFIDENCE_CHANGE_THRESHOLD
    )


    # --------------------------------------------------
    # 5. Hybrid evidence
    # --------------------------------------------------

    signal_count = sum([
        current_psi >= PSI_THRESHOLD,
        cumulative_signal,
        prediction_signal,
        confidence_signal
    ])


    if signal_count >= 2:

        consecutive_signal += 1

    else:

        consecutive_signal = 0


    if (
        consecutive_signal
        >= CONSECUTIVE_REQUIRED
    ):

        trigger = "RETRAIN"

    else:

        trigger = "MONITOR"


    # --------------------------------------------------
    # 6. Retrospective evaluation
    # --------------------------------------------------

    true_labels = batch["Label"]

    predictions = model.predict(
        batch[features]
    )

    attack_mask = (
        true_labels == 1
    )

    benign_mask = (
        true_labels == 0
    )

    if attack_mask.sum() > 0:

        recall = (
            predictions[attack_mask] == 1
        ).mean() * 100

    else:

        recall = np.nan


    if benign_mask.sum() > 0:

        fpr = (
            predictions[benign_mask] == 1
        ).mean() * 100

    else:

        fpr = np.nan


    print(
        f"Batch {batch_number}: "
        f"New={new_percentage:>3}% | "
        f"PSI={current_psi:.4f} | "
        f"Cumulative={cumulative_drift:.4f} | "
        f"PredDist={prediction_change:.4f} | "
        f"ConfChange={confidence_change:.4f} | "
        f"Recall={recall:.2f}% | "
        f"FPR={fpr:.2f}% | "
        f"Signals={signal_count} | "
        f"{trigger}"
    )