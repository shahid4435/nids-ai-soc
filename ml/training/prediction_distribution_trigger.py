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
    df["Label"] = np.where(df["Label"] == "BENIGN", 0, 1)

    df = df.replace([np.inf, -np.inf], np.nan)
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


train = base.sample(100000, random_state=42)

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

print("\nTraining baseline model...")

model.fit(train[features], train["Label"])

print("Baseline model trained.")


def calculate_psi(expected, actual, bins=10):

    expected = np.asarray(expected)
    actual = np.asarray(actual)

    breakpoints = np.percentile(
        expected,
        np.linspace(0, 100, bins + 1)
    )

    breakpoints = np.unique(breakpoints)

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

    expected_pct = expected_counts / len(expected)
    actual_pct = actual_counts / len(actual)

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
        * np.log(actual_pct / expected_pct)
    )


def prediction_distribution(probabilities, bins=10):

    edges = np.linspace(0, 1, bins + 1)

    counts, _ = np.histogram(
        probabilities,
        bins=edges
    )

    return counts / len(probabilities)


def distribution_difference(reference_dist, current_dist):

    return np.sum(
        np.abs(
            reference_dist - current_dist
        )
    ) / 2


reference = base.sample(
    20000,
    random_state=42
)

reference_probabilities = model.predict_proba(
    reference[features]
)[:, 1]

reference_distribution = prediction_distribution(
    reference_probabilities
)

print("\nReference prediction distribution")
print("--------------------------------")

print(
    np.round(
        reference_distribution,
        4
    )
)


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


PSI_THRESHOLD = 0.10

DISTRIBUTION_THRESHOLD = 0.20

CONSECUTIVE_REQUIRED = 2

consecutive_signal = 0


print("\nPrediction-distribution label-independent trigger")
print("--------------------------------")


for batch_number, new_percentage in enumerate(
    new_percentages,
    1
):

    new_count = int(
        batch_size * new_percentage / 100
    )

    old_count = batch_size - new_count

    old_start = (batch_number - 1) * 5000
    new_start = (batch_number - 1) * 5000


    old_data = old_pool.iloc[
        old_start:old_start + old_count
    ]

    new_data = new_pool.iloc[
        new_start:new_start + new_count
    ]


    batch = pd.concat(
        [old_data, new_data],
        ignore_index=True
    )


    # Traffic distribution drift

    psi_values = []

    for feature in features[:20]:

        psi = calculate_psi(
            reference[feature],
            batch[feature]
        )

        psi_values.append(psi)


    mean_psi = np.mean(psi_values)


    # Model prediction distribution

    probabilities = model.predict_proba(
        batch[features]
    )[:, 1]

    current_distribution = prediction_distribution(
        probabilities
    )


    distribution_change = distribution_difference(
        reference_distribution,
        current_distribution
    )


    psi_signal = (
        mean_psi >= PSI_THRESHOLD
    )

    distribution_signal = (
        distribution_change
        >= DISTRIBUTION_THRESHOLD
    )


    signal_count = sum([
        psi_signal,
        distribution_signal
    ])


    if signal_count >= 2:
        consecutive_signal += 1
    else:
        consecutive_signal = 0


    if consecutive_signal >= CONSECUTIVE_REQUIRED:
        trigger = "RETRAIN"
    else:
        trigger = "MONITOR"


    print(
        f"Batch {batch_number}: "
        f"New={new_percentage:>3}% | "
        f"PSI={mean_psi:.4f} | "
        f"PredictionDistChange={distribution_change:.4f} | "
        f"Signals={signal_count} | "
        f"{trigger}"
    )