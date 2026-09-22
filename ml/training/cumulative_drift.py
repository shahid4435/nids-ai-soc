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

    df = pd.concat(
        frames,
        ignore_index=True
    )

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


def calculate_psi(
    expected,
    actual,
    bins=10
):

    expected = np.asarray(expected)
    actual = np.asarray(actual)

    breakpoints = np.percentile(
        expected,
        np.linspace(
            0,
            100,
            bins + 1
        )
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


def calculate_mean_psi(
    reference,
    current
):

    values = []

    for feature in features[:20]:

        value = calculate_psi(
            reference[feature],
            current[feature]
        )

        values.append(value)

    return np.mean(values)


reference = base.sample(
    20000,
    random_state=42
).reset_index(drop=True)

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


# Experimental settings

PSI_THRESHOLD = 0.10

CUMULATIVE_THRESHOLD = 0.30

CONSECUTIVE_REQUIRED = 2

consecutive_drift = 0

cumulative_drift = 0


print("\nCumulative drift experiment")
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


    current_psi = calculate_mean_psi(
        reference,
        batch
    )


    # Add only meaningful drift
    # to the cumulative score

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


    drift_signal = (
        current_psi
        >= PSI_THRESHOLD
    )


    if drift_signal:

        consecutive_drift += 1

    else:

        consecutive_drift = 0


    cumulative_signal = (
        cumulative_drift
        >= CUMULATIVE_THRESHOLD
    )


    if (
        cumulative_signal
        and consecutive_drift
        >= CONSECUTIVE_REQUIRED
    ):

        trigger = "RETRAIN"

    else:

        trigger = "MONITOR"


    print(
        f"Batch {batch_number}: "
        f"New={new_percentage:>3}% | "
        f"PSI={current_psi:.4f} | "
        f"Cumulative={cumulative_drift:.4f} | "
        f"Consecutive={consecutive_drift} | "
        f"{trigger}"
    )