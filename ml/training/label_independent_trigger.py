import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier


# -----------------------------
# File paths
# -----------------------------
base_files = [
    "ml/data/raw/MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
]

new_files = [
    "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
]


# -----------------------------
# Load and clean data
# -----------------------------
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


# -----------------------------
# Features
# -----------------------------
features = [
    c for c in base.columns
    if c != "Label"
    and pd.api.types.is_numeric_dtype(base[c])
]

base = base[features + ["Label"]]
new = new[features + ["Label"]]

print("Number of features:", len(features))


# -----------------------------
# Train baseline
# -----------------------------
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


# -----------------------------
# PSI
# -----------------------------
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


# -----------------------------
# Reference traffic
# -----------------------------
reference = base.sample(
    20000,
    random_state=42
)


# -----------------------------
# Reference prediction behavior
# -----------------------------
reference_predictions = model.predict(
    reference[features]
)

reference_probabilities = model.predict_proba(
    reference[features]
)[:, 1]

reference_attack_rate = np.mean(
    reference_predictions == 1
) * 100

reference_avg_probability = np.mean(
    reference_probabilities
)

print("\nReference prediction behavior")
print("--------------------------------")
print(
    f"Attack prediction rate: "
    f"{reference_attack_rate:.2f}%"
)

print(
    f"Average attack probability: "
    f"{reference_avg_probability:.4f}"
)


# -----------------------------
# Traffic pools
# -----------------------------
old_pool = base.sample(
    50000,
    random_state=10
).reset_index(drop=True)

new_pool = new.sample(
    50000,
    random_state=20
).reset_index(drop=True)


# -----------------------------
# Progressive drift
# -----------------------------
new_percentages = [
    0,
    5,
    10,
    20,
    30,
    40,
    50,
    70,
    85,
    100
]

batch_size = 5000


# -----------------------------
# Observable trigger settings
# -----------------------------
PSI_THRESHOLD = 0.10
ATTACK_RATE_CHANGE = 20.0
PROBABILITY_CHANGE = 0.15

CONSECUTIVE_REQUIRED = 2

consecutive_signal = 0


# -----------------------------
# Experiment
# -----------------------------
print("\nLabel-independent trigger experiment")
print("--------------------------------")


for batch_number, new_percentage in enumerate(
    new_percentages,
    1
):

    new_count = int(
        batch_size * new_percentage / 100
    )

    old_count = batch_size - new_count

    old_start = (
        (batch_number - 1) * 5000
    )

    new_start = (
        (batch_number - 1) * 5000
    )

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

    # -------------------------
    # PSI
    # -------------------------
    psi_values = []

    for feature in features[:20]:

        psi = calculate_psi(
            reference[feature],
            batch[feature]
        )

        psi_values.append(psi)

    mean_psi = np.mean(psi_values)

    # -------------------------
    # Model behavior
    # -------------------------
    predictions = model.predict(
        batch[features]
    )

    probabilities = model.predict_proba(
        batch[features]
    )[:, 1]

    attack_rate = np.mean(
        predictions == 1
    ) * 100

    avg_probability = np.mean(
        probabilities
    )

    attack_rate_change = abs(
        attack_rate - reference_attack_rate
    )

    probability_change = abs(
        avg_probability -
        reference_avg_probability
    )

    # -------------------------
    # Observable signals
    # -------------------------
    psi_signal = (
        mean_psi >= PSI_THRESHOLD
    )

    attack_rate_signal = (
        attack_rate_change >= ATTACK_RATE_CHANGE
    )

    probability_signal = (
        probability_change >= PROBABILITY_CHANGE
    )

    signal_count = sum([
        psi_signal,
        attack_rate_signal,
        probability_signal
    ])

    # Require at least two signals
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
        f"AttackRate={attack_rate:.2f}% | "
        f"AvgProb={avg_probability:.4f} | "
        f"Signals={signal_count} | "
        f"{trigger}"
    )