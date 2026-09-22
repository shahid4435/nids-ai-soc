import pandas as pd
import numpy as np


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
# Select numeric features
# -----------------------------
features = [
    c for c in base.columns
    if c != "Label" and pd.api.types.is_numeric_dtype(base[c])
]

base = base[features + ["Label"]]
new = new[features + ["Label"]]

print("Number of features:", len(features))


# -----------------------------
# PSI calculation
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

    psi = np.sum(
        (actual_pct - expected_pct)
        * np.log(actual_pct / expected_pct)
    )

    return psi


# -----------------------------
# Create reference traffic
# -----------------------------
reference = base.sample(
    20000,
    random_state=42
)

# -----------------------------
# Prepare traffic pools
# -----------------------------
old_pool = base.sample(
    50000,
    random_state=10
)

new_pool = new.sample(
    50000,
    random_state=20
)

old_pool = old_pool.reset_index(drop=True)
new_pool = new_pool.reset_index(drop=True)


# -----------------------------
# Progressive drift
# -----------------------------
# Percentage of new traffic
# introduced into each batch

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

print("\nProgressive drift experiment")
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

    psi_values = []

    for feature in features[:20]:

        psi = calculate_psi(
            reference[feature],
            batch[feature]
        )

        psi_values.append(psi)

    mean_psi = np.mean(psi_values)

    if mean_psi < 0.10:
        status = "NO SIGNIFICANT DRIFT"

    elif mean_psi < 0.25:
        status = "MODERATE DRIFT"

    else:
        status = "SIGNIFICANT DRIFT"

    print(
        f"Batch {batch_number}: "
        f"New Traffic = {new_percentage:>3}% | "
        f"PSI = {mean_psi:.4f} | "
        f"{status}"
    )