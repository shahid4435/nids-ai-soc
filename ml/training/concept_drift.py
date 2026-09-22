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
# Train baseline model
# -----------------------------
print("\nTraining baseline model...")

train = base.sample(
    min(100000, len(base)),
    random_state=42
)

X_train = train[features]
y_train = train["Label"]

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

print("Baseline model trained.")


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
# Calculate drift
# -----------------------------
print("\nChecking traffic drift...")

sample_features = features[:20]

reference = base.sample(
    min(20000, len(base)),
    random_state=42
)

new_shuffled = new.sample(frac=1, random_state=42)

batch_size = len(new_shuffled) // 10

batches = [
    new_shuffled.iloc[i:i + batch_size]
    for i in range(0, batch_size * 10, batch_size)
]

for i, batch in enumerate(batches, 1):

    psi_values = []

    for feature in sample_features:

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
        f"Batch {i}: "
        f"PSI = {mean_psi:.4f} -> {status}"
    )