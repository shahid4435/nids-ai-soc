import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score, confusion_matrix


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
    if c != "Label" and pd.api.types.is_numeric_dtype(base[c])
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
# Trigger settings
# -----------------------------
PSI_THRESHOLD = 0.25
RECALL_THRESHOLD = 70.0
CONSECUTIVE_DRIFT = 2


# -----------------------------
# Trigger states
# -----------------------------
psi_triggered = False
performance_triggered = False
combined_triggered = False

moderate_or_higher_count = 0


# -----------------------------
# Results
# -----------------------------
results = []


print("\nComparing Retraining Triggers")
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
    # Model performance
    # -------------------------
    predictions = model.predict(
        batch[features]
    )

    recall = recall_score(
        batch["Label"],
        predictions,
        zero_division=0
    ) * 100

    tn, fp, fn, tp = confusion_matrix(
        batch["Label"],
        predictions,
        labels=[0, 1]
    ).ravel()

    fpr = (
        fp / (fp + tn) * 100
        if (fp + tn) > 0
        else 0
    )

    # -------------------------
    # Count persistent drift
    # -------------------------
    if mean_psi >= 0.10:
        moderate_or_higher_count += 1
    else:
        moderate_or_higher_count = 0

    # -------------------------
    # Trigger 1: PSI only
    # -------------------------
    if (
        not psi_triggered
        and mean_psi >= PSI_THRESHOLD
    ):
        psi_triggered = True
        psi_trigger_batch = batch_number

    # -------------------------
    # Trigger 2: Performance only
    # -------------------------
    if (
        not performance_triggered
        and recall < RECALL_THRESHOLD
    ):
        performance_triggered = True
        performance_trigger_batch = batch_number

    # -------------------------
    # Trigger 3: Combined
    # -------------------------
    if (
        not combined_triggered
        and moderate_or_higher_count >= CONSECUTIVE_DRIFT
        and recall < RECALL_THRESHOLD
    ):
        combined_triggered = True
        combined_trigger_batch = batch_number

    results.append({
        "batch": batch_number,
        "new_percentage": new_percentage,
        "psi": mean_psi,
        "recall": recall,
        "fpr": fpr
    })

    print(
        f"Batch {batch_number}: "
        f"New={new_percentage:>3}% | "
        f"PSI={mean_psi:.4f} | "
        f"Recall={recall:.2f}% | "
        f"FPR={fpr:.4f}%"
    )


# -----------------------------
# Trigger summary
# -----------------------------
print("\n")
print("TRIGGER RESULTS")
print("--------------------------------")

if psi_triggered:
    print(
        f"PSI-only trigger: "
        f"Batch {psi_trigger_batch}"
    )
else:
    print("PSI-only trigger: Not triggered")

if performance_triggered:
    print(
        f"Performance-only trigger: "
        f"Batch {performance_trigger_batch}"
    )
else:
    print("Performance-only trigger: Not triggered")

if combined_triggered:
    print(
        f"Combined trigger: "
        f"Batch {combined_trigger_batch}"
    )
else:
    print("Combined trigger: Not triggered")


print("\n")
print("Trigger Settings")
print("--------------------------------")
print(f"PSI threshold: {PSI_THRESHOLD}")
print(f"Recall threshold: {RECALL_THRESHOLD}%")
print(
    f"Required consecutive drift batches: "
    f"{CONSECUTIVE_DRIFT}"
)