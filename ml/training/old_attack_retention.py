import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import recall_score, confusion_matrix


# -----------------------------------
# Load original training data
# -----------------------------------

base_files = [
    "ml/data/raw/MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
]

base_data = []

for file in base_files:
    df = pd.read_csv(file)
    df.columns = df.columns.str.strip()

    df["Label"] = df["Label"].apply(
        lambda x: 0 if x == "BENIGN" else 1
    )

    base_data.append(df)

base = pd.concat(base_data, ignore_index=True)


# -----------------------------------
# Load DDoS data
# -----------------------------------

ddos_file = (
    "ml/data/raw/MachineLearningCVE/"
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

ddos = pd.read_csv(ddos_file)
ddos.columns = ddos.columns.str.strip()

ddos["Label"] = ddos["Label"].apply(
    lambda x: 0 if x == "BENIGN" else 1
)


# -----------------------------------
# Prepare data
# -----------------------------------

def prepare(df):
    X = df.drop(columns=["Label"])
    y = df["Label"]

    X = X.replace([float("inf"), -float("inf")], 0)
    X = X.fillna(0)

    return X, y


X_base, y_base = prepare(base)


# -----------------------------------
# Create new DDoS training data
# -----------------------------------

_, drift_batch = train_test_split(
    ddos,
    test_size=10000,
    stratify=ddos["Label"],
    random_state=42
)

new_data, _ = train_test_split(
    drift_batch,
    test_size=0.5,
    stratify=drift_batch["Label"],
    random_state=42
)


X_new, y_new = prepare(new_data)


# -----------------------------------
# Train baseline model
# -----------------------------------

print("\nTraining baseline model...")

baseline = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

baseline.fit(X_base, y_base)


# -----------------------------------
# Train batch-only model
# -----------------------------------

print("Training batch-only model...")

batch_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

batch_model.fit(X_new, y_new)


# -----------------------------------
# Train incremental model
# -----------------------------------

print("Training incremental model...")

incremental_data = pd.concat(
    [base, new_data],
    ignore_index=True
)

X_incremental, y_incremental = prepare(incremental_data)

incremental_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

incremental_model.fit(
    X_incremental,
    y_incremental
)


# -----------------------------------
# Load previously known attacks
# -----------------------------------

print("\nLoading old attack traffic...")

known_attacks = []

for file in [
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
]:

    df = pd.read_csv(file)
    df.columns = df.columns.str.strip()

    df = df[df["Label"] != "BENIGN"]

    df["Label"] = 1

    known_attacks.append(df)


old_attacks = pd.concat(
    known_attacks,
    ignore_index=True
)

X_old, y_old = prepare(old_attacks)


# -----------------------------------
# Evaluate old attacks
# -----------------------------------

def evaluate(model, name):

    prediction = model.predict(X_old)

    recall = recall_score(
        y_old,
        prediction
    )

    print(
        name,
        "Old Attack Recall:",
        round(recall * 100, 2),
        "%"
    )


print("\n==============================")
print("OLD ATTACK RETENTION")
print("==============================")


evaluate(
    baseline,
    "Baseline"
)

evaluate(
    batch_model,
    "Batch-only"
)

evaluate(
    incremental_model,
    "Incremental"
)