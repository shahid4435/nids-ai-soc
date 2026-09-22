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
# Load new attack data
# -----------------------------------

ddos_file = (
    "ml/data/raw/MachineLearningCVE/"
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

portscan_file = (
    "ml/data/raw/MachineLearningCVE/"
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
)

ddos = pd.read_csv(ddos_file)
portscan = pd.read_csv(portscan_file)

for df in [ddos, portscan]:
    df.columns = df.columns.str.strip()
    df["Label"] = df["Label"].apply(
        lambda x: 0 if x == "BENIGN" else 1
    )


# -----------------------------------
# Prepare function
# -----------------------------------

def prepare(df):
    X = df.drop(columns=["Label"])
    y = df["Label"]

    X = X.replace([float("inf"), -float("inf")], 0)
    X = X.fillna(0)

    return X, y


X_base, y_base = prepare(base)


# -----------------------------------
# Create new attack training data
# -----------------------------------

_, ddos_batch = train_test_split(
    ddos,
    test_size=5000,
    stratify=ddos["Label"],
    random_state=42
)

_, portscan_batch = train_test_split(
    portscan,
    test_size=5000,
    stratify=portscan["Label"],
    random_state=42
)

new_data = pd.concat(
    [ddos_batch, portscan_batch],
    ignore_index=True
)

new_train, new_test = train_test_split(
    new_data,
    test_size=0.5,
    stratify=new_data["Label"],
    random_state=42
)

X_new, y_new = prepare(new_train)
X_new_test, y_new_test = prepare(new_test)


# -----------------------------------
# Train baseline
# -----------------------------------

print("\nTraining baseline model...")

baseline = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

baseline.fit(X_base, y_base)


# -----------------------------------
# Train batch-only
# -----------------------------------

print("Training batch-only model...")

batch_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

batch_model.fit(X_new, y_new)


# -----------------------------------
# Train incremental
# -----------------------------------

print("Training incremental model...")

incremental_data = pd.concat(
    [base, new_train],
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
# New attack evaluation
# -----------------------------------

def evaluate_new(model, name):

    prediction = model.predict(X_new_test)

    recall = recall_score(
        y_new_test,
        prediction
    )

    tn, fp, fn, tp = confusion_matrix(
        y_new_test,
        prediction
    ).ravel()

    fpr = fp / (fp + tn)

    print(
        name,
        "- New Attack Recall:",
        round(recall * 100, 2),
        "%",
        "| FPR:",
        round(fpr * 100, 2),
        "%"
    )


print("\n==============================")
print("NEW ATTACK DETECTION")
print("==============================")

evaluate_new(baseline, "Baseline")
evaluate_new(batch_model, "Batch-only")
evaluate_new(incremental_model, "Incremental")


# -----------------------------------
# Old attack retention
# -----------------------------------

print("\nLoading old attacks...")

old_files = [
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
]

old_data = []

for file in old_files:
    df = pd.read_csv(file)
    df.columns = df.columns.str.strip()

    df = df[df["Label"] != "BENIGN"].copy()
    df["Label"] = 1

    old_data.append(df)

old_attacks = pd.concat(
    old_data,
    ignore_index=True
)

X_old, y_old = prepare(old_attacks)


def evaluate_old(model, name):

    prediction = model.predict(X_old)

    recall = recall_score(
        y_old,
        prediction
    )

    print(
        name,
        "- Old Attack Recall:",
        round(recall * 100, 2),
        "%"
    )


print("\n==============================")
print("OLD ATTACK RETENTION")
print("==============================")

evaluate_old(baseline, "Baseline")
evaluate_old(batch_model, "Batch-only")
evaluate_old(incremental_model, "Incremental")
