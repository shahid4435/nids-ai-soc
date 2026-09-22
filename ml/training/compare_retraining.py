import pandas as pd
import time

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import recall_score, confusion_matrix


# Load datasets
base_files = [
    "ml/data/raw/MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
]

ddos_file = "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"


# Prepare base data
base_data = []

for file in base_files:
    df = pd.read_csv(file)
    df.columns = df.columns.str.strip()

    df["Label"] = df["Label"].apply(
        lambda x: 0 if x == "BENIGN" else 1
    )

    base_data.append(df)


base = pd.concat(base_data, ignore_index=True)

X_base = base.drop(columns=["Label"])
y_base = base["Label"]

# Clean data
X_base = X_base.replace([float("inf"), -float("inf")], 0)
X_base = X_base.fillna(0)


# Load DDoS data
ddos = pd.read_csv(ddos_file)
ddos.columns = ddos.columns.str.strip()

ddos["Label"] = ddos["Label"].apply(
    lambda x: 0 if x == "BENIGN" else 1
)

X_ddos = ddos.drop(columns=["Label"])
y_ddos = ddos["Label"]

X_ddos = X_ddos.replace([float("inf"), -float("inf")], 0)
X_ddos = X_ddos.fillna(0)


# Create drift batch
_, drift_batch = train_test_split(
    ddos,
    test_size=10000,
    stratify=ddos["Label"],
    random_state=42
)

# Split drift batch into new training data and validation data
new_data, validation_data = train_test_split(
    drift_batch,
    test_size=0.5,
    stratify=drift_batch["Label"],
    random_state=42
)


def prepare(df):
    X = df.drop(columns=["Label"])
    y = df["Label"]

    X = X.replace([float("inf"), -float("inf")], 0)
    X = X.fillna(0)

    return X, y


X_new, y_new = prepare(new_data)
X_val, y_val = prepare(validation_data)


# -----------------------------------
# Function to evaluate model
# -----------------------------------

def evaluate(model, X, y):
    prediction = model.predict(X)

    recall = recall_score(y, prediction)

    tn, fp, fn, tp = confusion_matrix(y, prediction).ravel()

    fpr = fp / (fp + tn)

    return recall, fpr


# -----------------------------------
# 1. BASELINE
# -----------------------------------

print("\n==============================")
print("1. BASELINE")
print("==============================")

start = time.time()

baseline = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

baseline.fit(X_base, y_base)

training_time = time.time() - start

recall, fpr = evaluate(baseline, X_val, y_val)

print("Recall:", round(recall * 100, 2), "%")
print("FPR:", round(fpr * 100, 2), "%")
print("Training time:", round(training_time, 2), "seconds")


# -----------------------------------
# 2. BATCH-ONLY RETRAINING
# -----------------------------------

print("\n==============================")
print("2. BATCH-ONLY RETRAINING")
print("==============================")

start = time.time()

batch_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

batch_model.fit(X_new, y_new)

training_time = time.time() - start

recall, fpr = evaluate(batch_model, X_val, y_val)

print("Recall:", round(recall * 100, 2), "%")
print("FPR:", round(fpr * 100, 2), "%")
print("Training time:", round(training_time, 2), "seconds")


# -----------------------------------
# 3. INCREMENTAL RETRAINING
# -----------------------------------

print("\n==============================")
print("3. INCREMENTAL RETRAINING")
print("==============================")

incremental_data = pd.concat(
    [base, new_data],
    ignore_index=True
)

X_incremental, y_incremental = prepare(incremental_data)

start = time.time()

incremental_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

incremental_model.fit(
    X_incremental,
    y_incremental
)

training_time = time.time() - start

recall, fpr = evaluate(
    incremental_model,
    X_val,
    y_val
)

print("Recall:", round(recall * 100, 2), "%")
print("FPR:", round(fpr * 100, 2), "%")
print("Training time:", round(training_time, 2), "seconds")