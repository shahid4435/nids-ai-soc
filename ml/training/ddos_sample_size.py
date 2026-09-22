import pandas as pd
import time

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
# Split DDoS traffic
# -----------------------------------

ddos_train, ddos_test = train_test_split(
    ddos,
    test_size=0.5,
    stratify=ddos["Label"],
    random_state=42
)

new_attacks = ddos_train[
    ddos_train["Label"] == 1
]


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

X_test, y_test = prepare(ddos_test)


# -----------------------------------
# Old attacks
# -----------------------------------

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


# -----------------------------------
# Sample-size experiment
# -----------------------------------

percentages = [0.10, 0.25, 0.50, 1.00]

print("\n==============================")
print("DDOS SAMPLE SIZE EXPERIMENT")
print("==============================")


for percentage in percentages:

    print("\n------------------------------")
    print("Sample size:", int(percentage * 100), "%")
    print("------------------------------")

    sample = new_attacks.sample(
        frac=percentage,
        random_state=42
    )

    incremental_data = pd.concat(
        [base, sample],
        ignore_index=True
    )

    X_incremental, y_incremental = prepare(
        incremental_data
    )

    start = time.time()

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    model.fit(
        X_incremental,
        y_incremental
    )

    training_time = time.time() - start

    # -----------------------------------
    # DDoS evaluation
    # -----------------------------------

    prediction = model.predict(X_test)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        prediction
    ).ravel()

    recall = tp / (tp + fn)

    fpr = fp / (fp + tn)

    # -----------------------------------
    # Old attack retention
    # -----------------------------------

    old_prediction = model.predict(X_old)

    old_recall = recall_score(
        y_old,
        old_prediction
    )

    print(
        "DDoS Recall:",
        round(recall * 100, 2),
        "%"
    )

    print(
        "Old Attack Recall:",
        round(old_recall * 100, 2),
        "%"
    )

    print(
        "FPR:",
        round(fpr * 100, 4),
        "%"
    )

    print(
        "Training time:",
        round(training_time, 2),
        "seconds"
    )