
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import recall_score
import time

path = "ml/data/raw/MachineLearningCVE/"

base_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv"
]

print("Loading data...")

base = pd.concat(
    [pd.read_csv(path + file, encoding="latin1")
     for file in base_files],
    ignore_index=True
)

portscan = pd.read_csv(
    path + "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    encoding="latin1"
)

ddos = pd.read_csv(
    path + "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    encoding="latin1"
)

for data in [base, portscan, ddos]:
    data.columns = data.columns.str.strip()
    data["Label"] = data["Label"].str.strip()

portscan_train, _ = train_test_split(
    portscan,
    test_size=0.5,
    stratify=portscan["Label"],
    random_state=42
)

new_attacks = portscan_train[
    portscan_train["Label"] == "PortScan"
].sample(frac=0.10, random_state=42)

features = [
    column for column in base.columns
    if column != "Label" and column in ddos.columns
]

train_data = pd.concat([
    base[features + ["Label"]],
    new_attacks[features + ["Label"]]
], ignore_index=True)

train_data = train_data.replace([float("inf"), float("-inf")], 0)
ddos = ddos.replace([float("inf"), float("-inf")], 0)

def train_model(data):
    x_train = data[features]
    y_train = data["Label"].apply(
        lambda label: 1 if label != "BENIGN" else 0
    )

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    model.fit(x_train, y_train)
    return model

print("Training initial model...")
model = train_model(train_data)

batch_size = 10000
threshold = 0.70
required_low_batches = 3
low_batch_count = 0
recent_recalls = []
drift_batches = []

for start in range(0, len(ddos), batch_size):

    batch = ddos.iloc[start:start + batch_size].copy()

    x_batch = batch[features]
    y_batch = batch["Label"].apply(
        lambda label: 1 if label != "BENIGN" else 0
    )

    predictions = model.predict(x_batch)

    recall = recall_score(
        y_batch,
        predictions,
        zero_division=0
    )

    recent_recalls.append(recall)
    moving_average = sum(recent_recalls[-3:]) / min(
        len(recent_recalls), 3
    )

    print(
        f"Batch {start // batch_size + 1}: "
        f"Recall = {recall:.2%}, "
        f"Moving Average = {moving_average:.2%}"
    )

    if recall < threshold:
        low_batch_count += 1
        drift_batches.append(batch)

        print(
            f"Low-recall batch count: {low_batch_count}"
        )
    else:
        low_batch_count = 0
        drift_batches = []

    if low_batch_count >= required_low_batches:

        print("\nRETRAINING TRIGGERED")

        retraining_data = pd.concat(
            [train_data] + drift_batches,
            ignore_index=True
        )

        start_time = time.time()

        model = train_model(retraining_data)

        training_time = time.time() - start_time

        print(
            f"Retraining completed in "
            f"{training_time:.2f} seconds"
        )

        train_data = retraining_data
        low_batch_count = 0
        drift_batches = []
        recent_recalls = []

        print("Model updated\n")
