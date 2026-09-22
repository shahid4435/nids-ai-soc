
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import time

base_path = "ml/data/raw/MachineLearningCVE/"
base_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv"
]

portscan_file = base_path + "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"

print("Loading base training data...")

base_data = pd.concat(
    [pd.read_csv(base_path + file, encoding="latin1") for file in base_files],
    ignore_index=True
)

base_data.columns = base_data.columns.str.strip()
base_data["Label"] = base_data["Label"].str.strip()

portscan = pd.read_csv(portscan_file, encoding="latin1")
portscan.columns = portscan.columns.str.strip()
portscan["Label"] = portscan["Label"].str.strip()

train_portscan, test_portscan = train_test_split(
    portscan,
    test_size=0.5,
    stratify=portscan["Label"],
    random_state=42
)

new_attacks = train_portscan[
    train_portscan["Label"] == "PortScan"
]

test_portscan = test_portscan.dropna()
new_attacks = new_attacks.dropna()

features = [
    column for column in base_data.columns
    if column != "Label"
    and column in test_portscan.columns
]

base_data = base_data[features + ["Label"]]
new_attacks = new_attacks[features + ["Label"]]
test_portscan = test_portscan[features + ["Label"]]

base_data = base_data.replace([float("inf"), float("-inf")], 0)
new_attacks = new_attacks.replace([float("inf"), float("-inf")], 0)
test_portscan = test_portscan.replace([float("inf"), float("-inf")], 0)

x_test = test_portscan[features]
y_test = test_portscan["Label"].apply(
    lambda label: 1 if label == "PortScan" else 0
)

percentages = [0, 0.10, 0.25, 0.50, 1.00]

for percentage in percentages:

    print("\n==============================")
    print(f"Retraining data: {percentage * 100:.0f}%")
    print("==============================")

    if percentage == 0:
        training_data = base_data.copy()
    else:
        sampled_attacks = new_attacks.sample(
            frac=percentage,
            random_state=42
        )

        training_data = pd.concat(
            [base_data, sampled_attacks],
            ignore_index=True
        )

    x_train = training_data[features]
    y_train = training_data["Label"].apply(
        lambda label: 1 if label != "BENIGN" else 0
    )

    start_time = time.time()

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    model.fit(x_train, y_train)

    training_time = time.time() - start_time

    predictions = model.predict(x_test)

    print(f"Training time: {training_time:.2f} seconds")

    print(classification_report(
        y_test,
        predictions,
        target_names=["BENIGN", "PortScan"],
        zero_division=0
    ))
