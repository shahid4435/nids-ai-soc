
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

path = "ml/data/raw/MachineLearningCVE/"

base_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv"
]

print("Loading data...")

base = pd.concat(
    [pd.read_csv(path + file, encoding="latin1") for file in base_files],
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

train_data = pd.concat(
    [base[features + ["Label"]],
     new_attacks[features + ["Label"]]],
    ignore_index=True
)

train_data = train_data.replace([float("inf"), float("-inf")], 0)
ddos = ddos.replace([float("inf"), float("-inf")], 0)

x_train = train_data[features]
y_train = train_data["Label"].apply(
    lambda label: 1 if label != "BENIGN" else 0
)

x_test = ddos[features]
y_test = ddos["Label"].apply(
    lambda label: 1 if label != "BENIGN" else 0
)

print("Training model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(x_train, y_train)

predictions = model.predict(x_test)

print("\nDDoS Generalization Results:")
print(classification_report(
    y_test,
    predictions,
    target_names=["BENIGN", "ATTACK"],
    zero_division=0
))
