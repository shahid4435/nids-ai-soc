import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

path = "ml/data/raw/MachineLearningCVE/"


def load_file(filename):
    df = pd.read_csv(path + filename, encoding="latin1")
    df.columns = df.columns.str.strip()
    df["Label"] = df["Label"].str.strip()
    return df


print("Loading training data...")

train_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv"
]

train_data = pd.concat(
    [load_file(file) for file in train_files],
    ignore_index=True
)

portscan = load_file(
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
)

ddos = load_file(
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

portscan_train, portscan_test = train_test_split(
    portscan,
    test_size=0.5,
    random_state=42,
    stratify=portscan["Label"]
)

train_data = pd.concat(
    [train_data, portscan_train],
    ignore_index=True
)

test_data = pd.concat(
    [portscan_test, ddos],
    ignore_index=True
)

train_data = train_data.replace([float("inf"), -float("inf")], 0)
test_data = test_data.replace([float("inf"), -float("inf")], 0)

train_data = train_data.dropna()
test_data = test_data.dropna()

X_train = train_data.drop("Label", axis=1)
y_train = train_data["Label"].apply(
    lambda x: 0 if x == "BENIGN" else 1
)

X_test = test_data.drop("Label", axis=1)
y_test = test_data["Label"].apply(
    lambda x: 0 if x == "BENIGN" else 1
)

X_train = X_train.apply(pd.to_numeric, errors="coerce").fillna(0)
X_test = X_test.apply(pd.to_numeric, errors="coerce").fillna(0)

common = X_train.columns.intersection(X_test.columns)

X_train = X_train[common]
X_test = X_test[common]

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

print("Training model...")
model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nClassification Report:")
print(classification_report(y_test, predictions))
