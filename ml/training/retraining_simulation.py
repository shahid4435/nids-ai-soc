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


def prepare_data(df):
    df = df.replace([float("inf"), -float("inf")], 0)
    df = df.dropna()

    X = df.drop("Label", axis=1)
    y = df["Label"].apply(lambda x: 0 if x == "BENIGN" else 1)

    X = X.apply(pd.to_numeric, errors="coerce").fillna(0)

    return X, y


print("Loading data...")

train_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv"
]

base_train = pd.concat(
    [load_file(file) for file in train_files],
    ignore_index=True
)

portscan = load_file(
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
)

portscan_train, portscan_test = train_test_split(
    portscan,
    test_size=0.5,
    random_state=42,
    stratify=portscan["Label"]
)

ddos = load_file(
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

test_data = pd.concat(
    [portscan_test, ddos],
    ignore_index=True
)

X_test, y_test = prepare_data(test_data)

for percentage in [0.10, 0.25, 0.50]:

    print("\n==============================")
    print("Retraining sample:", percentage * 100, "%")
    print("==============================")

    sample = portscan_train.sample(
        frac=percentage,
        random_state=42
    )

    training_data = pd.concat(
        [base_train, sample],
        ignore_index=True
    )

    X_train, y_train = prepare_data(training_data)

    common = X_train.columns.intersection(X_test.columns)

    X_train_final = X_train[common]
    X_test_final = X_test[common]

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    print("Training model...")
    model.fit(X_train_final, y_train)

    predictions = model.predict(X_test_final)

    print("\nClassification Report:")

    print(classification_report(y_test, predictions))
