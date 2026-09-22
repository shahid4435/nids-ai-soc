import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

path = "ml/data/raw/MachineLearningCVE/"

all_files = {
    "Monday": "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday": "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday": "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday": "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "DDoS": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "PortScan": "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
}


def load_data(files):
    data = []

    for file in files:
        print("Loading:", file)

        df = pd.read_csv(path + all_files[file], encoding="latin1")
        df.columns = df.columns.str.strip()
        df["Label"] = df["Label"].str.strip()

        data.append(df)

    df = pd.concat(data, ignore_index=True)
    df = df.replace([float("inf"), -float("inf")], 0)
    df = df.dropna()

    return df


def run_experiment(name, train_files):
    print("\n==============================")
    print("Experiment:", name)
    print("==============================")

    train = load_data(train_files)
    test = load_data(["DDoS", "PortScan"])

    X_train = train.drop("Label", axis=1)
    y_train = train["Label"].apply(
        lambda x: 0 if x == "BENIGN" else 1
    )

    X_test = test.drop("Label", axis=1)
    y_test = test["Label"].apply(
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


run_experiment(
    "A: Without Thursday",
    ["Monday", "Tuesday", "Wednesday"]
)

run_experiment(
    "B: With Thursday",
    ["Monday", "Tuesday", "Wednesday", "Thursday"]
)
