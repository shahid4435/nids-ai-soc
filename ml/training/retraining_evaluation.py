
import pandas as pd
import time

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import recall_score, confusion_matrix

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

ddos = pd.read_csv(
    path + "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    encoding="latin1"
)

for data in [base, ddos]:
    data.columns = data.columns.str.strip()
    data["Label"] = data["Label"].str.strip()
    data.replace([float("inf"), float("-inf")], 0, inplace=True)
    data.dropna(inplace=True)

features = [
    column for column in base.columns
    if column != "Label" and column in ddos.columns
]

base = base[features + ["Label"]]
ddos = ddos[features + ["Label"]]

def prepare_labels(data):
    return data["Label"].apply(
        lambda label: 1 if label != "BENIGN" else 0
    )

def train_model(data):
    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    model.fit(
        data[features],
        prepare_labels(data)
    )

    return model

def evaluate(model, data):
    predictions = model.predict(data[features])
    actual = prepare_labels(data)

    recall = recall_score(
        actual,
        predictions,
        zero_division=0
    )

    matrix = confusion_matrix(actual, predictions)

    false_positive_rate = matrix[0][1] / (
        matrix[0][0] + matrix[0][1]
    ) if len(matrix) == 2 else 0

    return recall, false_positive_rate

print("Training initial model...")

start = time.time()
model = train_model(base)
initial_time = time.time() - start

print(f"Initial training time: {initial_time:.2f} seconds")

batch_size = 10000
threshold = 0.70
low_count = 0

for start_index in range(0, len(ddos), batch_size):

    batch = ddos.iloc[
        start_index:start_index + batch_size
    ].copy()

    recall_before, fpr_before = evaluate(model, batch)

    print("\n================================")
    print(f"Batch: {start_index // batch_size + 1}")
    print(f"Recall before: {recall_before:.2%}")
    print(f"FPR before: {fpr_before:.2%}")

    if recall_before < threshold:
        low_count += 1
    else:
        low_count = 0

    if low_count == 3:

        print("\nRETRAINING TRIGGERED")

        retrain_data, validation_data = train_test_split(
            batch,
            test_size=0.5,
            random_state=42,
            stratify=batch["Label"]
        )

        updated_training_data = pd.concat(
            [base, retrain_data],
            ignore_index=True
        )

        start = time.time()
        model = train_model(updated_training_data)
        training_time = time.time() - start

        recall_after, fpr_after = evaluate(
            model,
            validation_data
        )

        print(f"Retraining time: {training_time:.2f} seconds")
        print(f"Recall after: {recall_after:.2%}")
        print(f"FPR after: {fpr_after:.2%}")

        base = updated_training_data
        low_count = 0

        print("Validation completed.")
