import os
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import recall_score, confusion_matrix


# =========================
# SETTINGS
# =========================

DATA_DIR = "ml/data/raw/MachineLearningCVE"

RANDOM_STATE = 42
N_ESTIMATORS = 100
BATCH_SIZE = 5000

PSI_THRESHOLD = 0.10
PREDICTION_CHANGE_THRESHOLD = 0.10
CONFIDENCE_CHANGE_THRESHOLD = 0.015

REQUIRED_SIGNALS = 2

NEW_SAMPLE_PERCENTAGES = [
    0, 5, 10, 20, 30,
    40, 50, 70, 85, 100
]

RETRAIN_SAMPLE_PERCENT = 10


# =========================
# LOAD DATA
# =========================

files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
]

frames = []

for file in files:

    path = os.path.join(DATA_DIR, file)

    df = pd.read_csv(path)

    df.columns = df.columns.str.strip()

    print("Loaded:", file, df.shape)

    frames.append(df)


data = pd.concat(
    frames,
    ignore_index=True
)


# =========================
# PREPROCESS
# =========================

data.replace(
    [np.inf, -np.inf],
    np.nan,
    inplace=True
)

data.dropna(inplace=True)

data["Label"] = data["Label"].str.strip()

data["target"] = np.where(
    data["Label"] == "BENIGN",
    0,
    1
)

feature_columns = [
    c for c in data.columns
    if c not in ["Label", "target"]
]

feature_columns = [
    c for c in feature_columns
    if pd.api.types.is_numeric_dtype(
        data[c]
    )
]

X = data[feature_columns]
y = data["target"]

print("\nTotal samples:", len(X))
print("Features:", X.shape[1])


# =========================
# OLD AND NEW DATA
# =========================

old = data[
    ~data["Label"].str.contains(
        "DDoS|PortScan",
        case=False,
        na=False
    )
]

new = data[
    data["Label"].str.contains(
        "DDoS|PortScan",
        case=False,
        na=False
    )
]


def prepare(df):

    x = df[feature_columns].copy()

    x.replace(
        [np.inf, -np.inf],
        np.nan,
        inplace=True
    )

    x.fillna(0, inplace=True)

    y = np.where(
        df["Label"] == "BENIGN",
        0,
        1
    )

    return x, y


old_X, old_y = prepare(old)
new_X, new_y = prepare(new)


# =========================
# TRAIN / TEST SPLIT
# =========================

old_X_train, old_X_test, old_y_train, old_y_test = train_test_split(
    old_X,
    old_y,
    test_size=0.20,
    random_state=RANDOM_STATE,
    stratify=old_y
)

new_X_train, new_X_test, new_y_train, new_y_test = train_test_split(
    new_X,
    new_y,
    test_size=0.20,
    random_state=RANDOM_STATE,
    stratify=new_y
)


# =========================
# LIMIT TRAINING DATA
# =========================

OLD_LIMIT = min(
    100000,
    len(old_X_train)
)

NEW_LIMIT = min(
    50000,
    len(new_X_train)
)

old_X_train = old_X_train.iloc[:OLD_LIMIT]
old_y_train = old_y_train[:OLD_LIMIT]

new_X_train = new_X_train.iloc[:NEW_LIMIT]
new_y_train = new_y_train[:NEW_LIMIT]


# =========================
# TRAIN BASE MODEL
# =========================

model = RandomForestClassifier(
    n_estimators=N_ESTIMATORS,
    random_state=RANDOM_STATE,
    n_jobs=-1
)

model.fit(
    old_X_train,
    old_y_train
)

print("\nBase model trained.")


# =========================
# REFERENCE DATA
# =========================

reference_X = old_X_train.sample(
    min(20000, len(old_X_train)),
    random_state=RANDOM_STATE
)


# =========================
# PSI
# =========================

def calculate_psi(
    reference,
    current,
    bins=10
):

    reference = np.asarray(reference)
    current = np.asarray(current)

    min_value = min(
        np.min(reference),
        np.min(current)
    )

    max_value = max(
        np.max(reference),
        np.max(current)
    )

    if min_value == max_value:
        return 0

    edges = np.linspace(
        min_value,
        max_value,
        bins + 1
    )

    ref_counts = np.histogram(
        reference,
        bins=edges
    )[0]

    cur_counts = np.histogram(
        current,
        bins=edges
    )[0]

    ref_pct = (
        ref_counts /
        max(len(reference), 1)
    )

    cur_pct = (
        cur_counts /
        max(len(current), 1)
    )

    ref_pct = np.where(
        ref_pct == 0,
        0.0001,
        ref_pct
    )

    cur_pct = np.where(
        cur_pct == 0,
        0.0001,
        cur_pct
    )

    return np.sum(
        (cur_pct - ref_pct) *
        np.log(cur_pct / ref_pct)
    )


def dataset_psi(
    reference,
    current
):

    values = []

    columns = reference.columns[:20]

    for col in columns:

        values.append(
            calculate_psi(
                reference[col],
                current[col]
            )
        )

    return np.mean(values)


# =========================
# EVALUATION
# =========================

def evaluate(model):

    old_pred = model.predict(
        old_X_test
    )

    new_pred = model.predict(
        new_X_test
    )

    old_recall = recall_score(
        old_y_test,
        old_pred,
        zero_division=0
    )

    new_recall = recall_score(
        new_y_test,
        new_pred,
        zero_division=0
    )

    cm = confusion_matrix(
        old_y_test,
        old_pred
    )

    tn, fp, fn, tp = cm.ravel()

    fpr = (
        fp / (fp + tn)
        if (fp + tn)
        else 0
    )

    return (
        old_recall,
        new_recall,
        fpr
    )


# =========================
# CREATE STREAM
# =========================

stream_size = 50000

old_stream = old_X_train.sample(
    n=min(
        stream_size,
        len(old_X_train)
    ),
    random_state=RANDOM_STATE
).reset_index(drop=True)

new_stream = new_X_train.sample(
    n=min(
        stream_size,
        len(new_X_train)
    ),
    random_state=RANDOM_STATE
).reset_index(drop=True)

print("\nStream sizes:")
print("Old stream:", len(old_stream))
print("New stream:", len(new_stream))


# =========================
# ADAPTIVE RETRAINING
# =========================

reference_probability = None

triggered = False

trigger_batch = None

retrained_model = None


print("\n")
print("=" * 90)
print("ADAPTIVE RETRAINING EXPERIMENT")
print("=" * 90)

print(
    f"{'Batch':<8}"
    f"{'New%':<8}"
    f"{'PSI':<10}"
    f"{'PredΔ':<10}"
    f"{'ConfΔ':<10}"
    f"{'Signals':<10}"
    f"{'Action':<12}"
    f"{'New Recall':<15}"
    f"{'Old Recall':<15}"
)

print("-" * 90)


for batch_number, new_percent in enumerate(
    NEW_SAMPLE_PERCENTAGES,
    start=1
):

    new_count = int(
        BATCH_SIZE *
        new_percent /
        100
    )

    old_count = (
        BATCH_SIZE -
        new_count
    )

    old_start = (
        (batch_number - 1) *
        BATCH_SIZE
    )

    new_start = (
        (batch_number - 1) *
        BATCH_SIZE
    )

    old_batch = old_stream.iloc[
        old_start:
        old_start + old_count
    ]

    new_batch = new_stream.iloc[
        new_start:
        new_start + new_count
    ]

    batch = pd.concat(
        [
            old_batch,
            new_batch
        ],
        ignore_index=True
    )

    # -------------------------
    # PSI
    # -------------------------

    psi = dataset_psi(
        reference_X,
        batch
    )

    # -------------------------
    # Prediction distribution
    # -------------------------

    probabilities = model.predict_proba(
        batch
    )[:, 1]

    if reference_probability is None:

        reference_probability = (
            probabilities.copy()
        )

        prediction_change = 0
        confidence_change = 0

    else:

        hist_ref, bins = np.histogram(
            reference_probability,
            bins=20,
            range=(0, 1)
        )

        hist_current, _ = np.histogram(
            probabilities,
            bins=bins
        )

        hist_ref = (
            hist_ref /
            (np.sum(hist_ref) + 1e-10)
        )

        hist_current = (
            hist_current /
            (np.sum(hist_current) + 1e-10)
        )

        prediction_change = np.sum(
            np.abs(
                hist_current -
                hist_ref
            )
        ) / 2

        reference_confidence = np.mean(
            np.maximum(
                reference_probability,
                1 - reference_probability
            )
        )

        current_confidence = np.mean(
            np.maximum(
                probabilities,
                1 - probabilities
            )
        )

        confidence_change = abs(
            current_confidence -
            reference_confidence
        )

    # -------------------------
    # Count signals
    # -------------------------

    signals = 0

    if psi >= PSI_THRESHOLD:
        signals += 1

    if (
        prediction_change >=
        PREDICTION_CHANGE_THRESHOLD
    ):
        signals += 1

    if (
        confidence_change >=
        CONFIDENCE_CHANGE_THRESHOLD
    ):
        signals += 1

    # -------------------------
    # Evaluate current model
    # -------------------------

    old_recall, new_recall, fpr = evaluate(
        model
    )

    action = "MONITOR"

    # -------------------------
    # RETRAIN
    # -------------------------

    if (
        not triggered and
        signals >= REQUIRED_SIGNALS
    ):

        action = "RETRAIN"

        triggered = True

        trigger_batch = batch_number

        sample_size = max(
            1,
            int(
                len(new_X_train) *
                RETRAIN_SAMPLE_PERCENT /
                100
            )
        )

        selected_new_X = (
            new_X_train.iloc[
                :sample_size
            ]
        )

        selected_new_y = (
            new_y_train[
                :sample_size
            ]
        )

        retrain_X = pd.concat(
            [
                old_X_train,
                selected_new_X
            ],
            ignore_index=True
        )

        retrain_y = np.concatenate(
            [
                old_y_train,
                selected_new_y
            ]
        )

        print(
            "\nTraining new model..."
        )

        retrained_model = (
            RandomForestClassifier(
                n_estimators=N_ESTIMATORS,
                random_state=RANDOM_STATE,
                n_jobs=-1
            )
        )

        retrained_model.fit(
            retrain_X,
            retrain_y
        )

        model = retrained_model

        # Evaluate after retraining

        old_recall, new_recall, fpr = (
            evaluate(model)
        )

    print(
        f"{batch_number:<8}"
        f"{new_percent:<8}"
        f"{psi:<10.4f}"
        f"{prediction_change:<10.4f}"
        f"{confidence_change:<10.4f}"
        f"{signals:<10}"
        f"{action:<12}"
        f"{new_recall * 100:<15.2f}"
        f"{old_recall * 100:<15.2f}"
    )


# =========================
# FINAL RESULT
# =========================

print("\n")
print("=" * 90)
print("FINAL RESULT")
print("=" * 90)

if trigger_batch is not None:

    print(
        "Retraining triggered at batch:",
        trigger_batch
    )

    print(
        "New traffic at trigger:",
        NEW_SAMPLE_PERCENTAGES[
            trigger_batch - 1
        ],
        "%"
    )

else:

    print(
        "No retraining trigger occurred."
    )


if retrained_model is not None:

    old_recall, new_recall, fpr = (
        evaluate(retrained_model)
    )

    print("\nAfter retraining:")

    print(
        f"Old attack recall : "
        f"{old_recall * 100:.2f}%"
    )

    print(
        f"New attack recall : "
        f"{new_recall * 100:.2f}%"
    )

    print(
        f"False positive rate: "
        f"{fpr * 100:.4f}%"
    )

else:

    print(
        "Retrained model was not created."
    )
