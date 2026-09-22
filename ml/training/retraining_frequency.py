import os
import time
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score


DATA_DIR = "ml/data/raw/MachineLearningCVE"

SEED = 42

OLD_SIZE = 100000
OLD_TEST_SIZE = 20000

NEW_TRAIN_SIZE = 50000
NEW_TEST_SIZE = 20000

NEW_SAMPLE_PERCENT = 5

CYCLES = 6

FREQUENCIES = {
    "Every 1 cycle": 1,
    "Every 2 cycles": 2,
    "Every 3 cycles": 3,
    "No retraining": 999
}


def load_csv(file_name):

    path = os.path.join(DATA_DIR, file_name)

    df = pd.read_csv(path, low_memory=False)

    df.columns = df.columns.str.strip()

    label_col = df.columns[-1]

    df[label_col] = (
        df[label_col]
        .astype(str)
        .str.strip()
        .str.upper()
    )

    df["Label"] = np.where(
        df[label_col] == "BENIGN",
        0,
        1
    )

    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()

    X = df.drop(columns=[label_col, "Label"])

    X = X.select_dtypes(include=[np.number])

    y = df["Label"]

    return X.values, y.values


def combine_files(files):

    X_list = []
    y_list = []

    for file_name in files:

        X, y = load_csv(file_name)

        X_list.append(X)
        y_list.append(y)

    return (
        np.vstack(X_list),
        np.concatenate(y_list)
    )


def train_model(X, y):

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=SEED,
        n_jobs=-1,
        class_weight="balanced"
    )

    start = time.time()

    model.fit(X, y)

    train_time = time.time() - start

    return model, train_time


def evaluate(model, X, y):

    pred = model.predict(X)

    recall = recall_score(
        y,
        pred,
        pos_label=1,
        zero_division=0
    )

    benign = y == 0

    if benign.sum() > 0:
        fpr = np.mean(pred[benign] == 1) * 100
    else:
        fpr = np.nan

    return recall * 100, fpr


# ============================================================
# LOAD OLD DATA
# ============================================================

old_files = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
]

print("\nLoading old attack data...")

X_old_all, y_old_all = combine_files(old_files)

print("Old data:", X_old_all.shape)


# ============================================================
# LOAD NEW ATTACK DATA
# ============================================================

ddos_file = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"

portscan_file = "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"

print("\nLoading DDoS data...")

X_ddos, y_ddos = load_csv(ddos_file)

print("DDoS:", X_ddos.shape)


print("\nLoading PortScan data...")

X_portscan, y_portscan = load_csv(portscan_file)

print("PortScan:", X_portscan.shape)


# ============================================================
# PREPARE OLD TRAINING DATA
# ============================================================

rng = np.random.RandomState(SEED)

old_indices = rng.choice(
    len(X_old_all),
    size=OLD_SIZE,
    replace=False
)

X_old_train = X_old_all[old_indices]
y_old_train = y_old_all[old_indices]


remaining = np.setdiff1d(
    np.arange(len(X_old_all)),
    old_indices
)

old_test_indices = rng.choice(
    remaining,
    size=OLD_TEST_SIZE,
    replace=False
)

X_old_test = X_old_all[old_test_indices]
y_old_test = y_old_all[old_test_indices]


# ============================================================
# CREATE NEW TRAFFIC STREAM
# ============================================================

rng = np.random.RandomState(SEED)

ddos_indices = rng.choice(
    len(X_ddos),
    size=NEW_TRAIN_SIZE + NEW_TEST_SIZE,
    replace=False
)

portscan_indices = rng.choice(
    len(X_portscan),
    size=NEW_TRAIN_SIZE + NEW_TEST_SIZE,
    replace=False
)


X_ddos_stream = X_ddos[ddos_indices]
y_ddos_stream = y_ddos[ddos_indices]

X_portscan_stream = X_portscan[portscan_indices]
y_portscan_stream = y_portscan[portscan_indices]


# ============================================================
# CREATE SIX CHRONOLOGICAL DRIFT CYCLES
# ============================================================

print("\nCreating sequential drift cycles...")

cycle_data = []

half = NEW_TRAIN_SIZE // 2

for i in range(CYCLES):

    start = i * (NEW_TRAIN_SIZE // CYCLES)
    end = (i + 1) * (NEW_TRAIN_SIZE // CYCLES)

    X_d = X_ddos_stream[start:end]
    y_d = y_ddos_stream[start:end]

    X_p = X_portscan_stream[start:end]
    y_p = y_portscan_stream[start:end]

    X_cycle = np.vstack([
        X_d,
        X_p
    ])

    y_cycle = np.concatenate([
        y_d,
        y_p
    ])

    cycle_data.append(
        (X_cycle, y_cycle)
    )

    print(
        f"Cycle {i + 1}: {len(X_cycle)} new samples"
    )


# ============================================================
# CREATE HELD-OUT TEST SET FOR EACH CYCLE
# ============================================================

test_data = []

for i in range(CYCLES):

    start = NEW_TRAIN_SIZE + i * (
        NEW_TEST_SIZE // CYCLES
    )

    end = NEW_TRAIN_SIZE + (i + 1) * (
        NEW_TEST_SIZE // CYCLES
    )

    X_d = X_ddos_stream[start:end]
    y_d = y_ddos_stream[start:end]

    X_p = X_portscan_stream[start:end]
    y_p = y_portscan_stream[start:end]

    X_test = np.vstack([
        X_d,
        X_p
    ])

    y_test = np.concatenate([
        y_d,
        y_p
    ])

    test_data.append(
        (X_test, y_test)
    )


# ============================================================
# RUN FREQUENCY EXPERIMENT
# ============================================================

all_results = []


for policy_name, frequency in FREQUENCIES.items():

    print("\n")
    print("=" * 80)
    print("POLICY:", policy_name)
    print("=" * 80)

    X_memory = X_old_train.copy()
    y_memory = y_old_train.copy()

    model, train_time = train_model(
        X_memory,
        y_memory
    )

    total_retrain_time = train_time

    for cycle in range(CYCLES):

        X_cycle, y_cycle = cycle_data[cycle]

        X_test, y_test = test_data[cycle]

        # ----------------------------------------------------
        # Evaluate BEFORE possible retraining
        # ----------------------------------------------------

        new_recall_before, fpr_before = evaluate(
            model,
            X_test,
            y_test
        )

        old_recall_before, _ = evaluate(
            model,
            X_old_test,
            y_old_test
        )

        action = "MONITOR"
        current_train_time = 0

        # ----------------------------------------------------
        # Retraining condition
        # ----------------------------------------------------

        if (
            frequency != 999
            and (cycle + 1) % frequency == 0
        ):

            sample_count = max(
                1,
                int(len(X_cycle) * NEW_SAMPLE_PERCENT / 100)
            )

            sample_indices = np.random.RandomState(
                SEED + cycle
            ).choice(
                len(X_cycle),
                size=sample_count,
                replace=False
            )

            X_new = X_cycle[sample_indices]
            y_new = y_cycle[sample_indices]

            # ----------------------------------------------
            # Old memory + selected new samples
            # ----------------------------------------------

            X_train = np.vstack([
                X_memory,
                X_new
            ])

            y_train = np.concatenate([
                y_memory,
                y_new
            ])

            model, current_train_time = train_model(
                X_train,
                y_train
            )

            total_retrain_time += current_train_time

            action = "RETRAIN"

        # ----------------------------------------------------
        # Evaluate AFTER possible retraining
        # ----------------------------------------------------

        new_recall_after, fpr_after = evaluate(
            model,
            X_test,
            y_test
        )

        old_recall_after, _ = evaluate(
            model,
            X_old_test,
            y_old_test
        )

        print(
            f"Cycle {cycle + 1} | "
            f"Before={new_recall_before:.2f}% | "
            f"After={new_recall_after:.2f}% | "
            f"Old={old_recall_after:.2f}% | "
            f"FPR={fpr_after:.3f}% | "
            f"{action}"
        )

        all_results.append({
            "Policy": policy_name,
            "Cycle": cycle + 1,
            "New Recall Before": new_recall_before,
            "New Recall After": new_recall_after,
            "Old Recall": old_recall_after,
            "FPR": fpr_after,
            "Action": action,
            "Retrain Time": current_train_time
        })

        # ----------------------------------------------------
        # Important:
        # Keep the original old-data memory.
        #
        # Add selected new samples only when retraining.
        # ----------------------------------------------------

        if action == "RETRAIN":

            X_memory = np.vstack([
                X_memory,
                X_new
            ])

            y_memory = np.concatenate([
                y_memory,
                y_new
            ])


# ============================================================
# SAVE RESULTS
# ============================================================

results_df = pd.DataFrame(all_results)

os.makedirs(
    "ml/results",
    exist_ok=True
)

results_df.to_csv(
    "ml/results/retraining_frequency.csv",
    index=False
)


# ============================================================
# SUMMARY
# ============================================================

print("\n")
print("=" * 80)
print("RETRAINING FREQUENCY SUMMARY")
print("=" * 80)

summary = (
    results_df
    .groupby("Policy")
    .agg({
        "New Recall After": ["mean", "min"],
        "Old Recall": ["mean", "min"],
        "FPR": ["mean", "max"],
        "Retrain Time": "sum"
    })
    .round(3)
)

print(summary)


print("\nResults saved to:")
print("ml/results/retraining_frequency.csv")
