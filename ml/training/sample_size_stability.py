import os
import time
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import recall_score


DATA_DIR = "ml/data/raw/MachineLearningCVE"

SEEDS = [42, 52, 62]
SAMPLE_SIZES = [5, 10, 25, 50, 100]

OLD_SIZE = 100000
TEST_SIZE = 0.30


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

    return X, y


def load_attack_file(file_name):
    X, y = load_csv(file_name)

    return X.values, y.values


def combine_data(files):
    X_list = []
    y_list = []

    for file_name in files:
        X, y = load_csv(file_name)

        X_list.append(X)
        y_list.append(y)

    X = pd.concat(X_list, ignore_index=True)
    y = pd.concat(y_list, ignore_index=True)

    return X.values, y.values


def train_model(X, y, seed):
    model = RandomForestClassifier(
        n_estimators=100,
        random_state=seed,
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
        fpr = np.mean(pred[benign] == 1)
    else:
        fpr = np.nan

    return recall * 100, fpr * 100


# --------------------------------------------------
# OLD ATTACK DATA
# --------------------------------------------------

old_files = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
]

print("\nLoading old attack data...")

X_old_all, y_old_all = combine_data(old_files)

print("Old data:", X_old_all.shape)


# --------------------------------------------------
# NEW ATTACK DATA
# --------------------------------------------------

ddos_file = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"

portscan_file = "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"


print("\nLoading DDoS data...")
X_ddos, y_ddos = load_attack_file(ddos_file)

print("DDoS:", X_ddos.shape)


print("\nLoading PortScan data...")
X_portscan, y_portscan = load_attack_file(portscan_file)

print("PortScan:", X_portscan.shape)


# --------------------------------------------------
# RESULTS
# --------------------------------------------------

results = []


scenarios = {
    "DDoS": (X_ddos, y_ddos),
    "PortScan": (X_portscan, y_portscan),
    "DDoS+PortScan": (
        np.vstack([X_ddos, X_portscan]),
        np.concatenate([y_ddos, y_portscan])
    )
}


# --------------------------------------------------
# EXPERIMENT
# --------------------------------------------------

for scenario_name, (X_new, y_new) in scenarios.items():

    print("\n" + "=" * 70)
    print("SCENARIO:", scenario_name)
    print("=" * 70)

    for seed in SEEDS:

        print("\nSeed:", seed)

        # ------------------------------------------
        # Fixed old training set
        # ------------------------------------------

        rng = np.random.RandomState(seed)

        old_indices = rng.choice(
            len(X_old_all),
            size=min(OLD_SIZE, len(X_old_all)),
            replace=False
        )

        X_old_train = X_old_all[old_indices]
        y_old_train = y_old_all[old_indices]

        # ------------------------------------------
        # Old test set
        # ------------------------------------------

        old_remaining = np.setdiff1d(
            np.arange(len(X_old_all)),
            old_indices
        )

        old_test_indices = rng.choice(
            old_remaining,
            size=min(20000, len(old_remaining)),
            replace=False
        )

        X_old_test = X_old_all[old_test_indices]
        y_old_test = y_old_all[old_test_indices]

        # ------------------------------------------
        # New train/test split
        # ------------------------------------------

        X_new_train, X_new_test, y_new_train, y_new_test = train_test_split(
            X_new,
            y_new,
            test_size=TEST_SIZE,
            random_state=seed,
            stratify=y_new
        )

        # ------------------------------------------
        # Baseline model
        # ------------------------------------------

        baseline, _ = train_model(
            X_old_train,
            y_old_train,
            seed
        )

        baseline_new_recall, baseline_fpr = evaluate(
            baseline,
            X_new_test,
            y_new_test
        )

        baseline_old_recall, _ = evaluate(
            baseline,
            X_old_test,
            y_old_test
        )

        print(
            "Baseline:",
            f"New Recall={baseline_new_recall:.2f}%",
            f"Old Recall={baseline_old_recall:.2f}%"
        )

        # ------------------------------------------
        # Sample-size experiment
        # ------------------------------------------

        for sample_percent in SAMPLE_SIZES:

            sample_count = max(
                1,
                int(len(X_new_train) * sample_percent / 100)
            )

            sample_indices = rng.choice(
                len(X_new_train),
                size=sample_count,
                replace=False
            )

            X_selected = X_new_train[sample_indices]
            y_selected = y_new_train[sample_indices]

            # --------------------------------------
            # Combine old + new
            # --------------------------------------

            X_train = np.vstack([
                X_old_train,
                X_selected
            ])

            y_train = np.concatenate([
                y_old_train,
                y_selected
            ])

            # --------------------------------------
            # Retrain
            # --------------------------------------

            model, train_time = train_model(
                X_train,
                y_train,
                seed
            )

            # --------------------------------------
            # Evaluate
            # --------------------------------------

            new_recall, fpr = evaluate(
                model,
                X_new_test,
                y_new_test
            )

            old_recall, _ = evaluate(
                model,
                X_old_test,
                y_old_test
            )

            results.append({
                "Scenario": scenario_name,
                "Seed": seed,
                "Sample %": sample_percent,
                "Samples": sample_count,
                "New Recall": new_recall,
                "Old Recall": old_recall,
                "FPR": fpr,
                "Train Time": train_time
            })

            print(
                f"  {sample_percent:3d}% | "
                f"{sample_count:5d} samples | "
                f"New={new_recall:6.2f}% | "
                f"Old={old_recall:6.2f}% | "
                f"FPR={fpr:6.3f}% | "
                f"Time={train_time:5.2f}s"
            )


# --------------------------------------------------
# SAVE RESULTS
# --------------------------------------------------

results_df = pd.DataFrame(results)

os.makedirs("ml/results", exist_ok=True)

results_df.to_csv(
    "ml/results/sample_size_stability.csv",
    index=False
)


# --------------------------------------------------
# SUMMARY
# --------------------------------------------------

summary = (
    results_df
    .groupby(["Scenario", "Sample %"])
    .agg({
        "New Recall": ["mean", "std"],
        "Old Recall": ["mean", "std"],
        "FPR": ["mean", "std"],
        "Train Time": ["mean", "std"]
    })
    .round(3)
)

print("\n")
print("=" * 80)
print("STABILITY SUMMARY")
print("=" * 80)

print(summary)


# --------------------------------------------------
# 5% CHECK
# --------------------------------------------------

five_percent = results_df[
    results_df["Sample %"] == 5
]

print("\n")
print("=" * 80)
print("5% SAMPLE-SIZE CHECK")
print("=" * 80)

five_summary = (
    five_percent
    .groupby("Scenario")
    .agg({
        "New Recall": ["mean", "std"],
        "Old Recall": ["mean", "std"],
        "FPR": ["mean", "std"],
        "Train Time": ["mean", "std"]
    })
    .round(3)
)

print(five_summary)

print("\nResults saved to:")
print("ml/results/sample_size_stability.csv")
