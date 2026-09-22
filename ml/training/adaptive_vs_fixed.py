import os
import time
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score


DATA_DIR = "ml/data/raw/MachineLearningCVE"

SEED = 42

OLD_TRAIN_SIZE = 100000
OLD_TEST_SIZE = 20000

CYCLE_SIZE = 10000

ATTACK_PERCENTAGES = [5, 10, 20, 30, 40, 50]

NEW_SAMPLE_PERCENT = 5

PSI_THRESHOLD = 0.10
PREDICTION_CHANGE_THRESHOLD = 0.10
CONFIDENCE_CHANGE_THRESHOLD = 0.015

MIN_SIGNALS = 2
CONSECUTIVE_REQUIRED = 2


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


def prediction_distribution(model, X):

    probability = model.predict_proba(X)[:, 1]

    return probability


def distribution_change(reference, current):

    bins = np.linspace(0, 1, 21)

    ref_hist, _ = np.histogram(
        reference,
        bins=bins,
        density=True
    )

    cur_hist, _ = np.histogram(
        current,
        bins=bins,
        density=True
    )

    ref_hist = ref_hist + 1e-6
    cur_hist = cur_hist + 1e-6

    ref_hist = ref_hist / ref_hist.sum()
    cur_hist = cur_hist / cur_hist.sum()

    return np.sum(
        np.abs(cur_hist - ref_hist)
    )


def calculate_psi(reference, current):

    bins = np.percentile(
        reference,
        np.linspace(0, 100, 11)
    )

    bins = np.unique(bins)

    if len(bins) < 3:
        return 0.0

    ref_counts, _ = np.histogram(
        reference,
        bins=bins
    )

    cur_counts, _ = np.histogram(
        current,
        bins=bins
    )

    ref_pct = ref_counts / len(reference)
    cur_pct = cur_counts / len(current)

    ref_pct = np.where(
        ref_pct == 0,
        1e-6,
        ref_pct
    )

    cur_pct = np.where(
        cur_pct == 0,
        1e-6,
        cur_pct
    )

    psi = np.sum(
        (cur_pct - ref_pct) *
        np.log(cur_pct / ref_pct)
    )

    return psi


# ============================================================
# LOAD DATA
# ============================================================

old_files = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
]

ddos_file = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
portscan_file = "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"


print("\nLoading old data...")

X_old_all, y_old_all = combine_files(old_files)

print("Old data:", X_old_all.shape)


print("\nLoading DDoS...")

X_ddos, y_ddos = load_csv(ddos_file)

print("DDoS:", X_ddos.shape)


print("\nLoading PortScan...")

X_port, y_port = load_csv(portscan_file)

print("PortScan:", X_port.shape)


# ============================================================
# FIXED OLD TRAIN / TEST
# ============================================================

rng = np.random.RandomState(SEED)

old_indices = rng.choice(
    len(X_old_all),
    size=OLD_TRAIN_SIZE,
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
# BUILD ATTACK POOL
# ============================================================

X_attack = np.vstack([
    X_ddos,
    X_port
])

y_attack = np.concatenate([
    y_ddos,
    y_port
])


# ============================================================
# BUILD GRADUAL DRIFT STREAM
# ============================================================

print("\nCreating gradual drift stream...")

rng = np.random.RandomState(SEED)

cycles = []

for cycle_number, attack_percent in enumerate(
    ATTACK_PERCENTAGES,
    start=1
):

    attack_count = int(
        CYCLE_SIZE * attack_percent / 100
    )

    benign_count = CYCLE_SIZE - attack_count

    attack_indices = rng.choice(
        len(X_attack),
        size=attack_count,
        replace=False
    )

    benign_indices = rng.choice(
        len(X_old_all),
        size=benign_count,
        replace=False
    )

    X_cycle = np.vstack([
        X_old_all[benign_indices],
        X_attack[attack_indices]
    ])

    y_cycle = np.concatenate([
        y_old_all[benign_indices],
        y_attack[attack_indices]
    ])

    shuffle = rng.permutation(
        len(X_cycle)
    )

    X_cycle = X_cycle[shuffle]
    y_cycle = y_cycle[shuffle]

    cycles.append(
        (X_cycle, y_cycle)
    )

    print(
        f"Cycle {cycle_number}: "
        f"{attack_percent}% new attack traffic "
        f"({attack_count} attacks)"
    )


# ============================================================
# TRAIN INITIAL MODEL
# ============================================================

print("\nTraining initial model...")

base_model, base_time = train_model(
    X_old_train,
    y_old_train
)


# ============================================================
# STABLE REFERENCE
# ============================================================

reference_sample = cycles[0][0]

reference_prediction = prediction_distribution(
    base_model,
    reference_sample
)

reference_confidence = np.mean(
    np.maximum(
        reference_prediction,
        1 - reference_prediction
    )
)


# ============================================================
# POLICIES
# ============================================================

policies = {
    "No retraining": 999,
    "Every 1 cycle": 1,
    "Every 2 cycles": 2,
    "Every 3 cycles": 3,
    "Adaptive trigger": 0
}


all_results = []


# ============================================================
# RUN EACH POLICY
# ============================================================

for policy_name, frequency in policies.items():

    print("\n")
    print("=" * 80)
    print("POLICY:", policy_name)
    print("=" * 80)

    model, initial_time = train_model(
        X_old_train,
        y_old_train
    )

    total_train_time = initial_time
    retrain_count = 0
    adaptive_consecutive = 0

    # Keep original old-data memory
    X_memory = X_old_train.copy()
    y_memory = y_old_train.copy()

    # --------------------------------------------------------
    # Adaptive trigger state
    # --------------------------------------------------------

    for cycle_index, (X_cycle, y_cycle) in enumerate(
        cycles
    ):

        cycle_number = cycle_index + 1

        # ----------------------------------------------------
        # Drift signals
        # ----------------------------------------------------

        current_prediction = prediction_distribution(
            model,
            X_cycle
        )

        current_confidence = np.mean(
            np.maximum(
                current_prediction,
                1 - current_prediction
            )
        )

        psi = calculate_psi(
            reference_prediction,
            current_prediction
        )

        pred_change = distribution_change(
            reference_prediction,
            current_prediction
        )

        confidence_change = abs(
            current_confidence -
            reference_confidence
        )

        signals = 0

        if psi >= PSI_THRESHOLD:
            signals += 1

        if pred_change >= PREDICTION_CHANGE_THRESHOLD:
            signals += 1

        if confidence_change >= CONFIDENCE_CHANGE_THRESHOLD:
            signals += 1

        # ----------------------------------------------------
        # Decide whether to retrain
        # ----------------------------------------------------

        action = "MONITOR"

        should_retrain = False

        if policy_name == "Adaptive trigger":

            if signals >= MIN_SIGNALS:
                adaptive_consecutive += 1
            else:
                adaptive_consecutive = 0

            if adaptive_consecutive >= CONSECUTIVE_REQUIRED:
                should_retrain = True

        elif frequency != 999:

            if cycle_number % frequency == 0:
                should_retrain = True

        # ----------------------------------------------------
        # Evaluation BEFORE retraining
        # ----------------------------------------------------

        new_mask = y_cycle == 1

        new_recall_before = evaluate(
            model,
            X_cycle[new_mask],
            y_cycle[new_mask]
        )[0]

        old_recall_before, fpr_before = evaluate(
            model,
            X_old_test,
            y_old_test
        )

        # ----------------------------------------------------
        # RETRAIN
        # ----------------------------------------------------

        if should_retrain:

            sample_count = max(
                1,
                int(
                    np.sum(new_mask) *
                    NEW_SAMPLE_PERCENT / 100
                )
            )

            attack_indices = np.where(
                new_mask
            )[0]

            sample_indices = np.random.RandomState(
                SEED + cycle_number
            ).choice(
                attack_indices,
                size=sample_count,
                replace=False
            )

            X_new = X_cycle[sample_indices]
            y_new = y_cycle[sample_indices]

            X_train = np.vstack([
                X_memory,
                X_new
            ])

            y_train = np.concatenate([
                y_memory,
                y_new
            ])

            model, train_time = train_model(
                X_train,
                y_train
            )

            total_train_time += train_time
            retrain_count += 1

            X_memory = X_train
            y_memory = y_train

            # Reset adaptive drift reference after successful retraining.
            # The new model's behavior on the stable reference traffic
            # becomes the new baseline for future drift detection.
            if policy_name == "Adaptive trigger":
                reference_prediction = prediction_distribution(
                    model,
                    reference_sample
                )

                reference_confidence = np.mean(
                    np.maximum(
                        reference_prediction,
                        1 - reference_prediction
                    )
                )

                adaptive_consecutive = 0

            action = "RETRAIN"

        # ----------------------------------------------------
        # Evaluation AFTER retraining
        # ----------------------------------------------------

        new_recall_after = evaluate(
            model,
            X_cycle[new_mask],
            y_cycle[new_mask]
        )[0]

        old_recall_after, fpr_after = evaluate(
            model,
            X_old_test,
            y_old_test
        )

        print(
            f"Cycle {cycle_number} | "
            f"New={ATTACK_PERCENTAGES[cycle_index]:2d}% | "
            f"PSI={psi:.3f} | "
            f"PredΔ={pred_change:.3f} | "
            f"ConfΔ={confidence_change:.3f} | "
            f"Signals={signals} | "
            f"Consec={adaptive_consecutive} | "
            f"Before={new_recall_before:.2f}% | "
            f"After={new_recall_after:.2f}% | "
            f"Old={old_recall_after:.2f}% | "
            f"FPR={fpr_after:.3f}% | "
            f"{action}"
        )

        all_results.append({
            "Policy": policy_name,
            "Cycle": cycle_number,
            "New Traffic %": ATTACK_PERCENTAGES[cycle_index],
            "PSI": psi,
            "Prediction Change": pred_change,
            "Confidence Change": confidence_change,
            "Signals": signals,
            "Adaptive Consecutive": adaptive_consecutive,
            "New Recall Before": new_recall_before,
            "New Recall After": new_recall_after,
            "Old Recall": old_recall_after,
            "FPR": fpr_after,
            "Action": action,
            "Retrain Time": (
                train_time
                if should_retrain
                else 0
            )
        })


# ============================================================
# SAVE RESULTS
# ============================================================

results_df = pd.DataFrame(
    all_results
)

os.makedirs(
    "ml/results",
    exist_ok=True
)

results_df.to_csv(
    "ml/results/adaptive_vs_fixed.csv",
    index=False
)


# ============================================================
# SUMMARY
# ============================================================

print("\n")
print("=" * 80)
print("ADAPTIVE VS FIXED SUMMARY")
print("Adaptive trigger: >=2 signals for 2 consecutive cycles; reference resets after retraining.")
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


# ============================================================
# RETRAIN COUNT
# ============================================================

counts = (
    results_df[
        results_df["Action"] == "RETRAIN"
    ]
    .groupby("Policy")
    .size()
)

print("\nRetraining count:")

print(counts)


print("\nResults saved to:")
print("ml/results/adaptive_vs_fixed.csv")
