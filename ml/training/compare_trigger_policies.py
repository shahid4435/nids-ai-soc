import pandas as pd
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score, confusion_matrix


BASE_FILES = [
    "ml/data/raw/MachineLearningCVE/Monday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Tuesday-WorkingHours.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv",
]

NEW_FILES = [
    "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "ml/data/raw/MachineLearningCVE/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]

PSI_THRESHOLD = 0.10
CUMULATIVE_THRESHOLD = 0.30
PREDICTION_CHANGE_THRESHOLD = 0.10
CONFIDENCE_CHANGE_THRESHOLD = 0.03

BATCH_SIZE = 5000


print("Loading data...")

base = pd.concat(
    [pd.read_csv(f) for f in BASE_FILES],
    ignore_index=True
)

new = pd.concat(
    [pd.read_csv(f) for f in NEW_FILES],
    ignore_index=True
)

base.columns = base.columns.str.strip()
new.columns = new.columns.str.strip()

base = base.replace([np.inf, -np.inf], np.nan).dropna()
new = new.replace([np.inf, -np.inf], np.nan).dropna()

base["Label"] = base["Label"].apply(
    lambda x: 0 if str(x).strip().upper() == "BENIGN" else 1
)

new["Label"] = new["Label"].apply(
    lambda x: 0 if str(x).strip().upper() == "BENIGN" else 1
)

features = [
    c for c in base.columns
    if c != "Label"
    and pd.api.types.is_numeric_dtype(base[c])
]

base = base.sample(100000, random_state=42)
new = new.sample(50000, random_state=42)

print(f"Base traffic: {len(base)}")
print(f"New traffic: {len(new)}")
print(f"Number of features: {len(features)}")


print("\nTraining baseline model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(
    base[features],
    base["Label"]
)

print("Baseline model trained.")


def psi(reference, current, bins=10):

    reference = np.asarray(reference)
    current = np.asarray(current)

    min_value = min(
        reference.min(),
        current.min()
    )

    max_value = max(
        reference.max(),
        current.max()
    )

    if min_value == max_value:
        return 0

    edges = np.linspace(
        min_value,
        max_value,
        bins + 1
    )

    ref_hist, _ = np.histogram(
        reference,
        bins=edges
    )

    cur_hist, _ = np.histogram(
        current,
        bins=edges
    )

    ref_hist = ref_hist / len(reference)
    cur_hist = cur_hist / len(current)

    ref_hist = np.where(
        ref_hist == 0,
        1e-6,
        ref_hist
    )

    cur_hist = np.where(
        cur_hist == 0,
        1e-6,
        cur_hist
    )

    return np.sum(
        (cur_hist - ref_hist)
        * np.log(cur_hist / ref_hist)
    )


selected_features = features[:20]

reference = base.sample(
    20000,
    random_state=42
)

reference_values = {
    feature: reference[feature].values
    for feature in selected_features
}


def calculate_psi(batch):

    values = []

    for feature in selected_features:

        value = psi(
            reference_values[feature],
            batch[feature].values
        )

        values.append(value)

    return np.mean(values)


reference_probabilities = model.predict_proba(
    reference[features]
)[:, 1]


def prediction_distribution_change(batch):

    current_probabilities = model.predict_proba(
        batch[features]
    )[:, 1]

    hist_ref, _ = np.histogram(
        reference_probabilities,
        bins=10,
        range=(0, 1)
    )

    hist_cur, _ = np.histogram(
        current_probabilities,
        bins=10,
        range=(0, 1)
    )

    hist_ref = hist_ref / hist_ref.sum()
    hist_cur = hist_cur / hist_cur.sum()

    return np.sum(
        np.abs(
            hist_cur - hist_ref
        )
    )


reference_confidence = np.mean(
    np.max(
        model.predict_proba(
            reference[features]
        ),
        axis=1
    )
)


def confidence_change(batch):

    current_confidence = np.mean(
        np.max(
            model.predict_proba(
                batch[features]
            ),
            axis=1
        )
    )

    return (
        reference_confidence
        - current_confidence
    )


def evaluate(batch):

    predictions = model.predict(
        batch[features]
    )

    recall = recall_score(
        batch["Label"],
        predictions,
        zero_division=0
    )

    cm = confusion_matrix(
        batch["Label"],
        predictions
    )

    if len(cm) == 2:

        tn, fp, fn, tp = cm.ravel()

        fpr = (
            fp / (fp + tn)
            if (fp + tn) > 0
            else 0
        )

    else:

        fpr = 0

    return recall, fpr


old_pool = base.sample(
    50000,
    random_state=10
)

new_pool = new.sample(
    50000,
    random_state=20
)

new_percentages = [
    0, 5, 10, 20, 30,
    40, 50, 70, 85, 100
]


batches = []

for percentage in new_percentages:

    new_count = int(
        BATCH_SIZE * percentage / 100
    )

    old_count = (
        BATCH_SIZE - new_count
    )

    old_part = old_pool.sample(
        old_count,
        random_state=100 + percentage
    )

    if new_count > 0:

        new_part = new_pool.sample(
            new_count,
            random_state=200 + percentage
        )

        batch = pd.concat(
            [old_part, new_part],
            ignore_index=True
        )

    else:

        batch = old_part.copy()

    batches.append(batch)


print("\nComparing trigger policies")
print("--------------------------------")


policies = {

    "A: 2 signals / 1 batch": {
        "signals": 2,
        "consecutive": 1
    },

    "B: 2 signals / 2 batches": {
        "signals": 2,
        "consecutive": 2
    },

    "C: 3 signals / 1 batch": {
        "signals": 3,
        "consecutive": 1
    }
}


results = []


for policy_name, settings in policies.items():

    cumulative = 0
    consecutive = 0
    triggered = False

    print(f"\n{policy_name}")

    for i, batch in enumerate(batches):

        percentage = new_percentages[i]

        # Calculate PSI for current batch
        current_psi = calculate_psi(batch)

        # Update cumulative drift
        if current_psi >= PSI_THRESHOLD:

            cumulative += (
                current_psi
                - PSI_THRESHOLD
            )

        else:

            cumulative = max(
                0,
                cumulative - 0.02
            )

        # Calculate prediction behavior
        pred_change = (
            prediction_distribution_change(
                batch
            )
        )

        conf_change = (
            confidence_change(batch)
        )

        # Count active signals
        signals = 0

        if current_psi >= PSI_THRESHOLD:
            signals += 1

        if cumulative >= CUMULATIVE_THRESHOLD:
            signals += 1

        if pred_change >= PREDICTION_CHANGE_THRESHOLD:
            signals += 1

        if conf_change >= CONFIDENCE_CHANGE_THRESHOLD:
            signals += 1

        # Check consecutive signal condition
        if signals >= settings["signals"]:

            consecutive += 1

        else:

            consecutive = 0

        decision = "MONITOR"

        if (
            consecutive
            >= settings["consecutive"]
            and not triggered
        ):

            decision = "RETRAIN"
            triggered = True

            recall, fpr = evaluate(batch)

            results.append({
                "Policy": policy_name,
                "Trigger Batch": i + 1,
                "New Traffic": percentage,
                "Recall at Trigger": recall * 100,
                "FPR at Trigger": fpr * 100,
                "Signals": signals
            })

        print(
            f"Batch {i + 1}: "
            f"New={percentage:3d}% | "
            f"PSI={current_psi:.4f} | "
            f"Cum={cumulative:.4f} | "
            f"PredDist={pred_change:.4f} | "
            f"ConfChange={conf_change:.4f} | "
            f"Signals={signals} | "
            f"{decision}"
        )

    if not triggered:

        results.append({
            "Policy": policy_name,
            "Trigger Batch": "None",
            "New Traffic": "None",
            "Recall at Trigger": "N/A",
            "FPR at Trigger": "N/A",
            "Signals": "N/A"
        })


print("\nPolicy comparison")
print("--------------------------------")

results_df = pd.DataFrame(results)

print(
    results_df.to_string(
        index=False
    )
)