"""NIDS-AI-SOC — stable-traffic negative control (2026-09-22).

Question: Does the unchanged adaptive trigger fire when no distribution shift
is intentionally introduced? Six disjoint windows and the reference have the
same counts for each source-file/attack-label group. Within groups, rows are
randomly sampled from the same historical pool. This is synthetic stationarity,
not chronological replay. Only familiar Tuesday/Wednesday/Thursday traffic is
used. DDoS and PortScan are intentionally absent from this control.

Two runs use identical data and initial models:
1. Frozen monitor: records would-trigger events without changing the model.
2. Adaptive control: actually retrains on each trigger, using the previous
   experiment's simulated immediate analyst labels (5% of current attacks).
The frozen run isolates detector behavior; the adaptive run includes feedback.
Consecutive counters reset after events in both runs. The frozen reference
stays fixed; the adaptive reference is rescored after retraining.

Primary outcome: trigger events / six stable windows. These are false drift
alarms relative to the constructed no-shift condition, not proof that every
retraining is harmful. A zero count in six windows is only pilot evidence.
Attack FPR is a separate metric from the drift-trigger rate.

Identical RF settings, PSI calculation, prediction L1 distance, confidence
calculation and thresholds are retained from adaptive_vs_fixed_safety.py.
PSI returns 0 if reference quantiles collapse to fewer than three unique edges;
the script reports that degeneracy. No thresholds are fitted on this control.
Source-row indices are disjoint; duplicate flows and host/session overlap can
still exist in CICIDS2017. Multiple seeds and independent traffic remain future
validation. No live or zero-day detection claims are made.

Run from the project root:
    python ml/training/stable_traffic_control.py
Outputs (separate from earlier experiments):
    ml/results/stable_traffic_control.csv
    ml/results/stable_traffic_control_summary.csv
    ml/results/stable_traffic_control_notes.md
The notes automatically record this run for project documentation.
"""

from pathlib import Path
import copy
import time
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score

DATA_DIR = Path("ml/data/raw/MachineLearningCVE")
RESULTS_DIR = Path("ml/results")
SEED = 42
OLD_TRAIN_SIZE = 100000
OLD_TEST_SIZE = 20000
CYCLE_SIZE = 10000
CYCLES = 6
NEW_SAMPLE_PERCENT = 5
PSI_THRESHOLD = 0.10
PREDICTION_CHANGE_THRESHOLD = 0.10
CONFIDENCE_CHANGE_THRESHOLD = 0.015
MIN_SIGNALS = 2
CONSECUTIVE_REQUIRED = 2
SAFETY_PREDICTION_CHANGE = 0.14
SAFETY_CONFIDENCE_CHANGE = 0.02
OLD_FILES = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
]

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

    # Include values outside the reference range in the edge bins.
    bins[0] = -np.inf
    bins[-1] = np.inf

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

def load_old_data():
    features, labels, groups = [], [], []
    schema = None
    for name in OLD_FILES:
        path = DATA_DIR / name
        if not path.is_file():
            raise FileNotFoundError(
                f"Missing {path}. Run from the nids-ai-soc project root."
            )
        frame = pd.read_csv(path, low_memory=False)
        frame.columns = frame.columns.str.strip()
        label_col = frame.columns[-1]
        frame = frame.replace([np.inf, -np.inf], np.nan).dropna()
        attack_names = frame[label_col].astype(str).str.strip().str.upper()
        X = frame.drop(columns=[label_col]).select_dtypes(include=[np.number])
        if schema is None:
            schema = tuple(X.columns)
        elif tuple(X.columns) != schema:
            raise ValueError(f"Feature columns differ in {name}")
        if not X.shape[1]:
            raise ValueError(f"No numeric features found in {name}")
        features.append(X.to_numpy())
        labels.append((attack_names != "BENIGN").astype(int).to_numpy())
        # Preserve source and original attack subtype for exact stable mixtures.
        groups.append((name + " | " + attack_names).to_numpy())
        print(f"Loaded {name}: {len(X):,} rows")
    return np.vstack(features), np.concatenate(labels), np.concatenate(groups)


def make_partitions(y, groups):
    rng = np.random.RandomState(SEED)
    order = rng.permutation(len(y))
    end_train = OLD_TRAIN_SIZE
    end_test = end_train + OLD_TEST_SIZE
    if len(y) < end_test + (CYCLES + 1) * CYCLE_SIZE:
        raise ValueError("Insufficient data for disjoint train/test/reference/windows.")
    train_ids, test_ids = order[:end_train], order[end_train:end_test]
    rest = order[end_test:]
    names, group_codes = np.unique(groups[rest], return_inverse=True)
    sizes = np.bincount(group_codes)
    target = sizes / sizes.sum() * CYCLE_SIZE
    counts = np.floor(target).astype(int)
    # Largest remainders keep exact window size with stable per-group counts.
    extra = CYCLE_SIZE - counts.sum()
    counts[np.argsort(-(target - counts), kind="stable")[:extra]] += 1
    windows = [[] for _ in range(CYCLES + 1)]
    omitted = []
    for code, (name, count) in enumerate(zip(names, counts)):
        if count == 0:
            omitted.append(str(name))
            continue
        pool = rest[group_codes == code]  # Already randomly permuted.
        need = (CYCLES + 1) * count
        if len(pool) < need:
            raise ValueError(f"Group too small for disjoint stable windows: {name}")
        for i in range(CYCLES + 1):
            windows[i].append(pool[i * count:(i + 1) * count])
    windows = [rng.permutation(np.concatenate(parts)) for parts in windows]
    if set(np.unique(y[train_ids])) != {0, 1}:
        raise ValueError("Training data must contain benign and attack rows.")
    for ids in [test_ids] + windows:
        if set(np.unique(y[ids])) != {0, 1}:
            raise ValueError("Evaluation/reference windows need both classes.")
    return train_ids, test_ids, windows[0], windows[1:], omitted


def drift_decision(reference, current, consecutive):
    psi = float(calculate_psi(reference, current))
    pred_change = float(distribution_change(reference, current))
    conf_change = float(abs(np.maximum(current, 1-current).mean()
                            - np.maximum(reference, 1-reference).mean()))
    signals = int(psi >= PSI_THRESHOLD) + int(pred_change >= PREDICTION_CHANGE_THRESHOLD)
    signals += int(conf_change >= CONFIDENCE_CHANGE_THRESHOLD)
    consecutive = consecutive + 1 if signals >= MIN_SIGNALS else 0
    persistent = consecutive >= CONSECUTIVE_REQUIRED
    safety = (pred_change >= SAFETY_PREDICTION_CHANGE
              and conf_change >= SAFETY_CONFIDENCE_CHANGE)
    return psi, pred_change, conf_change, signals, consecutive, persistent, safety


def run_control(X, y, groups):
    train_ids, test_ids, ref_ids, cycles, omitted = make_partitions(y, groups)
    print(f"\nOld data: {X.shape}")
    print(f"Train={len(train_ids):,}; old test={len(test_ids):,}; reference={len(ref_ids):,}")
    attack_count = int(y[ref_ids].sum())
    print(f"Stable mix: {100 * attack_count / CYCLE_SIZE:.2f}% familiar attacks;")
    print(f"{CYCLES} cycles, each with {attack_count} attacks and {CYCLE_SIZE-attack_count} benign rows.")
    if omitted:
        print("Groups too rare for this window size (rounded to zero):", "; ".join(omitted))
    print("\nTraining initial model...")
    base_model, initial_time = train_model(X[train_ids], y[train_ids])
    rows = []
    for policy in ["Frozen monitor", "Adaptive control"]:
        print("\n" + "=" * 80 + "\nPOLICY: " + policy + "\n" + "=" * 80)
        model = copy.deepcopy(base_model)
        memory_ids = train_ids.copy()
        reference = prediction_distribution(model, X[ref_ids])
        consecutive = 0
        for number, ids in enumerate(cycles, 1):
            current = prediction_distribution(model, X[ids])
            psi, pred, conf, signals, consecutive, persistent, safety = drift_decision(
                reference, current, consecutive
            )
            event = bool(persistent or safety)
            degenerate_psi = len(np.unique(np.percentile(reference, np.linspace(0,100,11)))) < 3
            before_recall, before_fpr = evaluate(model, X[ids], y[ids])
            # Same oracle label candidates per cycle for both policies.
            attack_ids = ids[y[ids] == 1]
            sample_size = max(1, int(len(attack_ids) * NEW_SAMPLE_PERCENT / 100))
            if sample_size >= len(attack_ids):
                raise ValueError("Need held-out attacks after selecting label candidates.")
            candidates = np.random.RandomState(SEED + number).choice(
                attack_ids, sample_size, replace=False
            )
            heldout = ids[~np.isin(ids, candidates)]
            heldout_before, _ = evaluate(model, X[heldout], y[heldout])
            elapsed, used = 0.0, 0
            action = "MONITOR"
            if event:
                action = "WOULD_RETRAIN"
                if policy == "Adaptive control":
                    memory_ids = np.concatenate([memory_ids, candidates])
                    model, elapsed = train_model(X[memory_ids], y[memory_ids])
                    used = sample_size
                    reference = prediction_distribution(model, X[ref_ids])
                    action = "RETRAIN"
            heldout_after, _ = evaluate(model, X[heldout], y[heldout])
            old_recall, old_fpr = evaluate(model, X[test_ids], y[test_ids])
            reason = "BOTH" if persistent and safety else "PERSISTENT" if persistent else "SAFETY" if safety else "NONE"
            print(f"Cycle {number} | PSI={psi:.3f} | PredDelta={pred:.3f} | "
                  f"ConfDelta={conf:.3f} | Signals={signals} | Consec={consecutive} | "
                  f"Safety={safety} | Recall={before_recall:.2f}% | "
                  f"StreamFPR={before_fpr:.3f}% | {action}")
            rows.append({
                "Policy": policy, "Cycle": number, "Attack Count": len(attack_ids),
                "PSI": psi, "PSI Degenerate": degenerate_psi,
                "Prediction Change": pred, "Confidence Change": conf,
                "Signals": signals, "Consecutive At Decision": consecutive,
                "Persistent Trigger": persistent, "Safety Trigger": safety,
                "Trigger Event": event, "Trigger Reason": reason, "Action": action,
                "Recall Before": before_recall, "Stream FPR Before": before_fpr,
                "Heldout Recall Before": heldout_before, "Heldout Recall After": heldout_after,
                "Old Recall After": old_recall, "Old FPR After": old_fpr,
                "Labeled Samples": used, "Retrain Time": elapsed,
            })
            if event:
                consecutive = 0
    result = pd.DataFrame(rows)
    summary_rows = []
    for policy, g in result.groupby("Policy", sort=False):
        summary_rows.append({
            "Policy": policy, "Stable Windows": len(g),
            "Trigger Events": int(g["Trigger Event"].sum()),
            "Trigger Event Rate %": g["Trigger Event"].mean() * 100,
            "Actual Retrainings": int((g["Action"] == "RETRAIN").sum()),
            "Mean Recall Before %": g["Recall Before"].mean(),
            "Mean Stream FPR Before %": g["Stream FPR Before"].mean(),
            "Retrain Time Seconds": g["Retrain Time"].sum(),
        })
    summary = pd.DataFrame(summary_rows)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    result.to_csv(RESULTS_DIR / "stable_traffic_control.csv", index=False)
    summary.to_csv(RESULTS_DIR / "stable_traffic_control_summary.csv", index=False)
    print("\nSTABLE-TRAFFIC CONTROL SUMMARY\n" + summary.round(4).to_string(index=False))
    notes = (__doc__ + "\n\nRun configuration\n-----------------\n"
             + f"Seed: {SEED}; cycles: {CYCLES}; cycle size: {CYCLE_SIZE}; "
             + f"train: {OLD_TRAIN_SIZE}; test: {OLD_TEST_SIZE}.\n"
             + f"Attack rows per stable window: {attack_count}.\n"
             + f"PSI threshold: {PSI_THRESHOLD}; prediction: {PREDICTION_CHANGE_THRESHOLD}; "
             + f"confidence: {CONFIDENCE_CHANGE_THRESHOLD}.\n"
             + f"Safety prediction: {SAFETY_PREDICTION_CHANGE}; confidence: {SAFETY_CONFIDENCE_CHANGE}.\n"
             + f"Signals required: {MIN_SIGNALS}; consecutive cycles: {CONSECUTIVE_REQUIRED}; "
             + f"label sample percent: {NEW_SAMPLE_PERCENT}.\n"
             + f"Initial training time (excluded from retrain time): {initial_time:.4f} seconds.\n"
             + "Omitted rare groups: " + ("; ".join(omitted) if omitted else "None")
             + "\n\nObserved summary\n----------------\n\n```text\n"
             + summary.round(4).to_string(index=False) + "\n```\n\n"
             + "Interpretation: nonzero events show triggering without injected drift. "
             + "Zero events do not establish a general false-alarm rate. "
             + "This control cannot demonstrate novel-attack sensitivity or optimal thresholds.\n")
    (RESULTS_DIR / "stable_traffic_control_notes.md").write_text(notes, encoding="utf-8")
    print("\nOutputs saved in:", RESULTS_DIR)
    print("Trigger event rate measures drift alarms; StreamFPR measures benign traffic flagged as attacks.")
    return result, summary


def main():
    print("STABLE-TRAFFIC CONTROL — thresholds unchanged; no injected drift")
    run_control(*load_old_data())


if __name__ == "__main__":
    main()
