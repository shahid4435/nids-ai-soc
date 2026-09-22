"""NIDS-AI-SOC: matched sample-size follow-up to five-seed adaptive run.

Put alongside adaptive_vs_fixed_safety.py and multiseed_validation.py in
ml/training/. Run from the nids-ai-soc project root:
    python ml/training/sample_size_followup.py

Uses the existing multiseed_validation/seed_42..46/shifted.csv results to
freeze each seed's previously observed 5% adaptive retraining schedule.
Compares 1%, 5%, 10%, 25% newly labelled attacks at exactly those cycles.
All settings see the same disjoint 10k-flow windows and the same held-out
attacks (excluded from EVERY training setting). Five-percent sampling uses
exactly the older experiment's candidate selection to replay its result;
smaller/larger sample sets are nested around that selection. Identical old
training and test rows are used within a seed.

Outputs: ml/results/sample_size_followup/summary.csv, per_seed.csv,
paired_vs_5.csv, README.md, seed_*/cycles.csv, and seed_*/run.log.
The script checks that replaying the 5% branch reproduces previous pre-update
recall, so changed code/data are detected rather than silently compared.

Interpretation: frozen timing isolates sample count on this particular
schedule; it does NOT test whether another sample size would change the
adaptive trigger's decisions. Held-out rows come from the same CICIDS2017
attack files and can share session/host patterns. Simulated ground-truth attack
labels are assumed immediately available. This is offline, not live/zero-day.
"""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / "ml" / "results" / "sample_size_followup"
BASE = ROOT / "ml" / "results" / "multiseed_validation"
SOURCE = HERE / "adaptive_vs_fixed_safety.py"
FRACTIONS = (1, 5, 10, 25)
SEEDS = (42, 43, 44, 45, 46)
PERCENTAGES = (5, 10, 20, 30, 40, 50)


def old_module(seed):
    spec = importlib.util.spec_from_file_location(f"old_experiment_{seed}", SOURCE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SOURCE}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SEED = seed
    module.DATA_DIR = str(ROOT / "ml" / "data" / "raw" / "MachineLearningCVE")
    expected = dict(OLD_TRAIN_SIZE=100000, OLD_TEST_SIZE=20000,
                    REFERENCE_SIZE=10000, CYCLE_SIZE=10000, NEW_SAMPLE_PERCENT=5)
    for name, value in expected.items():
        if getattr(module, name) != value:
            raise RuntimeError(f"Source {name}={getattr(module, name)} changed; review replay setup")
    if tuple(module.ATTACK_PERCENTAGES) != PERCENTAGES:
        raise RuntimeError("Source attack percentages changed; review replay setup")
    return module


def make_cycles(m, seed):
    print("Loading CICIDS2017 old files and Friday attacks...", flush=True)
    X_old, y_old = m.combine_files([
        "Tuesday-WorkingHours.pcap_ISCX.csv",
        "Wednesday-workingHours.pcap_ISCX.csv",
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    ])
    X_d, y_d = m.load_csv("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
    X_p, y_p = m.load_csv("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv")
    X_attack = np.vstack([X_d[y_d == 1], X_p[y_p == 1]])
    y_attack = np.ones(len(X_attack), dtype=y_old.dtype)
    rng = np.random.RandomState(seed)
    old_ids = rng.choice(len(X_old), size=m.OLD_TRAIN_SIZE, replace=False)
    remaining = np.setdiff1d(np.arange(len(X_old)), old_ids)
    old_test_ids = rng.choice(remaining, size=m.OLD_TEST_SIZE, replace=False)
    rng = np.random.RandomState(seed)
    unused_old = np.setdiff1d(remaining, old_test_ids)
    reference_ids = rng.choice(unused_old, size=m.REFERENCE_SIZE, replace=False)
    stream_old = np.setdiff1d(unused_old, reference_ids)
    benign_pool = rng.permutation(stream_old[y_old[stream_old] == 0])
    attack_pool = rng.permutation(len(X_attack))
    if len(benign_pool) < 44500 or len(attack_pool) < 15500:
        raise ValueError("Insufficient rows for the original stream")
    b_cursor = a_cursor = 0
    cycles = []
    for attack_percent in PERCENTAGES:
        a_count = m.CYCLE_SIZE * attack_percent // 100
        b_count = m.CYCLE_SIZE - a_count
        a_ids = attack_pool[a_cursor:a_cursor + a_count]
        b_ids = benign_pool[b_cursor:b_cursor + b_count]
        a_cursor += a_count
        b_cursor += b_count
        X = np.vstack([X_old[b_ids], X_attack[a_ids]])
        y = np.concatenate([y_old[b_ids], y_attack[a_ids]])
        shuffle = rng.permutation(len(X))
        cycles.append((X[shuffle], y[shuffle]))
    return X_old[old_ids], y_old[old_ids], X_old[old_test_ids], y_old[old_test_ids], cycles


def nested_candidate_positions(y, seed, cycle):
    attack_positions = np.flatnonzero(y == 1)
    count = len(attack_positions)
    sizes = {p: max(1, int(count * p / 100)) for p in FRACTIONS}
    base5 = np.random.RandomState(seed + cycle).choice(
        attack_positions, size=sizes[5], replace=False
    )
    extra_pool = np.setdiff1d(attack_positions, base5)
    extra = np.random.RandomState(seed + 1000 + cycle).permutation(extra_pool)
    order = np.concatenate([base5, extra])
    positions = {p: order[:sizes[p]] for p in FRACTIONS}
    # For 1%, take first original-5% examples; for >5%, keep the original 5%.
    assert set(positions[1]).issubset(positions[5])
    assert set(positions[5]).issubset(positions[10])
    assert set(positions[10]).issubset(positions[25])
    heldout = np.ones(len(y), dtype=bool)
    heldout[positions[25]] = False
    if (y[heldout] == 1).sum() == 0:
        raise ValueError("Need attack examples in the common held-out window")
    return positions, heldout


def worker(seed):
    m = old_module(seed)
    baseline = pd.read_csv(BASE / f"seed_{seed}" / "shifted.csv")
    baseline = baseline[baseline.Policy == "Adaptive trigger"].sort_values("Cycle")
    if baseline.Cycle.tolist() != list(range(1, 7)):
        raise ValueError(f"Seed {seed}: missing six adaptive baseline cycles")
    schedule = {int(c) for c, a in zip(baseline.Cycle, baseline.Action) if a == "RETRAIN"}
    print(f"Seed {seed}: baseline adaptive retraining cycles {sorted(schedule)}", flush=True)
    X_train, y_train, X_old_test, y_old_test, cycles = make_cycles(m, seed)
    selections = [nested_candidate_positions(y, seed, i) for i, (_, y) in enumerate(cycles, 1)]
    rows = []
    for percent in FRACTIONS:
        print(f"Seed {seed}: {percent}% samples...", flush=True)
        model, _ = m.train_model(X_train, y_train)
        memory_X, memory_y = X_train.copy(), y_train.copy()
        for i, ((X, y), (candidates, heldout)) in enumerate(zip(cycles, selections), 1):
            predicted = model.predict(X)
            attacks = y == 1
            attack_count = int(attacks.sum())
            tp_before = int(np.count_nonzero(predicted[attacks] == 1))
            old_recall_before, old_fpr_before = m.evaluate(model, X_old_test, y_old_test)
            time_seconds = 0.0
            labelled = 0
            if i in schedule:
                positions = candidates[percent]
                labelled = len(positions)
                memory_X = np.vstack([memory_X, X[positions]])
                memory_y = np.concatenate([memory_y, y[positions]])
                model, time_seconds = m.train_model(memory_X, memory_y)
            heldout_recall, heldout_fpr = m.evaluate(model, X[heldout], y[heldout])
            old_recall_after, old_fpr_after = m.evaluate(model, X_old_test, y_old_test)
            rows.append({
                "Seed": seed, "Sample %": percent, "Cycle": i,
                "Attack Count": attack_count, "Attack TP Before": tp_before,
                "Incoming Recall Before %": 100 * tp_before / attack_count,
                "Retrained": i in schedule, "Labelled Attack Rows": labelled,
                "Heldout Attack Count": int(np.count_nonzero(y[heldout] == 1)),
                "Heldout Recall After %": heldout_recall,
                "Heldout FPR After %": heldout_fpr,
                "Old Recall Before %": old_recall_before,
                "Old FPR Before %": old_fpr_before,
                "Old Recall After %": old_recall_after,
                "Old FPR After %": old_fpr_after,
                "Retrain Time Seconds": time_seconds,
            })
    detail = pd.DataFrame(rows)
    old5 = detail[detail["Sample %"] == 5].sort_values("Cycle")
    for observed, expected in zip(old5["Incoming Recall Before %"], baseline["New Recall Before"]):
        if abs(observed - expected) > .02:
            raise RuntimeError(
                f"Seed {seed}: 5% replay differs from original baseline ({observed:.3f} vs {expected:.3f}); "
                "check source/data versions before interpreting sample sizes."
            )
    out_seed = OUT / f"seed_{seed}"
    out_seed.mkdir(parents=True, exist_ok=True)
    detail.to_csv(out_seed / "cycles.csv", index=False)
    print(f"Seed {seed}: verified 5% replay; saved {out_seed / 'cycles.csv'}", flush=True)


def aggregate(seeds):
    detail = pd.concat([pd.read_csv(OUT / f"seed_{seed}" / "cycles.csv")
                        for seed in seeds], ignore_index=True)
    one_seed = []
    for (seed, percent), group in detail.groupby(["Seed", "Sample %"], sort=True):
        retrained = group[group.Retrained]
        one_seed.append({
            "Seed": int(seed), "Sample %": int(percent),
            "Retrainings": len(retrained),
            "Labelled Attack Rows": int(group["Labelled Attack Rows"].sum()),
            "Pooled Incoming Recall Before %": 100 * group["Attack TP Before"].sum() / group["Attack Count"].sum(),
            "Mean Heldout Recall After Retrain %": retrained["Heldout Recall After %"].mean(),
            "Mean Heldout FPR After Retrain %": retrained["Heldout FPR After %"].mean(),
            "Mean Old Recall After Retrain %": retrained["Old Recall After %"].mean(),
            "Worst Old Recall After Retrain %": retrained["Old Recall After %"].min(),
            "Mean Old FPR After Retrain %": retrained["Old FPR After %"].mean(),
            "Total Retrain Time Seconds": group["Retrain Time Seconds"].sum(),
        })
    table = pd.DataFrame(one_seed).sort_values(["Seed", "Sample %"])
    table.to_csv(OUT / "per_seed.csv", index=False)
    baseline = table[table["Sample %"] == 5].set_index("Seed")
    paired = table.copy()
    for metric in ("Pooled Incoming Recall Before %", "Mean Heldout Recall After Retrain %",
                   "Mean Old Recall After Retrain %", "Mean Old FPR After Retrain %",
                   "Total Retrain Time Seconds"):
        paired["vs 5: " + metric] = [
            row[metric] - baseline.loc[row["Seed"], metric] for _, row in table.iterrows()
        ]
    paired.to_csv(OUT / "paired_vs_5.csv", index=False)
    cols = ["Pooled Incoming Recall Before %", "Mean Heldout Recall After Retrain %",
            "Mean Heldout FPR After Retrain %", "Mean Old Recall After Retrain %",
            "Worst Old Recall After Retrain %", "Mean Old FPR After Retrain %",
            "Labelled Attack Rows", "Retrainings", "Total Retrain Time Seconds"]
    summary = table.groupby("Sample %")[cols].agg(["mean", "min", "max"])
    summary.columns = [f"{name} {stat}" for name, stat in summary.columns]
    summary = summary.reset_index()
    summary.to_csv(OUT / "summary.csv", index=False)
    source_hash = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
    text = [
        "# NIDS-AI-SOC sample-size follow-up", "",
        "Completed offline resampling for seeds " + ", ".join(map(str, seeds)) + ".",
        "Method: retrain at the previously observed 5% adaptive trigger cycles for each seed,",
        "using 1%, 5%, 10%, or 25% immediately labelled current-window attack rows.",
        "Candidate attack sets are nested; the evaluation holdout is the same for all four sizes.",
        "The 5% branch was checked against the previous incoming-recall trace for each seed.",
        "All settings use the same initial 100,000-row old model, 20,000-row old test,",
        "disjoint 10,000-row windows, and 100-tree balanced Random Forest.",
        "Source SHA-256: `" + source_hash + "`.", "",
        "## Cross-seed summary (means; see summary.csv for min and max)", "",
        "```text", summary[["Sample %"] + [name + " mean" for name in cols]].round(3).to_string(index=False), "```", "",
        "## Scope of interpretation", "",
        "Pooled incoming recall is measured BEFORE any update on each window and weights attacks by count.",
        "Heldout recall after a retraining uses the same excluded attack subset for every sample size.",
        "Old recall and FPR use the same old test rows within a seed. FPR is the share of",
        "benign old-test traffic flagged as attacks, not the drift-trigger event rate.",
        "All policies have the same retraining schedule by design. More samples might",
        "change later drift signals and retraining timing if the trigger were allowed to run freely.",
        "The data are resampled from the same CICIDS2017 files, not independent live deployments.",
        "Labels are supplied by an oracle immediately; no analyst-labelling delay is simulated.",
        "No sample percentage here is an optimum without further independent/temporal testing.",
    ]
    (OUT / "README.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    return summary, paired


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker is not None:
        worker(args.worker)
        return
    if not args.seeds or len(set(args.seeds)) != len(args.seeds):
        parser.error("Choose distinct integer seeds")
    if not SOURCE.is_file():
        parser.error(f"Missing {SOURCE}; save this file beside adaptive_vs_fixed_safety.py")
    for seed in args.seeds:
        if not (BASE / f"seed_{seed}" / "shifted.csv").is_file():
            parser.error(f"Missing multiseed baseline for seed {seed}. Run multiseed_validation.py first")
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Sample-size follow-up: {args.seeds}; fractions {FRACTIONS}", flush=True)
    for seed in args.seeds:
        log_path = OUT / f"seed_{seed}" / "run.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        print(f"Seed {seed} running (full log: {log_path})...", flush=True)
        start = time.monotonic()
        with log_path.open("w", encoding="utf-8") as log:
            finished = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                       "--worker", str(seed)],
                                      cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        if finished.returncode:
            raise RuntimeError(f"Seed {seed} failed; read {log_path}")
        print(f"Seed {seed} done in {time.monotonic() - start:.1f}s", flush=True)
    summary, paired = aggregate(args.seeds)
    names = ["Sample %", "Pooled Incoming Recall Before % mean",
             "Mean Heldout Recall After Retrain % mean",
             "Mean Old Recall After Retrain % mean",
             "Mean Old FPR After Retrain % mean", "Total Retrain Time Seconds mean"]
    print("\nSAMPLE-SIZE MEANS ACROSS SEEDS")
    print(summary[names].round(3).to_string(index=False))
    print("\nResults, per-seed values and project notes saved under:", OUT)


if __name__ == "__main__":
    main()
