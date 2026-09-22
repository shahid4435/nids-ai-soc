"""Repeat the five-policy shifted-traffic pilot with exact-feature grouped old holdout.

Place beside adaptive_vs_fixed_safety.py and group_split_check.py in ml/training.
Run at project root: python ml/training/grouped_policy_validation.py

For each seed, select the SAME 120k old rows, reference sample and six windows
as the original experiment. Compare the original row partition against a
GroupShuffleSplit of those 120k rows. The latter prevents identical 78-feature
vectors from crossing the old train/test boundary. It does not remove exact
duplicates between the old training set and the reference or arriving stream,
nor does it establish independence by session/host or chronology.

The original-row replay must match saved multiseed_validation shifted.csv
for all five policies before the grouped results are considered comparable.
"""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import time

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

import sample_size_followup as fixed
from group_split_check import fingerprints

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "ml" / "results" / "grouped_policy_validation"
BASE = ROOT / "ml" / "results" / "multiseed_validation"
SEEDS = (42, 43, 44, 45, 46)
POLICIES = {
    "No retraining": 999,
    "Every 1 cycle": 1,
    "Every 2 cycles": 2,
    "Every 3 cycles": 3,
    "Adaptive trigger": 0,
}


def inputs(m, seed):
    old_X, old_y = m.combine_files([
        "Tuesday-WorkingHours.pcap_ISCX.csv",
        "Wednesday-workingHours.pcap_ISCX.csv",
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    ])
    ddos_X, ddos_y = m.load_csv("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
    port_X, port_y = m.load_csv("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv")
    attacks = np.vstack([ddos_X[ddos_y == 1], port_X[port_y == 1]])

    rng = np.random.RandomState(seed)
    train_ids = rng.choice(len(old_X), size=m.OLD_TRAIN_SIZE, replace=False)
    remaining = np.setdiff1d(np.arange(len(old_X)), train_ids)
    test_ids = rng.choice(remaining, size=m.OLD_TEST_SIZE, replace=False)
    selected_ids = np.concatenate([train_ids, test_ids])

    # Original source re-seeds before reserving reference and stream rows.
    rng = np.random.RandomState(seed)
    unused = np.setdiff1d(remaining, test_ids)
    reference_ids = rng.choice(unused, size=m.REFERENCE_SIZE, replace=False)
    stream_ids = np.setdiff1d(unused, reference_ids)
    benign_pool = rng.permutation(stream_ids[old_y[stream_ids] == 0])
    attack_pool = rng.permutation(len(attacks))
    needed_attacks = sum(int(m.CYCLE_SIZE * p / 100) for p in m.ATTACK_PERCENTAGES)
    needed_benign = len(m.ATTACK_PERCENTAGES) * m.CYCLE_SIZE - needed_attacks
    if len(benign_pool) < needed_benign or len(attack_pool) < needed_attacks:
        raise ValueError("Insufficient benign or introduced-attack rows")
    b_cursor = a_cursor = 0
    cycles = []
    for percent in m.ATTACK_PERCENTAGES:
        attack_count = int(m.CYCLE_SIZE * percent / 100)
        benign_count = m.CYCLE_SIZE - attack_count
        b_ids = benign_pool[b_cursor:b_cursor + benign_count]
        a_ids = attack_pool[a_cursor:a_cursor + attack_count]
        b_cursor += benign_count
        a_cursor += attack_count
        X = np.vstack([old_X[b_ids], attacks[a_ids]])
        y = np.concatenate([old_y[b_ids], np.ones(attack_count, dtype=old_y.dtype)])
        shuffled = rng.permutation(len(X))
        cycles.append((X[shuffled], y[shuffled]))

    selected_X = old_X[selected_ids]
    selected_y = old_y[selected_ids]
    hashes = fingerprints(selected_X)
    group_train, group_test = next(GroupShuffleSplit(
        n_splits=1, test_size=1 / 6, random_state=seed,
    ).split(selected_X, selected_y, groups=hashes))
    assert not np.intersect1d(np.unique(hashes[group_train]), np.unique(hashes[group_test])).size
    if len(np.unique(selected_y[group_train])) != 2 or len(np.unique(selected_y[group_test])) != 2:
        raise ValueError("Both grouped partitions need benign and attack rows")
    splits = {
        "Original row split": (old_X[train_ids], old_y[train_ids], old_X[test_ids], old_y[test_ids]),
        "Grouped exact-feature split": (
            selected_X[group_train], selected_y[group_train],
            selected_X[group_test], selected_y[group_test],
        ),
    }
    return splits, old_X[reference_ids], cycles


def run_policy(m, seed, split_name, policy, frequency, split, reference, cycles):
    train_X, train_y, test_X, test_y = split
    model, _ = m.train_model(train_X, train_y)
    memory_X, memory_y = train_X.copy(), train_y.copy()
    ref_pred = m.prediction_distribution(model, reference)
    ref_conf = np.mean(np.maximum(ref_pred, 1 - ref_pred))
    consecutive = 0
    rows = []
    for cycle, (X, y) in enumerate(cycles, 1):
        pred = m.prediction_distribution(model, X)
        conf = np.mean(np.maximum(pred, 1 - pred))
        psi = m.calculate_psi(ref_pred, pred)
        distribution = m.distribution_change(ref_pred, pred)
        confidence = abs(conf - ref_conf)
        signals = sum((psi >= m.PSI_THRESHOLD,
                       distribution >= m.PREDICTION_CHANGE_THRESHOLD,
                       confidence >= m.CONFIDENCE_CHANGE_THRESHOLD))
        if policy == "Adaptive trigger":
            consecutive = consecutive + 1 if signals >= m.MIN_SIGNALS else 0
            retrain = (consecutive >= m.CONSECUTIVE_REQUIRED or
                       (distribution >= m.SAFETY_PREDICTION_CHANGE and
                        confidence >= m.SAFETY_CONFIDENCE_CHANGE))
        else:
            retrain = frequency != 999 and cycle % frequency == 0

        attack_mask = y == 1
        attack_count = int(attack_mask.sum())
        # Primary metric: score every arriving attack before observing any cycle labels.
        attack_tp = int(np.count_nonzero(model.predict(X[attack_mask]) == 1))
        candidates = np.flatnonzero(attack_mask)
        count = max(1, int(attack_count * m.NEW_SAMPLE_PERCENT / 100))
        sample = np.random.RandomState(seed + cycle).choice(candidates, size=count, replace=False)
        holdout = np.ones(len(X), dtype=bool)
        holdout[sample] = False
        duration = 0.0
        if retrain:
            memory_X = np.vstack([memory_X, X[sample]])
            memory_y = np.concatenate([memory_y, y[sample]])
            model, duration = m.train_model(memory_X, memory_y)
            if policy == "Adaptive trigger":
                ref_pred = m.prediction_distribution(model, reference)
                ref_conf = np.mean(np.maximum(ref_pred, 1 - ref_pred))
                consecutive = 0
        heldout_recall, _ = m.evaluate(model, X[holdout], y[holdout])
        old_recall, old_fpr = m.evaluate(model, test_X, test_y)
        rows.append({
            "Seed": seed, "Split": split_name, "Policy": policy, "Cycle": cycle,
            "Old Train Rows": len(train_y), "Old Test Rows": len(test_y),
            "Old Test Attack %": 100 * np.mean(test_y == 1),
            "Attack Count": attack_count, "Attack TP Before": attack_tp,
            "New Recall Before": 100 * attack_tp / attack_count,
            "Heldout Recall After": heldout_recall, "Old Recall": old_recall,
            "Old FPR": old_fpr, "Action": "RETRAIN" if retrain else "MONITOR",
            "Retrain Time Seconds": duration,
        })
    return rows


def verify_replay(seed, rows):
    baseline_path = BASE / f"seed_{seed}" / "shifted.csv"
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Missing {baseline_path}; run multiseed_validation.py first")
    baseline = pd.read_csv(baseline_path).sort_values(["Policy", "Cycle"]).reset_index(drop=True)
    replay = pd.DataFrame(rows).sort_values(["Policy", "Cycle"]).reset_index(drop=True)
    if len(baseline) != 30 or len(replay) != 30:
        raise AssertionError(f"Seed {seed}: expected 30 original policy windows")
    for column in ("Policy", "Cycle", "Action", "Attack Count", "Attack TP Before"):
        if baseline[column].tolist() != replay[column].tolist():
            raise AssertionError(f"Seed {seed}: original replay differs in {column}; review source/data")
    for old, new in (("New Recall Before", "New Recall Before"),
                     ("Heldout Recall After", "Heldout Recall After"),
                     ("Old Recall", "Old Recall"), ("FPR", "Old FPR")):
        if not np.allclose(baseline[old], replay[new], atol=0.02, rtol=0):
            raise AssertionError(f"Seed {seed}: original replay differs in {old}")


def worker(seed):
    m = fixed.old_module(seed)
    splits, reference, cycles = inputs(m, seed)
    results = []
    for name, split in splits.items():
        print(f"Seed {seed}: {name}, train={len(split[1])}, test={len(split[3])}", flush=True)
        if name.startswith("Grouped"):
            overlap = np.isin(fingerprints(split[2]), np.unique(fingerprints(split[0]))).sum()
            if overlap:
                raise AssertionError(f"Grouped old test contains {overlap} exact old-train matches")
        one_split = []
        for policy, frequency in POLICIES.items():
            print(f"  {policy}", flush=True)
            one_split.extend(run_policy(m, seed, name, policy, frequency, split, reference, cycles))
        if name == "Original row split":
            verify_replay(seed, one_split)
            print("  Original replay verified against prior shifted.csv", flush=True)
        results.extend(one_split)
    folder = OUT / f"seed_{seed}"
    folder.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(results).to_csv(folder / "cycles.csv", index=False)


def summarize(seeds):
    cycles = pd.concat([pd.read_csv(OUT / f"seed_{seed}" / "cycles.csv") for seed in seeds],
                       ignore_index=True)
    per_seed = []
    for (seed, split, policy), group in cycles.groupby(["Seed", "Split", "Policy"], sort=False):
        if group.Cycle.tolist() != [1, 2, 3, 4, 5, 6]:
            raise AssertionError(f"Incomplete cycles: {seed} {split} {policy}")
        if group["Attack Count"].sum() != 15500:
            raise AssertionError("Unexpected arriving attack count")
        per_seed.append({
            "Seed": seed, "Split": split, "Policy": policy,
            "Pooled Attack Recall Before %": 100 * group["Attack TP Before"].sum() / 15500,
            "Retrainings": int((group.Action == "RETRAIN").sum()),
            "Retrain Cycles": ",".join(map(str, group.loc[group.Action == "RETRAIN", "Cycle"])),
            "Mean Old Recall %": group["Old Recall"].mean(),
            "Mean Old FPR %": group["Old FPR"].mean(),
            "Mean Heldout Recall After %": group["Heldout Recall After"].mean(),
            "Old Train Rows": group["Old Train Rows"].iloc[0],
            "Old Test Rows": group["Old Test Rows"].iloc[0],
            "Old Test Attack %": group["Old Test Attack %"].iloc[0],
            "Retrain Time Seconds": group["Retrain Time Seconds"].sum(),
        })
    detail = pd.DataFrame(per_seed)
    detail.to_csv(OUT / "per_seed.csv", index=False)
    metric = ["Pooled Attack Recall Before %", "Retrainings", "Mean Old Recall %",
              "Mean Old FPR %", "Retrain Time Seconds", "Old Test Rows", "Old Test Attack %"]
    summary = detail.groupby(["Split", "Policy"], sort=False)[metric].agg(["mean", "min", "max"])
    summary.columns = [f"{a} {b}" for a, b in summary.columns]
    summary = summary.reset_index()
    summary.to_csv(OUT / "summary.csv", index=False)
    wide = detail.pivot(index="Seed", columns=["Split", "Policy"], values="Pooled Attack Recall Before %")
    retrains = detail.pivot(index="Seed", columns=["Split", "Policy"], values="Retrainings")
    diffs = []
    for seed in seeds:
        for policy in POLICIES:
            diffs.append({"Seed": seed, "Policy": policy,
                          "Grouped minus original recall (points)":
                          wide.loc[seed, ("Grouped exact-feature split", policy)] -
                          wide.loc[seed, ("Original row split", policy)],
                          "Grouped minus original retrainings":
                          retrains.loc[seed, ("Grouped exact-feature split", policy)] -
                          retrains.loc[seed, ("Original row split", policy)]})
    pd.DataFrame(diffs).to_csv(OUT / "paired_differences.csv", index=False)
    source_hash = hashlib.sha256(fixed.SOURCE.read_bytes()).hexdigest()
    notes = ["# Grouped old-holdout full-policy validation", "",
             f"Seeds: {', '.join(map(str, seeds))}; original row branch replay verified per seed.",
             "Source adaptive_vs_fixed_safety.py SHA-256: `" + source_hash + "`.",
             "Same selected 120k old rows, reference and six shifted windows per seed.",
             "Grouped split partitions 1/6 of unique feature fingerprints into old test.",
             "Row counts and attack prevalence may differ from original; differences are sensitivity estimates.",
             "One fingerprint identifies exact equality of the 78 numeric model features.",
             "Only old train/test exact overlap is excluded. Reference and stream may still share feature patterns.",
             "The six windows simulate a shift, not timestamp-ordered concept drift.",
             "Retaining previously observed labels assumes an immediate oracle analyst.",
             "Results are not independent live or zero-day validation.", "",
             "## Means (full ranges in summary.csv)", "", "```text",
             summary[["Split", "Policy", "Pooled Attack Recall Before % mean", "Retrainings mean",
                      "Mean Old Recall % mean", "Mean Old FPR % mean"]].round(3).to_string(index=False),
             "```", ""]
    (OUT / "README.md").write_text("\n".join(notes), encoding="utf-8")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker is not None:
        worker(args.worker)
        return
    if not args.seeds or len(set(args.seeds)) != len(args.seeds):
        parser.error("Provide distinct seed numbers")
    for path in (fixed.SOURCE, BASE, ROOT / "ml" / "data" / "raw" / "MachineLearningCVE"):
        if not path.exists():
            parser.error(f"Missing {path}")
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Grouped old-holdout policy validation; seeds {args.seeds}", flush=True)
    for seed in args.seeds:
        log_path = OUT / f"seed_{seed}" / "run.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        print(f"Seed {seed} running (log: {log_path})...", flush=True)
        start = time.monotonic()
        with log_path.open("w", encoding="utf-8") as log:
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--worker", str(seed)],
                                    cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f"Seed {seed} failed; inspect {log_path}")
        print(f"Seed {seed} done in {time.monotonic()-start:.1f}s", flush=True)
    summary = summarize(args.seeds)
    shown = ["Split", "Policy", "Pooled Attack Recall Before % mean", "Retrainings mean",
             "Mean Old Recall % mean", "Mean Old FPR % mean"]
    print("\nGROUPED OLD-HOLDOUT POLICY RESULTS: MEANS ACROSS SEEDS")
    print(summary[shown].round(3).to_string(index=False))
    print(f"\nPer-seed results, paired differences and experiment notes: {OUT}")


if __name__ == "__main__":
    main()
