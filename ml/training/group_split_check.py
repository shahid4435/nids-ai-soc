"""NIDS-AI-SOC: duplicate-group holdout sensitivity experiment.

Place beside sample_size_followup.py, adaptive_vs_fixed_safety.py, and
(optional) duplicate_leakage_audit.py in ml/training. From project root:
    python ml/training/group_split_check.py

Five seeds, same original 100k+20k selected old rows per seed. Compare:
  Row split: original 100k old train / 20k old test (some exact overlap).
  Group split: regroup those SAME 120k rows so identical 78-feature rows
               cannot appear in both partitions (GroupShuffleSplit).
Both models also predict the SAME 15,500 introduced Friday attacks, before
any retraining. Old recall and FPR use each policy's *own* old test set.
The grouped split selects approximately 1/6 of UNIQUE groups for testing;
row counts and class prevalence may change, so any difference is a sensitivity
result, not an isolated causal effect of exact duplicates.

Outputs: ml/results/group_split_check/{per_seed.csv, summary.csv, README.md,
seed_*/run.log}. Five seed jobs are separate processes to limit memory.
This only addresses exact feature duplicates within the selected 120k pool.
It is neither a session/host-based split nor independent chronological data.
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

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "ml" / "results" / "group_split_check"
SEEDS = (42, 43, 44, 45, 46)


def fingerprints(X):
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy(dtype=np.uint64)


def evaluate_split(m, name, train_X, train_y, test_X, test_y, attack_X):
    train_hash = fingerprints(train_X)
    test_hash = fingerprints(test_X)
    overlap = int(np.isin(test_hash, np.unique(train_hash)).sum())
    model, train_seconds = m.train_model(train_X, train_y)
    old_recall, old_fpr = m.evaluate(model, test_X, test_y)
    new_recall, _ = m.evaluate(model, attack_X, np.ones(len(attack_X), dtype=int))
    return {
        "Policy": name, "Old Train Rows": len(train_y), "Old Train Attack %": 100*np.mean(train_y == 1),
        "Old Test Rows": len(test_y), "Old Test Attack %": 100*np.mean(test_y == 1),
        "Old Test Rows Matching Old Train": overlap,
        "Old Test Match Rate %": 100*overlap/len(test_y),
        "Old Attack Recall %": old_recall, "Old FPR %": old_fpr,
        "Introduced Attack Recall Before Retraining %": new_recall,
        "Train Time Seconds": train_seconds,
    }


def compare(m, seed, X_row_train, y_row_train, X_row_test, y_row_test, cycles):
    selected_X = np.vstack([X_row_train, X_row_test])
    selected_y = np.concatenate([y_row_train, y_row_test])
    hashes = fingerprints(selected_X)
    splitter = GroupShuffleSplit(n_splits=1, test_size=1/6, random_state=seed)
    group_train, group_test = next(splitter.split(selected_X, selected_y, groups=hashes))
    if np.intersect1d(np.unique(hashes[group_train]), np.unique(hashes[group_test])).size:
        raise AssertionError("Exact feature fingerprints crossed the grouped split")
    if len(np.unique(selected_y[group_train])) < 2 or len(np.unique(selected_y[group_test])) < 2:
        raise ValueError("Grouped split needs both benign and attack traffic on each side")
    attack_X = np.vstack([X[y == 1] for X, y in cycles])
    if len(attack_X) != 15500:
        raise ValueError(f"Expected 15,500 introduced attack rows, found {len(attack_X)}")
    row = evaluate_split(m, "Original row split", X_row_train, y_row_train,
                         X_row_test, y_row_test, attack_X)
    group = evaluate_split(m, "Grouped exact-feature split",
                           selected_X[group_train], selected_y[group_train],
                           selected_X[group_test], selected_y[group_test], attack_X)
    if group["Old Test Rows Matching Old Train"]:
        raise AssertionError("Unexpected duplicate match after grouped split")
    return [row, group]


def worker(seed):
    m = fixed.old_module(seed)
    print(f"Seed {seed}: loading existing old data and shifted windows...", flush=True)
    args = fixed.make_cycles(m, seed)
    rows = compare(m, seed, *args)
    dest = OUT / f"seed_{seed}"
    dest.mkdir(parents=True, exist_ok=True)
    pd.DataFrame([{"Seed": seed, **row} for row in rows]).to_csv(dest / "results.csv", index=False)
    for row in rows:
        print(f"Seed {seed} {row['Policy']}: old train {row['Old Train Rows']}, "
              f"old test {row['Old Test Rows']}, exact overlap {row['Old Test Match Rate %']:.3f}%, "
              f"old recall {row['Old Attack Recall %']:.3f}%, "
              f"new recall {row['Introduced Attack Recall Before Retraining %']:.3f}%", flush=True)


def summarize(seeds):
    detail = pd.concat([pd.read_csv(OUT / f"seed_{seed}" / "results.csv")
                        for seed in seeds], ignore_index=True)
    detail.to_csv(OUT / "per_seed.csv", index=False)
    columns = [
        "Old Train Rows", "Old Train Attack %", "Old Test Rows", "Old Test Attack %",
        "Old Test Match Rate %", "Old Attack Recall %", "Old FPR %",
        "Introduced Attack Recall Before Retraining %", "Train Time Seconds",
    ]
    summary = detail.groupby("Policy", sort=False)[columns].agg(["mean", "min", "max"])
    summary.columns = [f"{a} {b}" for a, b in summary.columns]
    summary = summary.reset_index()
    summary.to_csv(OUT / "summary.csv", index=False)
    paired = detail.pivot(index="Seed", columns="Policy", values=columns)
    differences = pd.DataFrame({"Seed": list(seeds)})
    for metric in ("Old Attack Recall %", "Old FPR %",
                   "Introduced Attack Recall Before Retraining %"):
        differences[f"Grouped minus original {metric} points"] = [
            paired.loc[seed, (metric, "Grouped exact-feature split")]
            - paired.loc[seed, (metric, "Original row split")]
            for seed in seeds
        ]
    differences.to_csv(OUT / "paired_differences.csv", index=False)
    digest = hashlib.sha256(fixed.SOURCE.read_bytes()).hexdigest()
    display = ["Policy", "Old Train Rows mean", "Old Test Rows mean",
               "Old Test Match Rate % mean", "Old Attack Recall % mean",
               "Old FPR % mean", "Introduced Attack Recall Before Retraining % mean"]
    notes = [
        "# NIDS-AI-SOC: exact-feature grouped split sensitivity", "",
        f"Seeds: {', '.join(map(str, seeds))}; each compares the same selected 120,000 old rows.",
        "Original row split is 100,000 train + 20,000 test. Grouped split keeps all",
        "identical-feature rows on one side; it assigns 1/6 of unique fingerprint",
        "groups to test, so exact row counts and attack prevalence can differ.",
        "The same 15,500 introduced Friday DDoS/PortScan attack rows are evaluated",
        "by both initial models before retraining. This does not repeat the full",
        "adaptive retraining simulation with grouped historical data.",
        "Training experiment source SHA-256: `" + digest + "`.", "",
        "## Observed means", "", "```text",
        summary[display].round(3).to_string(index=False), "```", "",
        "For per-seed matched comparisons use paired_differences.csv. Exact hashes",
        "represent equality of 78 numeric features, not session or host identity.",
        "Training sets and test sets differ between policies: differences cannot",
        "be attributed solely to removing exact duplicates. Model fit time is",
        "hardware-specific. Independent/chronological traffic is still needed.",
    ]
    (OUT / "README.md").write_text("\n".join(notes)+"\n", encoding="utf-8")
    return summary, differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker is not None:
        worker(args.worker)
        return
    if not args.seeds or len(set(args.seeds)) != len(args.seeds):
        parser.error("Supply distinct integer seeds")
    if not fixed.SOURCE.is_file():
        parser.error(f"Missing {fixed.SOURCE.name}; put both scripts in ml/training")
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Comparing row and exact-feature grouped splits: {args.seeds}", flush=True)
    for seed in args.seeds:
        directory = OUT / f"seed_{seed}"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "run.log"
        print(f"Seed {seed} running (log: {path})...", flush=True)
        start = time.monotonic()
        with path.open("w", encoding="utf-8") as log:
            done = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                   "--worker", str(seed)], cwd=ROOT,
                                  stdout=log, stderr=subprocess.STDOUT)
        if done.returncode:
            raise RuntimeError(f"Seed {seed} failed. See {path}")
        print(f"Seed {seed} finished in {time.monotonic()-start:.1f}s", flush=True)
    summary, differences = summarize(args.seeds)
    shown = ["Policy", "Old Train Rows mean", "Old Test Rows mean",
             "Old Test Attack % mean", "Old Test Match Rate % mean",
             "Old Attack Recall % mean", "Old FPR % mean",
             "Introduced Attack Recall Before Retraining % mean"]
    print("\nGROUPED-SPLIT SENSITIVITY: MEAN ACROSS SEEDS")
    print(summary[shown].round(3).to_string(index=False))
    print("\nPAIRED DIFFERENCE (GROUPED MINUS ORIGINAL)")
    print(differences.round(3).to_string(index=False))
    print("\nOutputs and project notes:", OUT)


if __name__ == "__main__":
    main()
