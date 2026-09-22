"""NIDS-AI-SOC: exact-duplicate audit of existing offline data splits.

Put beside sample_size_followup.py and adaptive_vs_fixed_safety.py under
ml/training, then run from the nids-ai-soc project root:
    python ml/training/duplicate_leakage_audit.py

Uses the SAME seeds 42-46, old train/test row partitions, and shuffled six
10,000-row changing-traffic windows as the completed adaptive experiments.
Each seed runs in its own process to release the large CSV arrays. A 100-tree
baseline RF is trained on old data; performance is split by whether a test
row's numeric-feature fingerprint appears in the old training set.

Outputs: ml/results/duplicate_leakage_audit/{per_seed.csv, summary.csv,
README.md, seed_*/run.log}. The dataset and generated results remain ignored
by Git. No source files or earlier results are modified.

Exact feature duplicates are only one possible form of leakage. The CICIDS2017
capture can still have nearly identical flows, shared sessions/hosts or
capture-specific features. Fingerprints are pandas uint64 row hashes (extremely
rare collisions possible) and exclude the binary label. This is an offline
risk audit, not proof of independence or zero-day generalization.
"""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import time

import numpy as np
import pandas as pd

import sample_size_followup as fixed

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "ml" / "results" / "duplicate_leakage_audit"
SEEDS = (42, 43, 44, 45, 46)


def fingerprints(X):
    """Hash numeric features only; equal rows hash equal, independent of labels."""
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy(dtype=np.uint64)


def percentage(numerator, denominator):
    return 100 * numerator / denominator if denominator else float("nan")


def metrics(y, pred, mask):
    """Recall on attacks and FPR on benign rows within a selected population."""
    positive = mask & (y == 1)
    negative = mask & (y == 0)
    return (int(positive.sum()), percentage(np.count_nonzero(pred[positive] == 1), positive.sum()),
            int(negative.sum()), percentage(np.count_nonzero(pred[negative] == 1), negative.sum()))


def audit_arrays(m, seed, train_X, train_y, test_X, test_y, cycles):
    train_hash = fingerprints(train_X)
    test_hash = fingerprints(test_X)
    train_unique = np.unique(train_hash)
    test_matches = np.isin(test_hash, train_unique)
    model, _ = m.train_model(train_X, train_y)
    test_pred = model.predict(test_X)
    test_dup_attack_n, test_dup_recall, test_dup_benign_n, test_dup_fpr = metrics(
        test_y, test_pred, test_matches
    )
    test_distinct_attack_n, test_distinct_recall, test_distinct_benign_n, test_distinct_fpr = metrics(
        test_y, test_pred, ~test_matches
    )
    all_attack_hashes = []
    new_attack_pred = []
    all_benign_hashes = []
    prior_attack_hashes = np.empty(0, dtype=np.uint64)
    repeats_from_earlier_windows = 0
    window_stats = []
    for number, (X, y) in enumerate(cycles, 1):
        h = fingerprints(X)
        attack = y == 1
        attack_h = h[attack]
        benign_h = h[~attack]
        repeat = np.isin(attack_h, prior_attack_hashes).sum()
        repeats_from_earlier_windows += int(repeat)
        prior_attack_hashes = np.unique(np.concatenate([prior_attack_hashes, attack_h]))
        attack_pred = model.predict(X[attack])
        all_attack_hashes.append(attack_h)
        all_benign_hashes.append(benign_h)
        new_attack_pred.append(attack_pred)
        window_stats.append({
            "Cycle": number,
            "Attack Rows": len(attack_h),
            "Attack Fingerprints Seen In Old Train": int(np.isin(attack_h, train_unique).sum()),
            "Attack Rows Repeating Earlier Windows": int(repeat),
        })
    attack_hash = np.concatenate(all_attack_hashes)
    attack_pred = np.concatenate(new_attack_pred)
    benign_hash = np.concatenate(all_benign_hashes)
    attack_matches = np.isin(attack_hash, train_unique)
    attack_match_count = int(attack_matches.sum())
    result = {
        "Seed": seed,
        "Old Train Rows": len(train_hash),
        "Old Train Exact Duplicate Rows": int(len(train_hash) - len(train_unique)),
        "Old Test Rows": len(test_hash),
        "Old Test Rows Matching Old Train": int(test_matches.sum()),
        "Old Test Match Rate %": percentage(test_matches.sum(), len(test_hash)),
        "Old Test Unique Fingerprints": int(len(np.unique(test_hash))),
        "Old Test Attack Rows Matching Train": test_dup_attack_n,
        "Old Test Attack Recall Matching Train %": test_dup_recall,
        "Old Test Attack Rows Not Matching Train": test_distinct_attack_n,
        "Old Test Attack Recall Not Matching Train %": test_distinct_recall,
        "Old Test Benign Rows Matching Train": test_dup_benign_n,
        "Old Test Benign FPR Matching Train %": test_dup_fpr,
        "Old Test Benign Rows Not Matching Train": test_distinct_benign_n,
        "Old Test Benign FPR Not Matching Train %": test_distinct_fpr,
        "New Attack Rows": len(attack_hash),
        "New Attack Rows Matching Old Train": attack_match_count,
        "New Attack Match Rate %": percentage(attack_match_count, len(attack_hash)),
        "New Attack Recall Matching Old Train %": percentage(
            np.count_nonzero(attack_pred[attack_matches] == 1), attack_match_count
        ),
        "New Attack Recall Not Matching Old Train %": percentage(
            np.count_nonzero(attack_pred[~attack_matches] == 1), len(attack_hash)-attack_match_count
        ),
        "New Attack Unique Fingerprints": int(len(np.unique(attack_hash))),
        "New Attack Duplicate Rows Within Stream": int(len(attack_hash) - len(np.unique(attack_hash))),
        "New Attack Rows Repeating Earlier Windows": repeats_from_earlier_windows,
        "Benign Stream Rows Matching Old Train": int(np.isin(benign_hash, train_unique).sum()),
        "Benign Stream Rows": len(benign_hash),
    }
    return result, pd.DataFrame(window_stats)


def run_seed(seed):
    m = fixed.old_module(seed)
    print(f"Seed {seed}: loading original training, test, and stream rows...", flush=True)
    train_X, train_y, test_X, test_y, cycles = fixed.make_cycles(m, seed)
    result, windows = audit_arrays(m, seed, train_X, train_y, test_X, test_y, cycles)
    directory = OUT / f"seed_{seed}"
    directory.mkdir(parents=True, exist_ok=True)
    pd.DataFrame([result]).to_csv(directory / "audit.csv", index=False)
    windows.to_csv(directory / "windows.csv", index=False)
    print(f"Seed {seed}: old test matches {result['Old Test Match Rate %']:.3f}% "
          f"({result['Old Test Rows Matching Old Train']}/{result['Old Test Rows']}); "
          f"new attack matches {result['New Attack Match Rate %']:.3f}% "
          f"({result['New Attack Rows Matching Old Train']}/{result['New Attack Rows']}).", flush=True)


def aggregate(seeds):
    detail = pd.concat([pd.read_csv(OUT / f"seed_{seed}" / "audit.csv")
                        for seed in seeds], ignore_index=True)
    detail.to_csv(OUT / "per_seed.csv", index=False)
    numerics = detail.select_dtypes(include="number").drop(columns="Seed")
    summary = numerics.agg(["mean", "min", "max"]).T
    summary.insert(0, "Metric", summary.index)
    summary.reset_index(drop=True).to_csv(OUT / "summary.csv", index=False)
    digest = hashlib.sha256(fixed.SOURCE.read_bytes()).hexdigest()
    notes = [
        "# NIDS-AI-SOC exact-duplicate leakage audit", "",
        "Completed offline fingerprint audit for seeds " + ", ".join(map(str, seeds)) + ".",
        "The same old train/test partition and shifted 10k-flow windows as the adaptive",
        "experiment were reconstructed with the same random seed and data-cleaning functions.",
        "Fingerprint: pandas uint64 hash of all 78 numeric flow features, excluding the label.",
        "Source experiment SHA-256: `" + digest + "`.", "",
        "## Main figures (means across seeds; min and max in summary.csv)", "",
        "```text", summary.loc[summary.Metric.isin([
            "Old Train Exact Duplicate Rows", "Old Test Match Rate %",
            "Old Test Attack Recall Matching Train %",
            "Old Test Attack Recall Not Matching Train %",
            "Old Test Benign FPR Matching Train %",
            "Old Test Benign FPR Not Matching Train %",
            "New Attack Match Rate %", "New Attack Duplicate Rows Within Stream",
            "New Attack Rows Repeating Earlier Windows",
        ])].round(3).to_string(index=False), "```", "",
        "Rows are source-row-disjoint by design; matches here mean *identical feature values*",
        "can still appear across partitions. Rates conditioned on zero matching rows are",
        "undefined (NaN), not zero. A uint64 hash collision is possible but very unlikely.",
        "Exact nonmatching rows can still share hosts, sessions, near-duplicates and other",
        "capture-specific patterns. This audit does not provide a truly independent or",
        "chronological benchmark, and it does not revise the adaptive-model recall scores.",
        "If matches are substantial, next test a split that keeps duplicate-feature groups",
        "together and compare model performance. If matches are rare, seek an independent",
        "capture or time-ordered evaluation to address more subtle leakage.",
    ]
    (OUT / "README.md").write_text("\n".join(notes)+"\n", encoding="utf-8")
    return detail, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker is not None:
        run_seed(args.worker)
        return
    if len(set(args.seeds)) != len(args.seeds) or not args.seeds:
        parser.error("Choose one or more distinct integer seeds")
    if not fixed.SOURCE.is_file():
        parser.error(f"Missing {fixed.SOURCE.name}: keep both scripts in ml/training")
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Exact-duplicate audit of {len(args.seeds)} seeds: {args.seeds}", flush=True)
    for seed in args.seeds:
        folder = OUT / f"seed_{seed}"
        folder.mkdir(parents=True, exist_ok=True)
        log_path = folder / "run.log"
        print(f"Seed {seed} running (log: {log_path})...", flush=True)
        start = time.monotonic()
        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                      "--worker", str(seed)], cwd=ROOT,
                                     stdout=log, stderr=subprocess.STDOUT)
        if process.returncode:
            raise RuntimeError(f"Seed {seed} failed; see {log_path}")
        print(f"Seed {seed} finished in {time.monotonic()-start:.1f}s", flush=True)
    detail, summary = aggregate(args.seeds)
    show = [
        "Old Test Match Rate %", "Old Test Attack Rows Matching Train",
        "Old Test Attack Recall Matching Train %",
        "Old Test Attack Recall Not Matching Train %",
        "New Attack Match Rate %", "New Attack Duplicate Rows Within Stream",
        "New Attack Rows Repeating Earlier Windows",
    ]
    print("\nDUPLICATE AUDIT: MEAN ACROSS SEEDS")
    print(summary[summary.Metric.isin(show)][["Metric", "mean", "min", "max"]]
          .round(3).to_string(index=False))
    print("\nOutput and project notes:", OUT)


if __name__ == "__main__":
    main()
