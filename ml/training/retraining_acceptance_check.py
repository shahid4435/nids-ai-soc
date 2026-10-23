"""Offline exploratory validation gate for adaptive retraining.

Run from the project root: python ml/training/retraining_acceptance_check.py
Requires grouped_policy_validation.py and its dependencies beside this file.
No model artifact is overwritten or deployed. No project documentation is edited.

Reserve 10% of the original grouped training fingerprints for validation;
keep the original grouped old test unchanged. Compare frozen, ungated adaptive,
and gated adaptive policies on identical reduced training rows and streams.
Old test arrays are NOT passed into simulate(); they are scored only afterward.
All fits (including rejected candidates) and all acquired labels count as cost.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

import grouped_policy_validation as previous

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / "ml" / "results" / "retraining_acceptance_check"
SEEDS = (42, 43, 44, 45, 46)
POLICIES = ("No retraining", "Adaptive ungated", "Adaptive gated")
VALIDATION_GROUP_SHARE = 0.10
MAX_RECALL_DROP_PP = 0.5
MAX_FPR_RISE_PP = 0.05


def gate(candidate, incumbent, anchor):
    """All arguments are (recall percent, FPR percent) on OLD VALIDATION only."""
    if not np.isfinite([*candidate, *incumbent, *anchor]).all():
        return False, "nonfinite validation metric"
    recall_floor = max(incumbent[0], anchor[0]) - MAX_RECALL_DROP_PP
    fpr_ceiling = min(incumbent[1], anchor[1]) + MAX_FPR_RISE_PP
    failed = []
    if candidate[0] < recall_floor - 1e-10:
        failed.append("old validation recall drop")
    if candidate[1] > fpr_ceiling + 1e-10:
        failed.append("old validation FPR rise")
    return not failed, "; ".join(failed) if failed else "pass"


def partition(split, seed):
    X, y, test_X, test_y = split
    hashes = previous.fingerprints(X)
    fit, validation = next(GroupShuffleSplit(
        n_splits=1, test_size=VALIDATION_GROUP_SHARE, random_state=seed + 10000
    ).split(X, y, groups=hashes))
    sets = [np.unique(hashes[fit]), np.unique(hashes[validation]),
            np.unique(previous.fingerprints(test_X))]
    for i in range(3):
        for j in range(i):
            if np.intersect1d(sets[i], sets[j]).size:
                raise AssertionError("Feature groups cross fit/validation/old-test boundary")
    for label, labels in (("fit", y[fit]), ("validation", y[validation]), ("test", test_y)):
        if not np.array_equal(np.unique(labels), [0, 1]):
            raise ValueError(f"{label} needs both benign and attack rows; do not retry splits selectively")
    return (X[fit], y[fit]), (X[validation], y[validation]), (test_X, test_y)


def label_positions(m, seed, cycle, labels):
    attacks = np.flatnonzero(labels == 1)
    count = max(1, int(len(attacks) * m.NEW_SAMPLE_PERCENT / 100))
    if count >= len(attacks):
        raise ValueError("Insufficient held-out attacks")
    return np.random.RandomState(seed + cycle).choice(attacks, size=count, replace=False)


def simulate(m, seed, policy, train, validation, reference, cycles, initial):
    """Model choices have no access to old test arrays, labels, or test metrics."""
    model = initial
    memory_X, memory_y = train
    anchor = m.evaluate(initial, *validation)
    incumbent = anchor
    ref = m.prediction_distribution(model, reference)
    ref_conf = np.mean(np.maximum(ref, 1 - ref))
    consecutive = 0
    rows, snapshots = [], []
    for cycle, (X, y) in enumerate(cycles, 1):
        start = time.perf_counter()
        probabilities = m.prediction_distribution(model, X)
        confidence = np.mean(np.maximum(probabilities, 1 - probabilities))
        psi = m.calculate_psi(ref, probabilities)
        change = m.distribution_change(ref, probabilities)
        conf_change = abs(confidence - ref_conf)
        signals = int(sum((psi >= m.PSI_THRESHOLD,
                           change >= m.PREDICTION_CHANGE_THRESHOLD,
                           conf_change >= m.CONFIDENCE_CHANGE_THRESHOLD)))
        safety = bool(change >= m.SAFETY_PREDICTION_CHANGE and
                      conf_change >= m.SAFETY_CONFIDENCE_CHANGE)
        if policy != "No retraining":
            consecutive = consecutive + 1 if signals >= m.MIN_SIGNALS else 0
        attempt = policy != "No retraining" and (consecutive >= m.CONSECUTIVE_REQUIRED or safety)
        decision_consecutive = consecutive
        attacks = y == 1
        attack_count = int(attacks.sum())
        tp = int(np.count_nonzero(model.predict(X[attacks]) == 1))
        positions = label_positions(m, seed, cycle, y)
        sample_count = len(positions) if attempt else 0
        fit_seconds = validation_seconds = 0.0
        accepted = False
        candidate_scores = (np.nan, np.nan)
        would_pass = None
        reason = "not triggered"
        action = "MONITOR"
        if attempt:
            # Keep acquired labels even if this candidate is rejected. The next
            # attempt uses all labels acquired so far; no rows are acquired twice.
            memory_X = np.vstack([memory_X, X[positions]])
            memory_y = np.concatenate([memory_y, y[positions]])
            candidate, fit_seconds = m.train_model(memory_X, memory_y)
            validation_start = time.perf_counter()
            candidate_scores = m.evaluate(candidate, *validation)
            validation_seconds = time.perf_counter() - validation_start
            would_pass, reason = gate(candidate_scores, incumbent, anchor)
            accepted = policy == "Adaptive ungated" or would_pass
            action = "ACCEPT" if accepted else "REJECT"
            if accepted:
                model = candidate
                incumbent = candidate_scores
                ref = m.prediction_distribution(model, reference)
                ref_conf = np.mean(np.maximum(ref, 1 - ref))
                consecutive = 0
            # Rejection preserves the active model, reference and persistence
            # counter. A persistent signal can therefore trigger another fit.
        rows.append({
            "Seed": seed, "Policy": policy, "Cycle": cycle,
            "Attack Count": attack_count, "Attack TP Before": tp,
            "Incoming Recall Before %": 100 * tp / attack_count,
            "PSI": psi, "Prediction Change": change, "Confidence Change": conf_change,
            "Signals": signals, "Consecutive At Decision": decision_consecutive,
            "Safety": safety, "Attempt": int(attempt), "Accepted": int(accepted),
            "Rejected": int(attempt and not accepted), "Action": action,
            "Candidate Would Pass Gate": would_pass, "Gate Reason": reason,
            "Acquired Attack Labels": sample_count,
            "Candidate Validation Recall %": candidate_scores[0],
            "Candidate Validation FPR %": candidate_scores[1],
            "Active Validation Recall %": incumbent[0],
            "Active Validation FPR %": incumbent[1],
            "Anchor Validation Recall %": anchor[0], "Anchor Validation FPR %": anchor[1],
            "Candidate Fit Seconds": fit_seconds, "Candidate Validation Seconds": validation_seconds,
            "Cycle Simulation Seconds": time.perf_counter() - start,
        })
        snapshots.append(model)
    return rows, snapshots


def score_test_afterward(m, rows, snapshots, test):
    """Reporting only: simulation has already finished making every decision."""
    for row, model in zip(rows, snapshots):
        recall, fpr = m.evaluate(model, *test)
        row["Old Test Recall %"] = recall
        row["Old Test FPR %"] = fpr


def worker(seed, output):
    m = previous.fixed.old_module(seed)
    splits, reference, cycles = previous.inputs(m, seed)
    train, validation, test = partition(splits["Grouped exact-feature split"], seed)
    del splits
    heldout_hashes = np.unique(np.concatenate([
        previous.fingerprints(validation[0]), previous.fingerprints(test[0])]))
    # Guard *every potential* update sample before either adaptive policy runs.
    for cycle, (X, y) in enumerate(cycles, 1):
        sample = label_positions(m, seed, cycle, y)
        if np.isin(previous.fingerprints(X[sample]), heldout_hashes).any():
            raise ValueError("Potential retraining labels overlap old validation/test groups")
    audit = {"Seed": seed, "Old Fit Rows": len(train[1]),
             "Old Validation Rows": len(validation[1]), "Old Test Rows": len(test[1]),
             "Validation Attack Rows": int((validation[1] == 1).sum()),
             "Old Test Attack Rows": int((test[1] == 1).sum()),
             "Reference Matches Validation Or Test": int(np.isin(
                 previous.fingerprints(reference), heldout_hashes).sum()),
             "Stream Matches Validation Or Test": sum(int(np.isin(
                 previous.fingerprints(X), heldout_hashes).sum()) for X, _ in cycles)}
    print("Partition audit:", audit, flush=True)
    initial, initial_seconds = m.train_model(*train)
    all_rows = []
    for policy in POLICIES:
        print(f"Seed {seed}: {policy}", flush=True)
        rows, snapshots = simulate(m, seed, policy, train, validation, reference, cycles, initial)
        score_test_afterward(m, rows, snapshots, test)
        for row in rows:
            print(f"  cycle {row['Cycle']} {row['Action']}: incoming={row['Incoming Recall Before %']:.3f}% "
                  f"old-test={row['Old Test Recall %']:.3f}% reason={row['Gate Reason']}", flush=True)
        all_rows.extend(rows)
        del snapshots
    output.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(all_rows).to_csv(output / "cycles.csv", index=False)
    pd.DataFrame([{**audit, "Shared Initial Fit Seconds": initial_seconds}]).to_csv(
        output / "partition_audit.csv", index=False)


def aggregate(output, seeds):
    rows = pd.concat([pd.read_csv(output / f"seed_{s}" / "cycles.csv") for s in seeds], ignore_index=True)
    records = []
    for (seed, policy), group in rows.groupby(["Seed", "Policy"], sort=False):
        if group.Cycle.tolist() != list(range(1, 7)) or group["Attack Count"].sum() != 15500:
            raise ValueError(f"Incomplete cycles or unexpected stream: {seed} {policy}")
        if group.Attempt.sum() != group.Accepted.sum() + group.Rejected.sum():
            raise AssertionError("Attempt accounting mismatch")
        records.append({"Seed": seed, "Policy": policy,
                        "Pooled Incoming Recall %": 100 * group["Attack TP Before"].sum() / group["Attack Count"].sum(),
                        "Mean Old Test Recall %": group["Old Test Recall %"].mean(),
                        "Worst Old Test Recall %": group["Old Test Recall %"].min(),
                        "Mean Old Test FPR %": group["Old Test FPR %"].mean(),
                        "Attempts": int(group.Attempt.sum()), "Accepted": int(group.Accepted.sum()),
                        "Rejected": int(group.Rejected.sum()),
                        "Acquired Attack Labels": int(group["Acquired Attack Labels"].sum()),
                        "Candidate Fit Seconds": group["Candidate Fit Seconds"].sum(),
                        "Candidate Validation Seconds": group["Candidate Validation Seconds"].sum()})
    detail = pd.DataFrame(records)
    detail.to_csv(output / "per_seed.csv", index=False)
    summary = detail.groupby("Policy", sort=False).agg({
        c: ["mean", "min", "max"] for c in detail if c not in ("Seed", "Policy")})
    summary.columns = [f"{c} {stat}" for c, stat in summary.columns]
    summary = summary.reset_index()
    summary.to_csv(output / "summary.csv", index=False)
    gated = detail[detail.Policy == "Adaptive gated"].set_index("Seed")
    ungated = detail[detail.Policy == "Adaptive ungated"].set_index("Seed")
    paired = gated.drop(columns="Policy") - ungated.drop(columns="Policy")
    paired.columns = ["Gated minus ungated " + c for c in paired.columns]
    paired.to_csv(output / "paired_differences.csv")
    print("\nVALIDATION GATE: MEANS ACROSS SEEDS")
    shown = ["Policy", "Pooled Incoming Recall % mean", "Mean Old Test Recall % mean",
             "Worst Old Test Recall % mean", "Attempts mean", "Accepted mean", "Rejected mean"]
    print(summary[shown].round(3).to_string(index=False))
    print("\nPER-SEED ADAPTIVE RESULTS")
    print(detail[detail.Policy != "No retraining"].drop(columns=[
        "Candidate Fit Seconds", "Candidate Validation Seconds"]).round(3).to_string(index=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    output = args.output.resolve()
    if args.worker is not None:
        worker(args.worker, output / f"seed_{args.worker}")
        return
    if len(set(args.seeds)) != len(args.seeds) or any(s < 0 or s >= 2**32 - 10000 for s in args.seeds):
        parser.error("Use distinct nonnegative seeds below 2**32-10000")
    if output.exists() and any(output.iterdir()):
        parser.error("Output is not empty; preserve previous results with a different --output directory")
    output.mkdir(parents=True, exist_ok=True)
    sources = [Path(__file__).resolve(), HERE / "grouped_policy_validation.py",
               HERE / "adaptive_vs_fixed_safety.py", HERE / "sample_size_followup.py", HERE / "group_split_check.py"]
    manifest = {"seeds": args.seeds, "validation_group_share": VALIDATION_GROUP_SHARE,
                "recall_drop_limit_pp": MAX_RECALL_DROP_PP, "fpr_rise_limit_pp": MAX_FPR_RISE_PP,
                "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (output / "METHOD.md").write_text(
        "# Exploratory retraining acceptance gate\n\n"
        "Three matched policies use the same reduced old training set and original six-window stream.\n"
        "10% of original grouped training fingerprints become validation (seed+10000); old test is unchanged.\n"
        "Candidate validation recall must be within 0.5 percentage points of BOTH initial and active models;\n"
        "FPR must be within 0.05 points of BOTH. These tolerances are exploratory, not optimized guarantees.\n"
        "Only validation metrics decide acceptance. Old test is scored after all decisions, never passed to the simulator.\n"
        "Both adaptive policies pay for every candidate fit and use a 5% oracle-labelled attack sample on each attempt.\n"
        "Rejected updates keep active model/reference/counter; acquired labels remain in memory for future fits.\n"
        "Successful updates reset reference and counter, so future trigger schedules may diverge.\n"
        "Train/validation/test feature groups are disjoint; potential labelled update samples are checked against holdouts.\n"
        "Reference and arriving unlabelled traffic may still contain holdout feature matches; counts are audited.\n"
        "Repeated groups can dominate validation; unseen test patterns need not be represented in validation.\n"
        "Old-test sets/seeds were previously inspected: this is retrospective exploratory reuse, not fresh final validation.\n"
        "Repeated selection can overfit validation. A gate does not guarantee retention on unseen traffic.\n"
        "No probability threshold is changed. This is offline, immediate-label simulation, not chronological/live validation.\n"
        "Training rows differ from the earlier 92.133% experiment; compare gated and ungated within this run.\n"
        "Fit timings include rejected candidates but exclude initial fit (recorded separately) and validation overhead.\n",
        encoding="utf-8")
    print(f"Adaptive acceptance check: seeds {args.seeds}; unchanged prediction threshold", flush=True)
    for seed in args.seeds:
        folder = output / f"seed_{seed}"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "run.log"
        print(f"Seed {seed} running (log: {path})...", flush=True)
        start = time.monotonic()
        with path.open("w", encoding="utf-8") as log:
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--worker", str(seed),
                                     "--output", str(output)], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f"Seed {seed} failed; see {path}")
        print(f"Seed {seed} done in {time.monotonic()-start:.1f}s", flush=True)
    aggregate(output, args.seeds)
    print("\nSaved results and method notes:", output)


if __name__ == "__main__":
    main()
