"""NIDS-AI-SOC: end-to-end adaptive trigger at four label budgets.

Place beside sample_size_followup.py and adaptive_vs_fixed_safety.py in
ml/training/. From the project root run:
    python ml/training/adaptive_sample_size.py

Seeds 42-46; 1%, 5%, 10%, 25% labelled attack samples. Each policy has its
OWN model, reference predictions and retraining decisions. All policies see
the same source-row-disjoint windows within a seed. Candidate attack samples
are nested; common held-out attack rows are excluded from ALL settings.
Existing 5% results in multiseed_validation/seed_*/shifted.csv are checked
against this run for every seed: decision cycles and incoming recall must
reproduce before any cross-size summary is saved. Thresholds are unchanged.

Output: ml/results/adaptive_sample_size/{seed_*/cycles.csv, seed_*/run.log,
per_seed.csv, paired_vs_5.csv, summary.csv, README.md}.

Assumes instant correct labels after a trigger. This is synthetic mixing from
CICIDS2017, not a live/chronological or zero-day validation. After-update
recall is evaluated on common excluded rows. Timing depends on the machine.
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
OUT = ROOT / "ml" / "results" / "adaptive_sample_size"
BASE = ROOT / "ml" / "results" / "multiseed_validation"
SEEDS = (42, 43, 44, 45, 46)
FRACTIONS = fixed.FRACTIONS
PERCENTAGES = fixed.PERCENTAGES


def make_stream_and_reference(m, seed):
    """Reproduce original split and RNG order; also retain the reference rows."""
    print("Loading original Tuesday/Wednesday/Thursday and Friday attack files...", flush=True)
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
    train_ids = rng.choice(len(X_old), size=m.OLD_TRAIN_SIZE, replace=False)
    remaining = np.setdiff1d(np.arange(len(X_old)), train_ids)
    test_ids = rng.choice(remaining, size=m.OLD_TEST_SIZE, replace=False)
    rng = np.random.RandomState(seed)
    unused = np.setdiff1d(remaining, test_ids)
    reference_ids = rng.choice(unused, size=m.REFERENCE_SIZE, replace=False)
    stream_old = np.setdiff1d(unused, reference_ids)
    benign_pool = rng.permutation(stream_old[y_old[stream_old] == 0])
    attack_pool = rng.permutation(len(X_attack))
    b_cursor = a_cursor = 0
    cycles = []
    for percent in PERCENTAGES:
        a_count = m.CYCLE_SIZE * percent // 100
        b_count = m.CYCLE_SIZE - a_count
        a_ids = attack_pool[a_cursor:a_cursor+a_count]
        b_ids = benign_pool[b_cursor:b_cursor+b_count]
        if len(a_ids) != a_count or len(b_ids) != b_count:
            raise ValueError("Insufficient source rows for original traffic stream")
        a_cursor += a_count
        b_cursor += b_count
        X = np.vstack([X_old[b_ids], X_attack[a_ids]])
        y = np.concatenate([y_old[b_ids], y_attack[a_ids]])
        shuffle = rng.permutation(len(X))
        cycles.append((X[shuffle], y[shuffle]))
    return (X_old[train_ids], y_old[train_ids], X_old[test_ids], y_old[test_ids],
            X_old[reference_ids], cycles)


def drift_signals(m, reference, current, reference_confidence):
    psi = float(m.calculate_psi(reference, current))
    change = float(m.distribution_change(reference, current))
    confidence = float(np.mean(np.maximum(current, 1-current)))
    confidence_change = abs(confidence - reference_confidence)
    signals = (int(psi >= m.PSI_THRESHOLD)
               + int(change >= m.PREDICTION_CHANGE_THRESHOLD)
               + int(confidence_change >= m.CONFIDENCE_CHANGE_THRESHOLD))
    safety = (change >= m.SAFETY_PREDICTION_CHANGE
              and confidence_change >= m.SAFETY_CONFIDENCE_CHANGE)
    return psi, change, confidence_change, signals, safety


def run_one(seed):
    m = fixed.old_module(seed)
    baseline = pd.read_csv(BASE / f"seed_{seed}" / "shifted.csv")
    baseline = baseline[baseline.Policy == "Adaptive trigger"].sort_values("Cycle")
    if baseline.Cycle.tolist() != [1, 2, 3, 4, 5, 6]:
        raise ValueError(f"Seed {seed}: missing original adaptive baseline cycles")
    X_train, y_train, X_test, y_test, reference_X, cycles = make_stream_and_reference(m, seed)
    candidates = [fixed.nested_candidate_positions(y, seed, n)
                  for n, (_, y) in enumerate(cycles, 1)]
    rows = []
    for percent in FRACTIONS:
        print(f"Seed {seed}: {percent}% labels; running adaptive trigger...", flush=True)
        model, _ = m.train_model(X_train, y_train)
        memory_X, memory_y = X_train.copy(), y_train.copy()
        reference = m.prediction_distribution(model, reference_X)
        reference_confidence = float(np.mean(np.maximum(reference, 1-reference)))
        consecutive = 0
        for cycle, ((X, y), (candidate_positions, heldout)) in enumerate(zip(cycles, candidates), 1):
            probabilities = m.prediction_distribution(model, X)
            psi, change, conf_change, signals, safety = drift_signals(
                m, reference, probabilities, reference_confidence
            )
            consecutive = consecutive + 1 if signals >= m.MIN_SIGNALS else 0
            persistent = consecutive >= m.CONSECUTIVE_REQUIRED
            retrain = bool(persistent or safety)
            pred = model.predict(X)
            attacks = y == 1
            attack_count = int(attacks.sum())
            tp_before = int(np.count_nonzero(pred[attacks] == 1))
            old_before, old_fpr_before = m.evaluate(model, X_test, y_test)
            labelled = 0
            elapsed = 0.0
            if retrain:
                selection = candidate_positions[percent]
                labelled = len(selection)
                memory_X = np.vstack([memory_X, X[selection]])
                memory_y = np.concatenate([memory_y, y[selection]])
                model, elapsed = m.train_model(memory_X, memory_y)
                reference = m.prediction_distribution(model, reference_X)
                reference_confidence = float(np.mean(np.maximum(reference, 1-reference)))
                consecutive = 0
            heldout_recall, heldout_fpr = m.evaluate(model, X[heldout], y[heldout])
            old_after, old_fpr_after = m.evaluate(model, X_test, y_test)
            reason = "BOTH" if persistent and safety else "PERSISTENT" if persistent else "SAFETY" if safety else "NONE"
            rows.append({
                "Seed": seed, "Sample %": percent, "Cycle": cycle,
                "Attack Count": attack_count, "Attack TP Before": tp_before,
                "Incoming Recall Before %": 100 * tp_before / attack_count,
                "PSI": psi, "Prediction Change": change, "Confidence Change": conf_change,
                "Signals": signals, "Persistent Trigger": bool(persistent),
                "Safety Trigger": bool(safety), "Trigger Reason": reason,
                "Retrained": retrain, "Labelled Attack Rows": labelled,
                "Heldout Attack Count": int(np.count_nonzero(y[heldout] == 1)),
                "Heldout Recall After %": heldout_recall,
                "Heldout FPR After %": heldout_fpr,
                "Old Recall Before %": old_before, "Old FPR Before %": old_fpr_before,
                "Old Recall After %": old_after, "Old FPR After %": old_fpr_after,
                "Retrain Time Seconds": elapsed,
            })
    detail = pd.DataFrame(rows)
    replay = detail[detail["Sample %"] == 5].sort_values("Cycle")
    observed_cycles = replay.loc[replay.Retrained, "Cycle"].tolist()
    expected_cycles = baseline.loc[baseline.Action == "RETRAIN", "Cycle"].tolist()
    if observed_cycles != expected_cycles:
        raise RuntimeError(f"Seed {seed}: 5% retraining cycles changed: {observed_cycles} vs {expected_cycles}")
    for observed, expected in zip(replay["Incoming Recall Before %"], baseline["New Recall Before"]):
        if abs(observed - expected) > .02:
            raise RuntimeError(f"Seed {seed}: 5% incoming-recall replay differs: {observed:.3f} vs {expected:.3f}")
    out_seed = OUT / f"seed_{seed}"
    out_seed.mkdir(parents=True, exist_ok=True)
    detail.to_csv(out_seed / "cycles.csv", index=False)
    for percent in FRACTIONS:
        selected = detail[(detail["Sample %"] == percent) & detail.Retrained]
        print(f"Seed {seed}: {percent}% -> cycles {selected.Cycle.tolist()}, "
              f"labels {selected['Labelled Attack Rows'].sum()}, "
              f"incoming recall {100*detail[detail['Sample %']==percent]['Attack TP Before'].sum()/15500:.2f}%",
              flush=True)
    print(f"Seed {seed}: 5% cycles and recall match original run.", flush=True)


def summarize(seeds):
    detail = pd.concat([pd.read_csv(OUT / f"seed_{seed}" / "cycles.csv") for seed in seeds],
                       ignore_index=True)
    per_seed = []
    for (seed, percent), group in detail.groupby(["Seed", "Sample %"], sort=True):
        chosen = group[group.Retrained]
        per_seed.append({
            "Seed": int(seed), "Sample %": int(percent),
            "Retrain Cycles": ",".join(map(str, chosen.Cycle.tolist())) or "none",
            "Retrainings": len(chosen),
            "Labelled Attack Rows": int(group["Labelled Attack Rows"].sum()),
            "Pooled Incoming Recall Before %": 100*group["Attack TP Before"].sum()/group["Attack Count"].sum(),
            "Mean Heldout Recall After Retrain %": chosen["Heldout Recall After %"].mean(),
            "Mean Old Recall After Retrain %": chosen["Old Recall After %"].mean(),
            "Worst Old Recall After Retrain %": chosen["Old Recall After %"].min(),
            "Mean Old FPR After Retrain %": chosen["Old FPR After %"].mean(),
            "Mean Old FPR All Windows %": group["Old FPR After %"].mean(),
            "Retrain Time Seconds": group["Retrain Time Seconds"].sum(),
        })
    per_seed = pd.DataFrame(per_seed)
    per_seed.to_csv(OUT / "per_seed.csv", index=False)
    ref = per_seed[per_seed["Sample %"] == 5].set_index("Seed")
    paired = per_seed[["Seed", "Sample %", "Retrain Cycles"]].copy()
    for name in ("Pooled Incoming Recall Before %", "Retrainings", "Labelled Attack Rows",
                 "Mean Old Recall After Retrain %", "Mean Old FPR All Windows %",
                 "Retrain Time Seconds"):
        paired[f"Difference vs 5: {name}"] = [
            row[name] - ref.loc[row["Seed"], name] for _, row in per_seed.iterrows()
        ]
    paired.to_csv(OUT / "paired_vs_5.csv", index=False)
    measurements = [
        "Pooled Incoming Recall Before %", "Retrainings", "Labelled Attack Rows",
        "Mean Heldout Recall After Retrain %", "Mean Old Recall After Retrain %",
        "Mean Old FPR All Windows %", "Retrain Time Seconds",
    ]
    summary = per_seed.groupby("Sample %")[measurements].agg(["mean", "min", "max"])
    summary.columns = [f"{name} {stat}" for name, stat in summary.columns]
    summary = summary.reset_index()
    summary.to_csv(OUT / "summary.csv", index=False)
    digest = hashlib.sha256(fixed.SOURCE.read_bytes()).hexdigest()
    notes = [
        "# NIDS-AI-SOC: adaptive sample-size follow-up", "",
        "End-to-end adaptive threshold decisions evaluated on the same six shuffled",
        "CICIDS2017 windows for each seed. Four models choose their own refit cycles.",
        f"Seeds: {', '.join(map(str, seeds))}; sample shares: {', '.join(map(str, FRACTIONS))}%.",
        "Same old training and test rows, common held-out attack rows, nested candidate samples.",
        "Five-percent run reproduces prior adaptive decisions and incoming recall per seed.",
        "Source adaptive_vs_fixed_safety.py SHA-256: `" + digest + "`.",
        "", "## Means and ranges", "",
        "```text", summary.round(3).to_string(index=False), "```", "",
        "## Interpret carefully", "",
        "Incoming pooled recall measures detection BEFORE training on a window.",
        "Other metrics may be affected by both sample size AND changed retraining timing.",
        "Held-out recall after update is from common attack rows excluded from all four settings.",
        "If a policy has zero refits, its mean after-refit metrics are undefined (NaN).",
        "Different policies can retrain on different cycles, so after-refit means are not",
        "like-for-like on their own; use the cycle-level CSV and incoming recall as well.",
        "Stable traffic was previously tested with the same starting model: zero triggers",
        "in 30 constructed windows across five seeds. With no refit, sample size has no effect there.",
        "These resamplings share dataset/capture artifacts and simulate immediate analyst labels.",
        "No results here establish a generally optimal label budget, live performance, or zero-day detection.",
    ]
    (OUT / "README.md").write_text("\n".join(notes)+"\n", encoding="utf-8")
    return summary, per_seed, paired


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker is not None:
        run_one(args.worker)
        return
    if not args.seeds or len(set(args.seeds)) != len(args.seeds):
        parser.error("Choose one or more distinct integer seeds")
    for required in (fixed.SOURCE, ROOT / "ml/training/sample_size_followup.py"):
        if not required.is_file():
            parser.error(f"Missing {required.name}; put all three scripts in ml/training")
    for seed in args.seeds:
        if not (BASE / f"seed_{seed}" / "shifted.csv").is_file():
            parser.error(f"Missing baseline for seed {seed}; run multiseed_validation.py first")
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Adaptive sample-size test: seeds {args.seeds}; sample shares {FRACTIONS}", flush=True)
    for seed in args.seeds:
        path = OUT / f"seed_{seed}" / "run.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"Seed {seed} running (log: {path})...", flush=True)
        start = time.monotonic()
        with path.open("w", encoding="utf-8") as log:
            proc = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                   "--worker", str(seed)], cwd=ROOT,
                                  stdout=log, stderr=subprocess.STDOUT)
        if proc.returncode:
            raise RuntimeError(f"Seed {seed} failed. Read {path}")
        print(f"Seed {seed} done in {time.monotonic()-start:.1f}s", flush=True)
    summary, per_seed, _ = summarize(args.seeds)
    shown = ["Sample %", "Pooled Incoming Recall Before % mean",
             "Retrainings mean", "Labelled Attack Rows mean",
             "Mean Old Recall After Retrain % mean", "Mean Old FPR All Windows % mean",
             "Retrain Time Seconds mean"]
    print("\nADAPTIVE SAMPLE-SIZE RESULTS: MEANS ACROSS SEEDS")
    print(summary[shown].round(3).to_string(index=False))
    print("\nRETRAIN CYCLES BY SEED")
    print(per_seed[["Seed", "Sample %", "Retrain Cycles"]].to_string(index=False))
    print("\nSaved results and documentation notes to:", OUT)


if __name__ == "__main__":
    main()
