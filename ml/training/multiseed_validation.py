"""Repeat the two NIDS-AI-SOC pilots with five paired random seeds.

Place this file beside adaptive_vs_fixed_safety.py and stable_traffic_control.py
in ml/training, then run from the project root:
    python ml/training/multiseed_validation.py

Default seeds: 42, 43, 44, 45, 46. Optional:
    python ml/training/multiseed_validation.py --seeds 42 43 44 45 46

Each job runs in a separate Python process, so the large dataset is released
between jobs. The two existing scripts and their trigger thresholds are used
unchanged. The project-level single-run CSVs are never overwritten. Each seed
has its own shifted-stream and stable-traffic results and complete logs.

Outputs: ml/results/multiseed_validation/summary.csv, paired_differences.csv,
README.md, and seed_<number>/ folders. Report mean and range across seeds,
not individual flow-level confidence intervals. Five random partitions of the
same CICIDS2017 files are not independent external validation. The shifted
stream simulates immediate correct attack labels for retraining. This test does
not demonstrate live-traffic or zero-day detection.
"""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import numpy as np
import pandas as pd

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent.parent
RESULTS_DIR = PROJECT_ROOT / "ml" / "results" / "multiseed_validation"
SHIFTED_SCRIPT = SCRIPT_DIR / "adaptive_vs_fixed_safety.py"
STABLE_SCRIPT = SCRIPT_DIR / "stable_traffic_control.py"
SEEDS = (42, 43, 44, 45, 46)
POLICIES = (
    "No retraining", "Every 1 cycle", "Every 2 cycles", "Every 3 cycles", "Adaptive trigger"
)


def load_module(script, name):
    spec = importlib.util.spec_from_file_location(name, script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def worker(seed, scenario, output):
    """Run one seed/scenario; fresh interpreter limits memory accumulation."""
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nids_validation_") as work:
        os.chdir(work)
        if scenario == "shifted":
            module = load_module(SHIFTED_SCRIPT, "nids_shifted")
            module.SEED = seed
            module.DATA_DIR = str(PROJECT_ROOT / "ml" / "data" / "raw" / "MachineLearningCVE")
            module.main()
            source = Path("ml/results/adaptive_vs_fixed_safety.csv")
            if not source.is_file():
                raise RuntimeError(f"Shifted experiment produced no {source}")
            shutil.copy2(source, output / "shifted.csv")
        else:
            module = load_module(STABLE_SCRIPT, "nids_stable")
            module.SEED = seed
            module.DATA_DIR = PROJECT_ROOT / "ml" / "data" / "raw" / "MachineLearningCVE"
            module.RESULTS_DIR = Path(work) / "ml" / "results"
            module.main()
            for source_name, target_name in (
                ("stable_traffic_control.csv", "stable.csv"),
                ("stable_traffic_control_summary.csv", "stable_summary.csv"),
                ("stable_traffic_control_notes.md", "stable_notes.md"),
            ):
                source = module.RESULTS_DIR / source_name
                if not source.is_file():
                    raise RuntimeError(f"Stable experiment produced no {source}")
                shutil.copy2(source, output / target_name)


def one_seed_summary(seed, folder):
    shifted = pd.read_csv(folder / "shifted.csv")
    stable = pd.read_csv(folder / "stable.csv")
    if len(shifted) != 30 or len(stable) != 12:
        raise ValueError(f"Seed {seed}: expected 30 shifted and 12 stable cycle rows")
    rows = []
    for policy in POLICIES:
        group = shifted.loc[shifted["Policy"] == policy].sort_values("Cycle")
        if group["Cycle"].tolist() != [1, 2, 3, 4, 5, 6]:
            raise ValueError(f"Seed {seed}: wrong cycles for {policy}")
        attacks = int(group["Attack Count"].sum())
        if attacks != 15500:
            raise ValueError(f"Seed {seed}: unexpected attack count for {policy}: {attacks}")
        tp = int(group["Attack TP Before"].sum())
        rows.append({
            "Seed": seed, "Scenario": "Shifted", "Policy": policy,
            "Pooled Attack Recall Before %": 100 * tp / attacks,
            "Mean Cycle Recall Before %": group["New Recall Before"].mean(),
            "Retrainings": int((group["Action"] == "RETRAIN").sum()),
            "Retrain Time Seconds": group["Retrain Time"].sum(),
            "Old Recall Mean %": group["Old Recall"].mean(),
            "Old FPR Mean %": group["FPR"].mean(),
            "Drift Events": np.nan,
            "Degenerate PSI Windows": np.nan,
        })
    for policy in ("Frozen monitor", "Adaptive control"):
        group = stable.loc[stable["Policy"] == policy].sort_values("Cycle")
        if group["Cycle"].tolist() != [1, 2, 3, 4, 5, 6]:
            raise ValueError(f"Seed {seed}: wrong stable cycles for {policy}")
        rows.append({
            "Seed": seed, "Scenario": "Stable", "Policy": policy,
            "Pooled Attack Recall Before %": np.nan,
            "Mean Cycle Recall Before %": group["Recall Before"].mean(),
            "Retrainings": int((group["Action"] == "RETRAIN").sum()),
            "Retrain Time Seconds": group["Retrain Time"].sum(),
            "Old Recall Mean %": group["Old Recall After"].mean(),
            "Old FPR Mean %": group["Old FPR After"].mean(),
            "Drift Events": int(group["Trigger Event"].sum()),
            "Degenerate PSI Windows": int(group["PSI Degenerate"].sum()),
        })
    return rows


def aggregate(rows, seeds, hashes):
    detail = pd.DataFrame(rows)
    detail.to_csv(RESULTS_DIR / "per_seed.csv", index=False)
    wide = detail.pivot(index="Seed", columns="Policy", values="Pooled Attack Recall Before %")
    retrains = detail.pivot(index="Seed", columns="Policy", values="Retrainings")
    times = detail.pivot(index="Seed", columns="Policy", values="Retrain Time Seconds")
    paired = pd.DataFrame({
        "Seed": wide.index.astype(int),
        "Adaptive minus Every 2 recall (points)": wide["Adaptive trigger"] - wide["Every 2 cycles"],
        "Adaptive minus Every 1 recall (points)": wide["Adaptive trigger"] - wide["Every 1 cycle"],
        "Adaptive minus Every 2 retrainings": retrains["Adaptive trigger"] - retrains["Every 2 cycles"],
        "Adaptive minus Every 1 retrainings": retrains["Adaptive trigger"] - retrains["Every 1 cycle"],
        "Adaptive minus Every 2 time (seconds)": times["Adaptive trigger"] - times["Every 2 cycles"],
    }).reset_index(drop=True)
    paired.to_csv(RESULTS_DIR / "paired_differences.csv", index=False)
    metrics = [
        "Pooled Attack Recall Before %", "Retrainings", "Retrain Time Seconds", "Drift Events"
    ]
    lines = []
    for (scenario, policy), group in detail.groupby(["Scenario", "Policy"], sort=False):
        result = {"Scenario": scenario, "Policy": policy, "Seeds": len(group)}
        for metric in metrics:
            values = group[metric].dropna()
            result[metric + " mean"] = values.mean() if len(values) else np.nan
            result[metric + " min"] = values.min() if len(values) else np.nan
            result[metric + " max"] = values.max() if len(values) else np.nan
        lines.append(result)
    summary = pd.DataFrame(lines)
    summary.to_csv(RESULTS_DIR / "summary.csv", index=False)
    frozen = detail[(detail.Scenario == "Stable") & (detail.Policy == "Frozen monitor")]
    notes = [
        "# NIDS-AI-SOC: five-seed pilot validation", "",
        "Implemented: repeated offline simulations with unchanged drift thresholds.",
        "The same seed is used for shifted and stable scenarios; seed results are paired.",
        "Each script reloads the same source files for a new partition and new Random Forest.",
        "", f"Seeds: {', '.join(map(str, seeds))}.",
        "Training: 100,000 old rows; old test: 20,000; reference: 10,000; six 10,000-row windows.",
        "Thresholds: PSI 0.10, prediction change 0.10, confidence change 0.015; "
        "at least two signals over two consecutive windows; safety 0.14 prediction "
        "and 0.02 confidence. Label sample 5% of current attacks.",
        "", "Input SHA-256 hashes (source version used):", "",
        *(f"- `{name}`: `{digest}`" for name, digest in hashes.items()),
        "", "## Observed cross-seed results", "",
        "Means and min/max in `summary.csv`; each seed in `per_seed.csv`; paired differences in `paired_differences.csv`.",
        "", "```text", summary.round(3).to_string(index=False), "```", "",
        f"Frozen stable-monitor trigger events: {int(frozen['Drift Events'].sum())} "
        f"of {len(frozen) * 6} windows across {len(frozen)} seeds.",
        f"Frozen stable-monitor windows with degenerate PSI bins: "
        f"{int(frozen['Degenerate PSI Windows'].sum())} of {len(frozen) * 6}.",
        "", "## Interpretation limits", "",
        "Paired recall differences use pooled attacks within each seed. "
        "The shifted streams contain 15,500 introduced attacks per seed, but overlapping "
        "source pools across seeds mean those flows are not independent replicates.",
        "The stable experiment preserves source/attack-subtype counts only among groups "
        "large enough for 10,000-row windows; rare groups rounded to zero are recorded "
        "in each stable log. It simulates stationary mixtures, not chronological drift.",
        "PSI can return zero when its probability bins collapse; consult the degeneracy count "
        "and other drift signals before concluding distributions are identical.",
        "The new-attack adaptation assumes instantly available correct attack labels. "
        "These experiments do not establish thresholds optimal for live traffic or "
        "detection of actual zero-day attacks.",
    ]
    (RESULTS_DIR / "README.md").write_text("\n".join(notes) + "\n", encoding="utf-8")
    return summary, paired


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, nargs="+", default=SEEDS)
    parser.add_argument("--worker", nargs=2, metavar=("SEED", "SCENARIO"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        seed = int(args.worker[0])
        scenario = args.worker[1]
        if scenario not in ("shifted", "stable"):
            parser.error("scenario must be shifted or stable")
        worker(seed, scenario, RESULTS_DIR / f"seed_{seed}")
        return
    if len(set(args.seeds)) != len(args.seeds) or not args.seeds:
        parser.error("Supply one or more distinct integer seeds")
    for script in (SHIFTED_SCRIPT, STABLE_SCRIPT):
        if not script.is_file():
            parser.error(f"Missing {script.name}; put all three scripts in ml/training")
    source_dir = PROJECT_ROOT / "ml" / "data" / "raw" / "MachineLearningCVE"
    if not source_dir.is_dir():
        parser.error(f"Missing data directory: {source_dir}; run inside the project")
    hashes = {script.name: hashlib.sha256(script.read_bytes()).hexdigest()
              for script in (SHIFTED_SCRIPT, STABLE_SCRIPT)}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Running {len(args.seeds)} paired seeds: {args.seeds}", flush=True)
    print(f"Output: {RESULTS_DIR}", flush=True)
    rows = []
    for seed in args.seeds:
        folder = RESULTS_DIR / f"seed_{seed}"
        folder.mkdir(parents=True, exist_ok=True)
        for scenario in ("shifted", "stable"):
            log_path = folder / f"{scenario}.log"
            print(f"Seed {seed}: {scenario} ...", flush=True)
            start = time.monotonic()
            with log_path.open("w", encoding="utf-8") as log:
                finished = subprocess.run(
                    [sys.executable, str(Path(__file__).resolve()), "--worker", str(seed), scenario],
                    cwd=PROJECT_ROOT, stdout=log, stderr=subprocess.STDOUT, check=False
                )
            if finished.returncode != 0:
                raise RuntimeError(f"Seed {seed}, {scenario} failed. See {log_path}")
            print(f"Seed {seed}: {scenario} done in {time.monotonic()-start:.1f}s", flush=True)
        rows.extend(one_seed_summary(seed, folder))
    summary, paired = aggregate(rows, args.seeds, hashes)
    print("\nMEAN AND RANGE ACROSS SEEDS")
    print(summary[["Scenario", "Policy", "Pooled Attack Recall Before % mean",
                   "Pooled Attack Recall Before % min", "Pooled Attack Recall Before % max",
                   "Retrainings mean", "Drift Events mean"]].round(3).to_string(index=False))
    print("\nPAIRED ADAPTIVE COMPARISONS")
    print(paired.round(3).to_string(index=False))
    print(f"\nResults and project notes saved under: {RESULTS_DIR}")


if __name__ == "__main__":
    main()
