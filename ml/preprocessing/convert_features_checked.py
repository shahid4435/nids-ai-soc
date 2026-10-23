"""Checked, exploratory Python CICFlowMeter 0.5.0 -> CICIDS2017 feature adapter.

Run at project root: python ml/preprocessing/convert_features_checked.py
Requires the existing raw cic_flows.csv, model, and training-format CSV.
Saves to a new directory; never changes the model or existing processed CSVs.
This checks schema, units and numeric validity, not full extractor equivalence.
"""

import argparse
from datetime import datetime, timezone
import hashlib
from importlib.metadata import version
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

FEATURE_MAP = [
    ("Destination Port", "dst_port"),
    ("Flow Duration", "flow_duration"),
    ("Total Fwd Packets", "tot_fwd_pkts"),
    ("Total Backward Packets", "tot_bwd_pkts"),
    ("Total Length of Fwd Packets", "totlen_fwd_pkts"),
    ("Total Length of Bwd Packets", "totlen_bwd_pkts"),
    ("Fwd Packet Length Max", "fwd_pkt_len_max"),
    ("Fwd Packet Length Min", "fwd_pkt_len_min"),
    ("Fwd Packet Length Mean", "fwd_pkt_len_mean"),
    ("Fwd Packet Length Std", "fwd_pkt_len_std"),
    ("Bwd Packet Length Max", "bwd_pkt_len_max"),
    ("Bwd Packet Length Min", "bwd_pkt_len_min"),
    ("Bwd Packet Length Mean", "bwd_pkt_len_mean"),
    ("Bwd Packet Length Std", "bwd_pkt_len_std"),
    ("Flow Bytes/s", "flow_byts_s"),
    ("Flow Packets/s", "flow_pkts_s"),
    ("Flow IAT Mean", "flow_iat_mean"),
    ("Flow IAT Std", "flow_iat_std"),
    ("Flow IAT Max", "flow_iat_max"),
    ("Flow IAT Min", "flow_iat_min"),
    ("Fwd IAT Total", "fwd_iat_tot"),
    ("Fwd IAT Mean", "fwd_iat_mean"),
    ("Fwd IAT Std", "fwd_iat_std"),
    ("Fwd IAT Max", "fwd_iat_max"),
    ("Fwd IAT Min", "fwd_iat_min"),
    ("Bwd IAT Total", "bwd_iat_tot"),
    ("Bwd IAT Mean", "bwd_iat_mean"),
    ("Bwd IAT Std", "bwd_iat_std"),
    ("Bwd IAT Max", "bwd_iat_max"),
    ("Bwd IAT Min", "bwd_iat_min"),
    ("Fwd PSH Flags", "fwd_psh_flags"),
    ("Bwd PSH Flags", "bwd_psh_flags"),
    ("Fwd URG Flags", "fwd_urg_flags"),
    ("Bwd URG Flags", "bwd_urg_flags"),
    ("Fwd Header Length", "fwd_header_len"),
    ("Bwd Header Length", "bwd_header_len"),
    ("Fwd Packets/s", "fwd_pkts_s"),
    ("Bwd Packets/s", "bwd_pkts_s"),
    ("Min Packet Length", "pkt_len_min"),
    ("Max Packet Length", "pkt_len_max"),
    ("Packet Length Mean", "pkt_len_mean"),
    ("Packet Length Std", "pkt_len_std"),
    ("Packet Length Variance", "pkt_len_var"),
    ("FIN Flag Count", "fin_flag_cnt"),
    ("SYN Flag Count", "syn_flag_cnt"),
    ("RST Flag Count", "rst_flag_cnt"),
    ("PSH Flag Count", "psh_flag_cnt"),
    ("ACK Flag Count", "ack_flag_cnt"),
    ("URG Flag Count", "urg_flag_cnt"),
    ("CWE Flag Count", "cwr_flag_count"),
    ("ECE Flag Count", "ece_flag_cnt"),
    ("Down/Up Ratio", "down_up_ratio"),
    ("Average Packet Size", "pkt_size_avg"),
    ("Avg Fwd Segment Size", "fwd_seg_size_avg"),
    ("Avg Bwd Segment Size", "bwd_seg_size_avg"),
    ("Fwd Header Length.1", "fwd_header_len"),
    ("Fwd Avg Bytes/Bulk", "fwd_byts_b_avg"),
    ("Fwd Avg Packets/Bulk", "fwd_pkts_b_avg"),
    ("Fwd Avg Bulk Rate", "fwd_blk_rate_avg"),
    ("Bwd Avg Bytes/Bulk", "bwd_byts_b_avg"),
    ("Bwd Avg Packets/Bulk", "bwd_pkts_b_avg"),
    ("Bwd Avg Bulk Rate", "bwd_blk_rate_avg"),
    ("Subflow Fwd Packets", "subflow_fwd_pkts"),
    ("Subflow Fwd Bytes", "subflow_fwd_byts"),
    ("Subflow Bwd Packets", "subflow_bwd_pkts"),
    ("Subflow Bwd Bytes", "subflow_bwd_byts"),
    ("Init_Win_bytes_forward", "init_fwd_win_byts"),
    ("Init_Win_bytes_backward", "init_bwd_win_byts"),
    ("act_data_pkt_fwd", "fwd_act_data_pkts"),
    ("min_seg_size_forward", "fwd_seg_size_min"),
    ("Active Mean", "active_mean"),
    ("Active Std", "active_std"),
    ("Active Max", "active_max"),
    ("Active Min", "active_min"),
    ("Idle Mean", "idle_mean"),
    ("Idle Std", "idle_std"),
    ("Idle Max", "idle_max"),
    ("Idle Min", "idle_min"),
]

TIME_SOURCES = {
    "flow_duration",
    "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min",
    "fwd_iat_tot", "fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min",
    "bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min",
    "active_mean", "active_std", "active_max", "active_min",
    "idle_mean", "idle_std", "idle_max", "idle_min",
}
NOTES = [
    "Input assumed to be raw output from the inspected Python CICFlowMeter 0.5.0, not previously converted data.",
    "Duration/IAT and timestamp-based active/idle differences are converted from seconds to microseconds.",
    "Rates remain per second. Fwd Header Length.1 copies fwd_header_len after checking training columns agree.",
    "Python extractor cwr_flag_count copies fwd_urg_flags, not an independently counted CWR flag.",
    "Python extractor subflow fields copy whole-flow totals; Java extractor equivalence is unverified.",
    "Packet lengths, direction, flags, flow boundaries and active/idle collection still require parity tests.",
    "Installed version alone does not prove which extractor generated an existing input CSV.",
    "Successful conversion does not establish live accuracy or identify confirmed attacks.",
]


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_model(model):
    if not hasattr(model, "feature_names_in_"):
        raise ValueError("Model lacks saved feature names; inspect its training order before conversion")
    required = list(model.feature_names_in_)
    mapped = dict(FEATURE_MAP)
    if len(required) != 78 or len(set(required)) != 78 or set(required) != set(mapped):
        raise ValueError("Model feature names differ from the expected 78-feature schema")
    if model.n_features_in_ != 78:
        raise ValueError("Model feature count differs from 78")
    return required


def check_training_duplicate(path, required):
    header = pd.read_csv(path, nrows=0)
    original = {str(c).strip(): c for c in header.columns}
    actual = [str(c).strip() for c in header.columns if str(c).strip() != "Label"]
    if actual != required:
        raise ValueError("Training CSV feature order differs from saved model")
    columns = [original["Fwd Header Length"], original["Fwd Header Length.1"]]
    checked = different = 0
    for chunk in pd.read_csv(path, usecols=columns, chunksize=100000):
        # Reproduce the user-supplied train_model.py cleaning for this comparison.
        left = pd.to_numeric(chunk[columns[0]], errors="coerce").fillna(0).to_numpy()
        right = pd.to_numeric(chunk[columns[1]], errors="coerce").fillna(0).to_numpy()
        checked += len(chunk)
        different += int(np.count_nonzero(left != right))
    if not checked or different:
        raise ValueError(f"Cannot treat Fwd Header Length.1 as duplicate: {different} differences in {checked} rows")
    return checked


def convert(raw, required):
    raw = raw.copy()
    raw.columns = raw.columns.str.strip()
    if raw.columns.duplicated().any():
        raise ValueError("Duplicate source column names")
    if raw.empty:
        raise ValueError("Flow CSV contains no rows")
    missing = sorted({src for _, src in FEATURE_MAP} - set(raw.columns))
    if missing:
        raise ValueError(f"Missing required raw features (not filled with zeros): {missing}")
    mapping = dict(FEATURE_MAP)
    converted = {}
    for name in required:
        source = mapping[name]
        values = pd.to_numeric(raw[source], errors="coerce").astype(float)
        converted[name] = values * 1_000_000 if source in TIME_SOURCES else values
    features = pd.DataFrame(converted, index=raw.index)
    values = features.to_numpy()
    # Random Forest prediction uses float32 internally, so reject overflow too.
    invalid = ~np.isfinite(values) | (np.abs(values) > np.finfo(np.float32).max)
    valid = ~invalid.any(axis=1)
    rejected = pd.DataFrame({
        "source_row": np.flatnonzero(~valid) + 1,
        "invalid_features": ["; ".join(np.asarray(required)[row]) for row in invalid[~valid]],
    })
    meta_names = [c for c in ("timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol") if c in raw]
    metadata = raw.loc[valid, meta_names].copy()
    metadata.insert(0, "source_row", np.flatnonzero(valid) + 1)
    metadata.insert(0, "feature_row", np.arange(1, int(valid.sum()) + 1))
    return features.loc[valid, required], metadata, rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("ml/data/processed/cic_flows.csv"))
    parser.add_argument("--model", type=Path, default=Path("ml/training/random_forest_model.pkl"))
    parser.add_argument("--training-csv", type=Path, default=Path("ml/data/processed/network_traffic.csv"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    installed = version("cicflowmeter")
    if installed != "0.5.0":
        parser.error(f"Inspected extractor is 0.5.0; found {installed}. Review its units before using this adapter")
    for path in (args.input, args.model, args.training_csv):
        if not path.is_file():
            parser.error(f"Missing {path}")
    model = joblib.load(args.model)
    required = validate_model(model)
    checked_rows = check_training_duplicate(args.training_csv, required)
    raw = pd.read_csv(args.input, low_memory=False)
    features, metadata, rejected = convert(raw, required)
    tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    output = args.output or Path("ml/results/feature_conversion") / tag
    output.mkdir(parents=True, exist_ok=False)
    features.to_csv(output / "model_features.csv", index=False)
    metadata.to_csv(output / "flow_metadata.csv", index=False)
    rejected.to_csv(output / "rejected_rows.csv", index=False)
    scales = {name: (1_000_000 if source in TIME_SOURCES else 1) for name, source in FEATURE_MAP}
    report = {
        "status": "exploratory_conversion" if len(features) else "no_valid_rows",
        "input": str(args.input.resolve()), "input_sha256": sha256(args.input),
        "model": str(args.model.resolve()), "model_sha256": sha256(args.model),
        "installed_cicflowmeter": installed, "source_extractor_provenance": "not independently verified",
        "training_duplicate_rows_checked": checked_rows,
        "input_rows": len(raw), "valid_rows": len(features), "rejected_rows": len(rejected),
        "feature_count": len(required), "feature_order": required,
        "source_mapping": dict(FEATURE_MAP), "multipliers": scales, "limitations": NOTES,
    }
    (output / "conversion_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("CHECKED FEATURE CONVERSION")
    print(f"Raw flows: {len(raw)} | Valid: {len(features)} | Rejected: {len(rejected)}")
    print(f"Model features: {len(required)} in the saved model's order")
    print(f"Training duplicate header verified across {checked_rows:,} rows")
    print(f"Time features scaled to microseconds: {len(TIME_SOURCES)}; rates unchanged")
    print("Missing columns are errors; invalid rows are listed in rejected_rows.csv")
    print("Saved:", output.resolve())
    print("Extractor differences remain: this is a conversion check, not validated attack detection.")
    if len(rejected):
        print(rejected.head(5).to_string(index=False))
    if not len(features):
        raise SystemExit("No usable flows. Inspect rejected_rows.csv; no prediction should be attempted")


if __name__ == "__main__":
    main()
