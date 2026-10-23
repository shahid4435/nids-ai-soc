"""Bounded 78-feature audit; never trains, scores PCAPs, or edits old results.

Run at project root: python -m ml.preprocessing.audit_historical_compatibility
    --output /tmp/nids-compatibility-audit
The output directory must not exist. Unknown historical formulas remain unknown.
"""

import argparse
import ast
from collections import Counter
import inspect
from importlib.metadata import version
import json
from pathlib import Path
import tempfile

import numpy as np
import pandas as pd
from scapy.all import Ether, IP, TCP, UDP, Raw, PcapReader
from cicflowmeter.flow import Flow
from cicflowmeter.flow_session import FlowSession
from cicflowmeter.features.context import PacketDirection as Direction

from ml.inference.predict import InferenceEngine, sha256, ROOT
from ml.preprocessing import convert_features_checked as adapter


REFERENCE = ROOT / "ml/results/reference_core_comparison/20260923T193347_289814Z/summary.json"


def packet(timestamp, flags="", payload=4, direction=Direction.FORWARD, options=()):
    forward = direction == Direction.FORWARD
    src, dst = ("192.0.2.1", "192.0.2.2") if forward else ("192.0.2.2", "192.0.2.1")
    frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst)
    frame /= TCP(sport=40000 if forward else 21, dport=21 if forward else 40000,
                 flags=flags, options=list(options)) / Raw(b"x" * payload)
    frame = Ether(bytes(frame))
    frame.time = timestamp
    return frame


def flow_data(packets):
    flow = Flow(packets[0][0], packets[0][1])
    for p, direction in packets[1:]:
        flow.add_packet(p, direction)
    return flow.get_data()


def diagnostic_checks():
    """Counterexamples against packet facts, independent of unknown training code."""
    fwd, bwd = Direction.FORWARD, Direction.REVERSE
    a = flow_data([(packet(0, "C"), fwd), (packet(2), fwd)])
    b = flow_data([(packet(0), fwd), (packet(2), fwd)])
    two = flow_data([(packet(0, payload=4), fwd), (packet(2, payload=6), fwd)])
    bidirectional = flow_data([(packet(0), fwd), (packet(1, direction=bwd), bwd),
                              (packet(2, payload=6), fwd)])
    options = flow_data([(packet(0, options=[("Timestamp", (1, 0))]), fwd),
                         (packet(1, options=[("Timestamp", (2, 0))]), fwd)])
    idle = flow_data([(packet(t), fwd) for t in (0, 1, 17, 18)])
    with tempfile.TemporaryDirectory(prefix="nids-session-probe-") as directory:
        session = FlowSession(output_mode="csv", output=str(Path(directory) / "probe.csv"))
        session.process(packet(1))
        observed = list(session.get_flows())[0].get_data()
        session.flush_flows()
    values = [
        ("cwr_information_loss", a == b, False,
         "Distinct true CWR counts (1 versus 0) produce identical complete exported dictionaries; no CSV-only adapter can recover CWR."),
        ("session_first_packet_count", observed["tot_fwd_pkts"], 1,
         "Flow constructor retains the first packet and FlowSession.process adds it again."),
        ("two_packet_iat_total_seconds", two["fwd_iat_tot"], 2,
         "get_statistics returns zeros for a single IAT; scaling cannot recover discarded directional intervals generally."),
        ("whole_frame_bytes", two["totlen_fwd_pkts"], 10,
         "118 captured Ethernet/IP/TCP bytes versus 10 TCP payload bytes; reference core uses payload bytes."),
        ("population_length_std", two["fwd_pkt_len_std"], float(np.sqrt(2)),
         "Population std=1 versus reference sample std=sqrt(2); ddof conversion requires the same packet population."),
        ("tcp_option_header_bytes", options["fwd_header_len"], 64,
         "Exporter sums IPv4 header bytes (40); reference fixture sums TCP headers with options (64)."),
        ("idle_gap_seconds", idle["idle_max"], 16,
         "latest_timestamp is updated before update_subflow, so positive ordered gaps do not reach active/idle tracking."),
        ("bidirectional_forward_packets", bidirectional["tot_fwd_pkts"], 2,
         "Direct Flow API counts explicit directions; session duplication is a separate failure."),
        ("bidirectional_backward_packets", bidirectional["tot_bwd_pkts"], 1,
         "Direct Flow API counts explicit directions; this is local behaviour, not historical segmentation parity."),
        ("duration_seconds", two["flow_duration"], 2,
         "Seconds are transformable to microseconds for a fixed packet set."),
        ("packet_rate_per_second", two["flow_pkts_s"], 1,
         "Rate is per second; it must not be scaled like durations."),
    ]
    return [dict(check=name, observed=observed, packet_or_reference_expectation=expected,
                 matches=bool(observed == expected), reason=reason)
            for name, observed, expected, reason in values]


def formulas():
    """Record the installed export expressions, including aliases, for all fields."""
    result = {}
    tree = ast.parse(inspect.getsource(Flow))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if any(isinstance(t, ast.Name) and t.id == "data" for t in node.targets) and isinstance(node.value, ast.Dict):
            result.update({k.value: ast.unparse(v) for k, v in zip(node.value.keys, node.value.values)})
        for target in node.targets:
            if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                    and target.value.id == "data" and isinstance(target.slice, ast.Constant)):
                result[target.slice.value] = ast.unparse(node.value)
    return result


def feature_assessment(name, source):
    if name == "Destination Port":
        return "equivalent_local_only", "Destination port is retained; flow orientation and historical session boundaries remain unverified."
    if name == "Fwd Header Length.1":
        return "transformable_alias_only", "Duplicate alias is checked against all processed training rows; underlying header semantics still mismatch."
    if source == "flow_duration":
        return "transformable_units_only", "Seconds to microseconds already implemented; historical flow boundaries/termination remain unknown."
    if source == "cwr_flag_count":
        return "incompatible_information_loss", "Actual CWR is not exported; forward URG is copied instead. Identical CSVs can require different true CWR values."
    if source.startswith(("active_", "idle_")):
        return "incompatible", "Unit scaling exists, but ordered positive gaps do not update active/idle tracking; historical timeout/finalization rules unknown."
    if "iat" in source:
        return "incompatible", "Single-IAT lists are reduced to zero; std uses population variance; ordered-gap/reference edge conventions unverified. Scaling alone is insufficient."
    if source.startswith("subflow_"):
        return "incompatible", "Whole-flow totals are copied without actual subflow normalization; pinned reference differs; historical subflow rules unavailable."
    if source in ("fwd_header_len", "bwd_header_len", "fwd_seg_size_min"):
        return "incompatible", "IPv4 header lengths are used instead of reference TCP-header lengths; exported summaries cannot recover TCP option lengths."
    if source in ("init_fwd_win_byts", "init_bwd_win_byts"):
        return "unresolved", "Zero doubles as an unset sentinel, allowing a later nonzero window to replace an initial zero; absent-direction/reference sentinels unknown."
    if source in ("fwd_byts_b_avg", "fwd_pkts_b_avg", "bwd_byts_b_avg", "bwd_pkts_b_avg", "fwd_blk_rate_avg", "bwd_blk_rate_avg"):
        return "unresolved", "Bulk state depends on packet update order, direction and thresholds; complete historical formulas and boundary fixtures unavailable."
    if source in ("tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s", "down_up_ratio", "fwd_act_data_pkts"):
        return "incompatible", "Direct counts/rates are locally interpretable, but current session path duplicates first packets, affecting counts, ratios and payload/rate statistics; historical boundaries unknown."
    if "flag" in source:
        return "incompatible", "Per-direction flag occurrences are counted, but session duplication can double the opening flag; historical flag and direction conventions unverified."
    if ("pkt_len" in source or source.startswith("totlen_")
            or source in ("pkt_size_avg", "fwd_seg_size_avg", "bwd_seg_size_avg", "flow_byts_s")):
        return "incompatible", "Whole captured frame lengths replace reference payload lengths; packet duplication and population std/variance also differ. Variable headers prevent a constant CSV subtraction."
    raise ValueError(f"Unreviewed feature: {name} <- {source}")


def real_capture(pcap, required):
    # Same IPv4/TCP-or-UDP selection and FlowSession as create_sniffer, but
    # replay synchronously without Scapy's external BPF-filter subprocess or
    # wall-clock GC. Historical comparison scripts also disable wall-clock GC.
    packet_count = 0
    with tempfile.TemporaryDirectory(prefix="nids-compatibility-pcap-") as directory:
        output = Path(directory) / "flows.csv"
        session = FlowSession(output_mode="csv", output=str(output))
        with PcapReader(str(pcap)) as packets:
            for p in packets:
                if IP in p and (TCP in p or UDP in p):
                    packet_count += 1
                    session.process(p)
        session.flush_flows()
        raw = pd.read_csv(output)
    features, _, rejected = adapter.convert(raw, required)
    return dict(path=str(pcap.relative_to(ROOT)), sha256=sha256(pcap),
                eligible_packets=packet_count, extracted_flows=len(raw),
                exported_packet_total=int((raw.tot_fwd_pkts + raw.tot_bwd_pkts).sum()),
                valid_rows=len(features), rejected_rows=len(rejected),
                feature_count=len(features.columns), exact_feature_order=list(features.columns) == required,
                all_values_finite=bool(np.isfinite(features.to_numpy()).all()))


def build_report():
    if version("cicflowmeter") != "0.5.0":
        raise ValueError("Review diagnostics for this extractor version")
    engine = InferenceEngine()
    required = engine.contract["feature_names"]
    if required != [name for name, _ in adapter.FEATURE_MAP]:
        raise ValueError("Adapter map order differs from the pinned 78-feature schema")
    definitions = formulas()
    reference = json.loads(REFERENCE.read_text())
    rows = []
    for name, source in adapter.FEATURE_MAP:
        status, reason = feature_assessment(name, source)
        comparisons = [r for r in reference["comparisons"] if r["feature"] == name]
        rows.append(dict(feature=name, source=source, python_export_formula=definitions[source],
                         multiplier=1_000_000 if source in adapter.TIME_SOURCES else 1,
                         expected_unit=engine.contract["feature_units"][name], assessment=status,
                         reason=reason, historical_semantics="not_certified",
                         reference_comparisons=len(comparisons),
                         reference_mismatches=sum(not r["matches"] for r in comparisons)))
    source_files = [Path(__file__), Path(adapter.__file__),
                    ROOT / "ml/inference/historical_rf_contract.json", REFERENCE]
    import cicflowmeter
    source_files += sorted(Path(cicflowmeter.__file__).parent.rglob("*.py"))
    return dict(audit_version="historical-pcap-compatibility-v1", decision="BLOCKED",
                model_sha256=engine.contract["model_sha256"], extractor_version=version("cicflowmeter"),
                conclusion="Current unmodified exporter plus adapter cannot recover reference semantics from CSV. Historical extractor identity is missing; no claim that all future packet-based implementations are impossible.",
                feature_count=len(rows), assessments=dict(Counter(r["assessment"] for r in rows)),
                historical_compatible_features_certified=0,
                existing_time_unit_conversions=len(adapter.TIME_SOURCES), new_corrections_applied=0,
                duplicate_header_training_rows_checked=adapter.check_training_duplicate(
                    ROOT / engine.contract["source_path"], required),
                diagnostics=diagnostic_checks(), features=rows,
                real_capture=real_capture(ROOT / "data/pcap/bruteforce.pcap", required),
                saved_reference=dict(path=str(REFERENCE.relative_to(ROOT)), sha256=sha256(REFERENCE),
                                     matches=reference["matching"], comparisons=reference["total"],
                                     revision=reference["reference_revision"], rerun=False,
                                     limitation="13 features over six fixtures; not established as historical generator"),
                source_sha256={str(p.relative_to(ROOT)): sha256(p) for p in source_files},
                labelled_data_decision="No suitable independently labelled PCAP-derived training set; benchmark CSV labels cannot be transferred to unrelated local captures.",
                required_next_step="Recover historical generator/configuration and paired PCAP/78-feature reference fixtures, or obtain independently labelled benign/attack captures with flow/session label provenance, pin a shared tested extractor, and train a separate integration RF with isolated validation/test data.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output must not exist; preserve previous reports")
    report = build_report()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    lines = ["# Historical RF / PCAP compatibility audit", "", "**Decision: BLOCKED.**", "",
             report["conclusion"], "", "No extractor, adapter, model or research result was changed.", "",
             "All 78 features are structurally mapped; zero are certified against the unknown historical generator.",
             "23 existing time scalings and the checked duplicate-header alias are structural conversions, not full semantic repairs.",
             "", "## Packet counterexamples", "", "| Check | Observed | Expected | Matches |", "| --- | --- | --- | --- |"]
    lines += [f"| {c['check']} | {c['observed']} | {c['packet_or_reference_expectation']} | {c['matches']} |" for c in report["diagnostics"]]
    lines += ["", "## Real capture", "", "```json", json.dumps(report["real_capture"], indent=2), "```", "",
              "## Feature-by-feature review", "", "Every row remains uncertified for historical training semantics.", "",
              "| Feature | Assessment | Reason |", "| --- | --- | --- |"]
    lines += [f"| {r['feature']} | {r['assessment']} | {r['reason']} |" for r in report["features"]]
    lines += ["", "## Data and resolution", "", report["labelled_data_decision"], "", report["required_next_step"], "",
              "Saved Java evidence: 54/78 comparisons match, over 13 features and six fixtures. It was not rerun; its generator is not certified as the training generator.",
              "", "Do not relabel converted features as native benchmark inputs or infer attack labels from names/rule hits."]
    (args.output / "report.md").write_text("\n".join(lines) + "\n")
    print(json.dumps({k: report[k] for k in ("decision", "feature_count", "assessments", "real_capture")}, indent=2))


if __name__ == "__main__":
    main()
