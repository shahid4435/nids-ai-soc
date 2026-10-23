"""Verify repeated native extraction and persist conservative UNSW GT searches.

This command cannot assign a binary label or authorise training. It deliberately
reports what the local metadata cannot prove, including benign-flow coverage.
"""

import argparse
from collections import Counter
import csv
import json
import math
from pathlib import Path

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.unsw_labels import AnnotationIndex


def _manifest(directory, capture_sha):
    directory = Path(directory)
    manifest = json.loads((directory / "manifest.json").read_bytes())
    if (manifest["schema_version"] != native.SCHEMA
            or manifest["extractor_version"] != native.VERSION
            or manifest["extractor_source_sha256"] != file_sha256(native.__file__)
            or manifest["capture_sha256"] != capture_sha
            or manifest["capture_id"] != "capture:sha256:" + capture_sha
            or manifest["feature_order"] != list(native.FEATURES)
            or manifest["feature_semantics"] != native.FEATURES
            or manifest["segmentation"] != dict(idle_ns=native.IDLE_NS, active_ns=native.ACTIVE_NS,
                direction="first_observed", closure="timeouts/eof; FIN/RST retained as flags, not session proof")):
        raise ValueError("Native manifest source/schema/capture mismatch")
    if set(manifest["files"]) != {"flows.jsonl", "features.csv"}:
        raise ValueError("Native manifest file inventory mismatch")
    for name, sha in manifest["files"].items():
        if file_sha256(directory / name) != sha:
            raise ValueError("Native output integrity mismatch")
    return manifest


def _check_flow(flow, manifest):
    original = {key: value for key, value in flow.items() if key != "flow_id"}
    if flow["flow_id"] != "flow:" + digest(original):
        raise ValueError("Flow identity mismatch")
    if (flow["capture_id"] != manifest["capture_id"]
            or flow["schema_version"] != native.SCHEMA
            or flow["extractor_version"] != native.VERSION):
        raise ValueError("Flow source/schema mismatch")
    start, end = flow["start_epoch_ns"], flow["end_epoch_ns"]
    if (any(type(t) is not int for t in (start, end)) or start < 0 or end < start
            or flow["start_utc"] != native.utc_ns(start) or flow["end_utc"] != native.utc_ns(end)):
        raise ValueError("Flow timestamp semantics mismatch")
    if type(flow["protocol"]) is not int or flow["protocol"] not in (6, 17):
        raise ValueError("Flow transport protocol mismatch")
    features = flow["features"]
    if (set(features) != set(native.FEATURES)
            or any(type(value) not in (int, float) or not math.isfinite(value) or value < 0
                   for value in features.values())):
        raise ValueError("Invalid native numeric feature schema/values")
    if features["duration_seconds"] != (end - start) / 1_000_000_000:
        raise ValueError("Flow duration mismatch")
    if any(type(features[name]) is not int for name in native.FEATURES if name != "duration_seconds"):
        raise ValueError("Packet counters/bytes/flag masks must be integers")
    if any(features[direction + "_tcp_flag_or"] > 255 for direction in ("fwd", "bwd")):
        raise ValueError("Invalid TCP flag mask")
    ranges = flow["packet_ranges"]
    previous, packet_count = 0, 0
    if not ranges:
        raise ValueError("Missing packet lineage")
    for span in ranges:
        if (len(span) != 2 or any(type(n) is not int for n in span)
                or not previous < span[0] <= span[1] <= manifest["packets_read"]):
            raise ValueError("Invalid packet lineage ranges")
        packet_count += span[1] - span[0] + 1
        previous = span[1]
    if packet_count != features["fwd_packets"] + features["bwd_packets"]:
        raise ValueError("Packet lineage/count mismatch")
    return packet_count


def validate_runs(pcap, gt_path, first_run_dir, repeat_run_dir, output_dir):
    capture_sha = file_sha256(pcap)
    first_run_dir, repeat_run_dir = Path(first_run_dir), Path(repeat_run_dir)
    first = _manifest(first_run_dir, capture_sha)
    repeat = _manifest(repeat_run_dir, capture_sha)
    if (first != repeat
            or (first_run_dir / "manifest.json").read_bytes() != (repeat_run_dir / "manifest.json").read_bytes()):
        raise ValueError("Repeated extraction outputs are not identical")
    annotations = AnnotationIndex(gt_path)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    counts, categories, protocols = Counter(), Counter(), Counter()
    seen_flows, gt_refs = set(), set()
    # Bytearray enforces one and only one native flow owner for each original
    # accepted packet ordinal, without retaining full captures in memory.
    ownership = bytearray(first["packets_read"] + 1)
    flows = accepted_packets = fully_contained_candidates = 0
    examples = {}
    with ((first_run_dir / "flows.jsonl").open("rb") as source,
          (first_run_dir / "features.csv").open(newline="") as table,
          (output / "label_links.jsonl").open("wb") as links):
        feature_rows = csv.reader(table)
        if next(feature_rows, None) != ["flow_id", *native.FEATURES]:
            raise ValueError("Native feature CSV schema/order mismatch")
        for line in source:
            flow = json.loads(line)
            accepted_packets += _check_flow(flow, first)
            expected = [flow["flow_id"], *(str(flow["features"][name]) for name in native.FEATURES)]
            if next(feature_rows, None) != expected:
                raise ValueError("Native feature CSV and flow records differ")
            if flow["flow_id"] in seen_flows:
                raise ValueError("Duplicate flow identity")
            seen_flows.add(flow["flow_id"])
            for start, end in flow["packet_ranges"]:
                if any(ownership[start:end + 1]):
                    raise ValueError("Packet assigned to multiple flows")
                ownership[start:end + 1] = b"\x01" * (end - start + 1)
            result = annotations.assess(flow)
            assert result["binary_label"] is None and not result["accepted_label"]
            links.write(encode(result) + b"\n")
            counts[result["status"]] += 1
            protocols[str(flow["protocol"])] += 1
            if result["status"] not in examples:
                examples[result["status"]] = dict(flow=flow, label_search=result)
            for candidate in result["candidates"]:
                gt_refs.add(candidate["annotation_reference"])
                categories[candidate["attack_category_raw"].strip()] += 1
                fully_contained_candidates += candidate["full_flow_contained"]
            flows += 1
        if next(feature_rows, None) is not None:
            raise ValueError("Extra native feature CSV rows")
    if (flows != first["flow_count"] or accepted_packets != first["packets_accepted"]
            or first["packets_read"] != accepted_packets + sum(first["excluded_packets"].values())):
        raise ValueError("Extraction packet/flow accounting mismatch")
    if file_sha256(pcap) != capture_sha or file_sha256(gt_path) != annotations.sha256:
        raise ValueError("Capture or GT changed during validation")
    report = dict(
        schema_version="nids-unsw-native-validation-v1", capture_id=first["capture_id"],
        capture_sha256=capture_sha, native_extraction=first,
        repeated_outputs_identical=True, status_counts={name: counts[name] for name in
            ("unmatched", "candidate", "ambiguous", "conflicting")},
        protocol_flow_counts=dict(sorted(protocols.items())), gt_summary=annotations.summary(),
        candidate_annotation_references=len(gt_refs),
        candidate_category_occurrences=dict(sorted(categories.items())),
        full_flow_containment_candidate_occurrences=fully_contained_candidates,
        accepted_labels=0, benign_coverage="unresolved", training_ready=False,
        linkage_status="reproducible_diagnostic_search_only; authoritative_flow_membership_unresolved",
        source_group_policy="one capture group; never split its flows across fit/validation/test",
        packet_lineage="all accepted packet ordinals have exactly one flow; exclusions counted",
        evidence_chain="label_links.flow_id -> flows.jsonl.packet_ranges -> capture SHA-256 + original packet ordinals",
        historical_pcap_ml_status="pcap_unvalidated", model_training=False,
        examples=examples, files={"label_links.jsonl": file_sha256(output / "label_links.jsonl")},
        source_sha256={"deterministic_flows.py": file_sha256(native.__file__),
                       "validate_unsw_capture.py": file_sha256(__file__),
                       "unsw_labels.py": file_sha256(Path(__file__).with_name("unsw_labels.py"))},
    )
    (output / "validation.json").write_bytes(encode(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--ground-truth", type=Path, required=True)
    parser.add_argument("--first-run", type=Path, required=True)
    parser.add_argument("--repeat-run", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = validate_runs(args.pcap, args.ground_truth, args.first_run, args.repeat_run, args.output)
    print(json.dumps({name: result[name] for name in ("status_counts", "accepted_labels", "benign_coverage",
                                                     "training_ready", "repeated_outputs_identical")}, indent=2))


if __name__ == "__main__":
    main()
