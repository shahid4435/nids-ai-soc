"""Read-only headerless UNSW CSV inventory and native-flow candidate comparison.

Source Label values are preserved as annotations, NEVER assigned to native flows.
Tuple/time search is not proof of publisher row-to-packet membership.
"""

import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal, InvalidOperation
import ipaddress
import json
from pathlib import Path

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing.validate_unsw_capture import _manifest, _check_flow


def _port(raw):
    value = raw.strip()
    if value.isdecimal():
        number = int(value)
    elif value.lower().startswith("0x"):
        number = int(value, 16)
    else:
        raise ValueError("Unsupported transport port representation")
    if not 0 <= number <= 65535:
        raise ValueError("Transport port out of range")
    return number


def audit_csvs(csv_paths, feature_dictionary_path, extraction_dir, output_dir, *, pcap=None):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    dictionary = Path(feature_dictionary_path)
    dictionary_sha = file_sha256(dictionary)
    with dictionary.open(encoding="cp1252", newline="") as source:
        definitions = list(csv.DictReader(source))
    names = [row["Name"] for row in definitions]
    if (len(names) != 49 or len(set(names)) != 49
            or [row["No."] for row in definitions] != [str(n) for n in range(1, 50)]):
        raise ValueError("Expected ordered 49-field UNSW dictionary")
    extraction = Path(extraction_dir)
    manifest = json.loads((extraction / "manifest.json").read_bytes())
    capture_sha = file_sha256(pcap) if pcap is not None else manifest["capture_sha256"]
    manifest = _manifest(extraction, capture_sha)
    flows, lookup = {}, defaultdict(list)
    with (extraction / "flows.jsonl").open("rb") as source:
        for line in source:
            flow = json.loads(line)
            _check_flow(flow, manifest)
            key = (flow["source"]["ip"], flow["source"]["port"], flow["destination"]["ip"],
                   flow["destination"]["port"], flow["protocol"])
            reverse = (key[2], key[3], key[0], key[1], key[4])
            if flow["flow_id"] in flows:
                raise ValueError("Duplicate native flow ID")
            compact = {name: flow[name] for name in ("flow_id", "start_epoch_ns", "end_epoch_ns", "features")}
            compact["candidates"] = []
            flows[flow["flow_id"]] = compact
            lookup[key].append((compact, "forward"))
            if reverse != key:
                lookup[reverse].append((compact, "reverse"))
    if len(flows) != manifest["flow_count"]:
        raise ValueError("Native flow count mismatch")
    inventories, seen_csv_hashes = [], set()
    for path in map(Path, csv_paths):
        sha = file_sha256(path)
        if sha in seen_csv_hashes:
            raise ValueError("Repeated byte-identical CSV input")
        seen_csv_hashes.add(sha)
        labels, categories, protocols, missing, issues, time_bounds = Counter(), Counter(), Counter(), Counter(), Counter(), []
        total = 0
        candidate_source_rows = 0
        with path.open(encoding="utf-8-sig", newline="") as source:
            for total, values in enumerate(csv.reader(source, strict=True), 1):
                if len(values) != 49 or values == names:
                    raise ValueError(f"Expected headerless 49-column record: {path.name} data-row {total}")
                row = dict(zip(names, values))
                labels[row["Label"]] += 1
                categories[row["attack_cat"]] += 1
                protocols[row["proto"]] += 1
                missing.update(name for name, value in row.items() if not value.strip())
                if row["Label"] not in ("0", "1"):
                    issues["unsupported_source_label"] += 1
                if row["Label"] == "1" and not row["attack_cat"].strip():
                    issues["attack_label_without_category"] += 1
                if row["Label"] == "0" and row["attack_cat"].strip():
                    issues["normal_label_with_nonblank_category"] += 1
                try:
                    start, end = int(row["Stime"]), int(row["Ltime"])
                    if str(start) != row["Stime"] or str(end) != row["Ltime"] or end < start:
                        raise ValueError("Invalid integer interval")
                except ValueError:
                    issues["invalid_or_reversed_interval"] += 1
                    continue
                time_bounds.append((start, end))
                try:
                    # Diagnostic only. Never use dur to reconstruct finer timestamps.
                    duration = Decimal(row["dur"])
                    if not duration.is_finite():
                        raise InvalidOperation
                    if abs(duration - (end - start)) > 1:
                        issues["duration_vs_integer_span_diff_gt_1_if_seconds"] += 1
                except InvalidOperation:
                    issues["invalid_duration_text"] += 1
                protocol = {"tcp": 6, "udp": 17}.get(row["proto"])
                if protocol is None:
                    issues["outside_native_tcp_udp_protocol_scope"] += 1
                    continue
                try:
                    key = (str(ipaddress.IPv4Address(row["srcip"])), _port(row["sport"]),
                           str(ipaddress.IPv4Address(row["dstip"])), _port(row["dsport"]), protocol)
                except ValueError:
                    issues["invalid_native_scope_endpoint_or_port"] += 1
                    continue
                matched = False
                for flow, direction in lookup.get(key, ()):
                    if flow["end_epoch_ns"] < start * 1_000_000_000 or flow["start_epoch_ns"] >= (end + 1) * 1_000_000_000:
                        continue
                    try:
                        source_counts = (int(row["Spkts"]), int(row["Dpkts"]))
                        expected_counts = (flow["features"]["fwd_packets"], flow["features"]["bwd_packets"])
                        if direction == "reverse":
                            expected_counts = expected_counts[::-1]
                        counts_equal = source_counts == expected_counts
                    except ValueError:
                        counts_equal = None
                    candidate = dict(
                        source_reference=f"csv:sha256:{sha}#data-row={total}", source_file=path.name,
                        source_label=row["Label"], attack_category_raw=row["attack_cat"], direction=direction,
                        exact_time_bounds=(flow["start_epoch_ns"] == start * 1_000_000_000
                                           and flow["end_epoch_ns"] == end * 1_000_000_000),
                        floor_time_bounds_equal=(flow["start_epoch_ns"] // 1_000_000_000 == start
                                                 and flow["end_epoch_ns"] // 1_000_000_000 == end),
                        directional_packet_counts_equal=counts_equal,
                        source_record={name: row[name] for name in
                            ("srcip", "sport", "dstip", "dsport", "proto", "Stime", "Ltime", "Spkts", "Dpkts", "dur", "Label", "attack_cat")},
                    )
                    flow["candidates"].append(candidate)
                    matched = True
                candidate_source_rows += matched
        if file_sha256(path) != sha:
            raise ValueError("Source CSV changed during audit")
        inventories.append(dict(path=str(path), sha256=sha, bytes=path.stat().st_size, rows=total,
            schema_columns=49, header_present=False, label_counts=dict(sorted(labels.items())),
            raw_attack_category_counts=dict(sorted(categories.items())), protocol_counts=dict(sorted(protocols.items())),
            missing_by_column=dict(sorted(missing.items())), issues=dict(sorted(issues.items())),
            minimum_stime=min((span[0] for span in time_bounds), default=None),
            maximum_ltime=max((span[1] for span in time_bounds), default=None),
            candidate_source_rows=candidate_source_rows,
            source_rows_without_candidate_native_flow=total - candidate_source_rows))
    counts, candidate_labels, references = Counter(), Counter(), set()
    exact_floor_unique = packet_supported_unique = exact_numeric_occurrences = 0
    examples = {}
    with (output / "candidate_links.jsonl").open("wb") as stream:
        for flow_id, flow in flows.items():
            candidates = sorted(flow["candidates"], key=lambda c: (c["source_file"], c["source_reference"], c["direction"]))
            source_labels = {candidate["source_label"] for candidate in candidates}
            status = ("unmatched" if not candidates else "unique_candidate" if len(candidates) == 1 else
                      "conflicting_labels" if len(source_labels) > 1 else "multiple_same_label")
            result = dict(flow_id=flow_id, capture_id=manifest["capture_id"], status=status,
                assigned_label=None, candidates=candidates,
                interpretation="diagnostic_tuple_interval_search_only; nonmatches_unknown_not_benign")
            stream.write(encode(result) + b"\n")
            counts[status] += 1
            if status == "unique_candidate":
                exact_floor_unique += candidates[0]["floor_time_bounds_equal"]
                packet_supported_unique += candidates[0]["floor_time_bounds_equal"] and candidates[0]["directional_packet_counts_equal"] is True
            for candidate in candidates:
                candidate_labels[candidate["source_label"]] += 1
                references.add(candidate["source_reference"])
                exact_numeric_occurrences += candidate["exact_time_bounds"]
            if status not in examples:
                examples[status] = result
    if file_sha256(dictionary) != dictionary_sha or (pcap is not None and file_sha256(pcap) != capture_sha):
        raise ValueError("Dictionary/capture changed during audit")
    if _manifest(extraction, capture_sha) != manifest:
        raise ValueError("Native extraction changed during audit")
    source_label_totals = Counter()
    for inventory in inventories:
        source_label_totals.update(inventory["label_counts"])
    report = dict(schema_version="nids-unsw-csv-linkage-audit-v1", files=inventories,
        dictionary_sha256=dictionary_sha, schema_columns=49, field_order=names,
        total_source_rows=sum(file["rows"] for file in inventories), native_flow_count=len(flows),
        native_capture_id=manifest["capture_id"], pcap_hash_verified=pcap is not None,
        flow_status_counts={name: counts[name] for name in
            ("unmatched", "unique_candidate", "multiple_same_label", "conflicting_labels")},
        candidate_source_label_occurrences=dict(sorted(candidate_labels.items())),
        distinct_candidate_source_rows=len(references), unique_candidates_with_floor_bounds_equal=exact_floor_unique,
        unique_candidates_with_floor_bounds_and_packet_counts_equal=packet_supported_unique,
        exact_numeric_epoch_bound_candidate_occurrences=exact_numeric_occurrences,
        assigned_labels=0, training_ready=False,
        source_label_totals=dict(sorted(source_label_totals.items())),
        dataset_benign_annotations=("explicit Label=0 rows exist; not inferred from attack_cat"
                                   if source_label_totals["0"] else "no explicit Label=0 rows found"),
        pcap_benign_coverage="unverified; source CSV candidates do not prove full packet membership",
        method="Exact oriented IPv4 TCP/UDP tuple; check forward/reverse separately; interpret integer Stime/Ltime as uncertain [start,last+1) seconds. No offsets/tolerance or dur reconstruction.",
        time_semantics="floor_time_bounds_equal is a bucket check; exact_time_bounds is numeric epoch equality, neither proves clock/precision or membership",
        blockers=["CSV lacks PCAP identifiers/digests or packet membership", "publisher clock/direction/segmentation semantics unresolved",
                  "native windows may split/merge publisher transaction records", "broader CSV features differ from nine native predictors",
                  "one capture cannot provide independent fit/validation/test groups"],
        examples=examples, files_sha256={"candidate_links.jsonl": file_sha256(output / "candidate_links.jsonl")},
        audit_source_sha256=file_sha256(__file__), extraction_manifest_sha256=file_sha256(extraction / "manifest.json"))
    (output / "comparison.json").write_bytes(encode(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, nargs="+", required=True)
    parser.add_argument("--dictionary", type=Path, required=True)
    parser.add_argument("--extraction", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pcap", type=Path)
    args = parser.parse_args()
    result = audit_csvs(args.csv, args.dictionary, args.extraction, args.output, pcap=args.pcap)
    print(json.dumps({key: result[key] for key in ("total_source_rows", "flow_status_counts", "assigned_labels", "training_ready")}, indent=2))


if __name__ == "__main__":
    main()
