"""IoT-23 Zeek label adapter around the existing deterministic native extractor.

Official strings remain unchanged. Exact/strong associations are reported,
but missing duration, fragmentation and window differences are never repaired.
"""

import argparse
from array import array
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation
import ipaddress
import json
from pathlib import Path

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.validate_unsw_capture import _manifest, _check_flow

NS = 1_000_000_000


def epoch_ns(raw):
    try:
        value = Decimal(raw) * NS
        if not value.is_finite() or value < 0 or value != value.to_integral_value():
            raise ValueError("Timestamp/interval exceeds exact nanosecond resolution")
        return int(value)
    except InvalidOperation as error:
        raise ValueError("Invalid Zeek timestamp/interval") from error


def read_labels(path):
    """Parse declared Zeek tab schema; preserve each original field and UID."""
    rows, fields, types = [], None, None
    separator = None
    with Path(path).open(encoding="utf-8", newline="") as stream:
        for line_number, line in enumerate(stream, 1):
            text = line.rstrip("\r\n")
            if text.startswith("#separator "):
                if text[len("#separator "):] != r"\x09":
                    raise ValueError("Only explicitly declared tab-separated Zeek logs supported")
                separator = "\t"
            elif text.startswith("#fields\t"):
                fields = text.split("\t")[1:]
            elif text.startswith("#types\t"):
                types = text.split("\t")[1:]
            elif text.startswith("#"):
                continue
            else:
                if separator is None or fields is None or types is None or len(fields) != len(types) or len(set(fields)) != len(fields):
                    raise ValueError("Missing/invalid declared Zeek schema")
                values = text.split(separator)
                if len(values) != len(fields):
                    raise ValueError("Zeek record width mismatch")
                raw = dict(zip(fields, values))
                required = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
                            "duration", "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes", "label", "det_label")
                if any(name not in raw for name in required) or raw["uid"] in ("", "-"):
                    raise ValueError("Missing Zeek connection/label identity")
                src = (str(ipaddress.ip_address(raw["id.orig_h"])), int(raw["id.orig_p"]))
                dst = (str(ipaddress.ip_address(raw["id.resp_h"])), int(raw["id.resp_p"]))
                if not all(0 <= port <= 65535 for _, port in (src, dst)):
                    raise ValueError("Invalid Zeek port")
                start = epoch_ns(raw["ts"])
                duration = None if raw["duration"] == "-" else epoch_ns(raw["duration"])
                counts = [None if raw[name] == "-" else int(raw[name]) for name in
                          ("orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes")]
                if any(n is not None and n < 0 for n in counts):
                    raise ValueError("Invalid Zeek counter")
                rows.append(dict(data_row=len(rows) + 1, line_number=line_number, raw=raw, key=(src, dst, {"tcp": 6, "udp": 17}.get(raw["proto"])),
                                 start=start, end=None if duration is None else start + duration, counts=counts))
    if fields is None or types is None:
        raise ValueError("Missing Zeek header")
    return rows, fields, types


def compare(flow, label, direction):
    """Zero-tolerance endpoint and boundary comparisons; unset stays unknown."""
    expected = [flow["features"][name] for name in ("fwd_packets", "bwd_packets", "fwd_ip_bytes", "bwd_ip_bytes")]
    if direction == "reverse":
        expected = [expected[1], expected[0], expected[3], expected[2]]
    counters = expected == label["counts"]
    start_equal = flow["start_epoch_ns"] == label["start"]
    end_equal = label["end"] is not None and flow["end_epoch_ns"] == label["end"]
    single = (label["end"] is None and start_equal and flow["end_epoch_ns"] == label["start"]
              and expected[0] + expected[1] == 1 and counters)
    return dict(start_epoch_equal=start_equal, end_epoch_equal=end_equal,
                duration_unset=label["end"] is None, packet_and_ip_byte_counts_equal=counters,
                verified_single_packet_with_unset_duration=single,
                strong=(start_equal and end_equal and counters) or single,
                start_delta_ns=flow["start_epoch_ns"] - label["start"],
                end_delta_ns=None if label["end"] is None else flow["end_epoch_ns"] - label["end"])


def validate(pcap, labels, first_dir, repeat_dir, provenance_path, output_dir):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    capture_sha, label_sha = file_sha256(pcap), file_sha256(labels)
    provenance = json.loads(Path(provenance_path).read_bytes())
    verified_pcap = capture_sha == provenance["publisher_pcap_sha256"]
    verified_labels = label_sha == provenance["publisher_labels_sha256"]
    first_dir, repeat_dir = Path(first_dir), Path(repeat_dir)
    manifest = _manifest(first_dir, capture_sha)
    if _manifest(repeat_dir, capture_sha) != manifest or (first_dir / "manifest.json").read_bytes() != (repeat_dir / "manifest.json").read_bytes():
        raise ValueError("Extraction repeated outputs differ")
    official, fields, types = read_labels(labels)
    uid_counts = Counter(row["raw"]["uid"] for row in official)
    lookup = defaultdict(list)
    for row in official:
        if row["key"][2] in (6, 17):
            lookup[row["key"]].append(row)
    flows, candidates, source_degree = [], {}, Counter()
    with (first_dir / "flows.jsonl").open("rb") as stream:
        for line in stream:
            flow = json.loads(line)
            _check_flow(flow, manifest)
            if flow["flow_id"] in candidates:
                raise ValueError("Duplicate native flow")
            key = ((flow["source"]["ip"], flow["source"]["port"]), (flow["destination"]["ip"], flow["destination"]["port"]), flow["protocol"])
            keys = [(key, "forward")]
            if key[0] != key[1]:
                keys.append(((key[1], key[0], key[2]), "reverse"))
            found = []
            for search, direction in keys:
                for row in lookup.get(search, ()):
                    overlaps = (flow["start_epoch_ns"] <= row["start"] <= flow["end_epoch_ns"] if row["end"] is None else
                                flow["end_epoch_ns"] >= row["start"] and flow["start_epoch_ns"] <= row["end"])
                    if overlaps:
                        found.append((row, direction, compare(flow, row, direction)))
                        source_degree[row["data_row"]] += 1
            found.sort(key=lambda x: (x[0]["data_row"], x[1]))
            candidates[flow["flow_id"]] = found
            flows.append(flow)
    if len(flows) != manifest["flow_count"]:
        raise ValueError("Native flow inventory mismatch")
    # Replay through shared record/packet decoder; verify original ordinals and
    # primitive features, without invoking a model or changing segmentation.
    owners = array("I", [0]) * (manifest["packets_read"] + 1)
    facts = []
    for owner, flow in enumerate(flows, 1):
        facts.append(dict(start=None, end=None, values={name: 0 for name in native.FEATURES}))
        for begin, end in flow["packet_ranges"]:
            for ordinal in range(begin, end + 1):
                if owners[ordinal]:
                    raise ValueError("Overlapping original packet references")
                owners[ordinal] = owner
    excluded, total = Counter(), 0
    for ordinal, ts, linktype, data, truncated in native.records(pcap, {}):
        total = ordinal
        if ordinal >= len(owners):
            raise ValueError("Capture packet inventory differs")
        packet, reason = (None, "truncated_packet") if truncated else native.decode(data, linktype)
        owner = owners[ordinal]
        if packet is None:
            excluded[reason] += 1
            if owner:
                raise ValueError("Excluded packet assigned to a flow")
            continue
        if not owner:
            raise ValueError("Accepted packet lacks flow ownership")
        flow, fact = flows[owner - 1], facts[owner - 1]
        src, dst, protocol, ip_bytes, payload, flags = packet
        a, b = (flow["source"]["ip"], flow["source"]["port"]), (flow["destination"]["ip"], flow["destination"]["port"])
        if protocol != flow["protocol"] or (src, dst) not in ((a, b), (b, a)):
            raise ValueError("Packet tuple/protocol mismatch")
        fact["start"] = ts if fact["start"] is None else fact["start"]
        fact["end"] = ts
        direction = "fwd" if src == a else "bwd"
        for suffix, value in (("packets", 1), ("ip_bytes", ip_bytes), ("payload_bytes", payload)):
            fact["values"][direction + "_" + suffix] += value
        fact["values"][direction + "_tcp_flag_or"] |= flags
    for flow, fact in zip(flows, facts):
        if fact["start"] != flow["start_epoch_ns"] or fact["end"] != flow["end_epoch_ns"]:
            raise ValueError("Packet timestamp/flow boundary mismatch")
        fact["values"]["duration_seconds"] = (fact["end"] - fact["start"]) / NS
        if fact["values"] != flow["features"]:
            raise ValueError("Packet counters/features mismatch")
    if total != manifest["packets_read"] or dict(excluded) != manifest["excluded_packets"]:
        raise ValueError("Packet exclusion accounting mismatch")
    statuses, strong_labels, strong_details, empirical = Counter(), Counter(), Counter(), Counter()
    mismatches = Counter()
    strong_source = set()
    with (output / "flow_label_links.jsonl").open("wb") as stream:
        for flow in flows:
            found = candidates[flow["flow_id"]]
            raw_labels = {row["raw"]["label"] for row, _, _ in found}
            status = ("unmatched" if not found else "conflicting" if len(raw_labels) > 1 else
                      "ambiguous" if len(found) > 1 else "unique_candidate")
            statuses[status] += 1
            accepted = (len(found) == 1 and found[0][2]["strong"] and source_degree[found[0][0]["data_row"]] == 1
                        and uid_counts[found[0][0]["raw"]["uid"]] == 1
                        and found[0][0]["raw"]["label"] in ("Benign", "Malicious") and verified_pcap and verified_labels)
            refs = []
            for row, direction, flags in found:
                mismatches["candidate_start_disagreement"] += not flags["start_epoch_equal"]
                mismatches["candidate_known_end_disagreement"] += not flags["duration_unset"] and not flags["end_epoch_equal"]
                mismatches["candidate_count_byte_disagreement"] += not flags["packet_and_ip_byte_counts_equal"]
                empirical["exact_bounds_and_counts_edges"] += flags["strong"] and not flags["duration_unset"]
                empirical["verified_single_packet_unset_duration_edges"] += flags["verified_single_packet_with_unset_duration"]
                refs.append(dict(source_reference=f"zeek:sha256:{label_sha}#data-row={row['data_row']}",
                    uid=row["raw"]["uid"], line_number=row["line_number"], publisher_label=row["raw"]["label"],
                    publisher_det_label=row["raw"]["det_label"], direction=direction,
                    original_fields=row["raw"], source_degree=source_degree[row["data_row"]], checks=flags))
            if accepted:
                raw = found[0][0]["raw"]
                strong_labels[raw["label"]] += 1
                strong_details[raw["det_label"]] += 1
                strong_source.add(found[0][0]["data_row"])
            stream.write(encode(dict(flow_id=flow["flow_id"], capture_id=manifest["capture_id"], status=status,
                strong_one_to_one_publisher_link=accepted, linked_publisher_label=found[0][0]["raw"]["label"] if accepted else None,
                linked_publisher_det_label=found[0][0]["raw"]["det_label"] if accepted else None,
                binary_label=None, packet_facts_verified=True, candidates=refs)) + b"\n")
    if file_sha256(pcap) != capture_sha or file_sha256(labels) != label_sha or _manifest(first_dir, capture_sha) != manifest:
        raise ValueError("Inputs changed during validation")
    all_labels = Counter(row["raw"]["label"] for row in official)
    all_details = Counter(row["raw"]["det_label"] for row in official)
    no_tuple = sum(
        ((f["source"]["ip"], f["source"]["port"]), (f["destination"]["ip"], f["destination"]["port"]), f["protocol"]) not in lookup
        and ((f["destination"]["ip"], f["destination"]["port"]), (f["source"]["ip"], f["source"]["port"]), f["protocol"]) not in lookup for f in flows)
    report = dict(schema_version="nids-iot23-linkage-validation-v1", native_extraction=manifest,
        publisher_pcap_digest_verified=verified_pcap, publisher_labels_digest_verified=verified_labels,
        official_label_file_sha256=label_sha, official_schema=fields, official_types=types,
        official_flow_count=len(official), official_label_counts=dict(all_labels), official_detail_counts=dict(all_details),
        official_unset_duration_count=sum(row["end"] is None for row in official),
        official_zero_packet_counter_rows=sum(row["counts"][:2] == [0, 0] for row in official),
        official_duplicate_uid_extras=len(official) - len({row["raw"]["uid"] for row in official}),
        native_flow_status_counts={s: statuses[s] for s in ("unmatched", "unique_candidate", "ambiguous", "conflicting")},
        empirical_edge_checks=dict(empirical), candidate_disagreements=dict(mismatches),
        strong_one_to_one_flows=sum(strong_labels.values()), strong_publisher_label_counts=dict(strong_labels), strong_publisher_detail_counts=dict(strong_details),
        source_rows_with_any_native_candidate=len(source_degree), source_rows_without_native_candidate=len(official)-len(source_degree),
        source_rows_with_multiple_native_windows=sum(n > 1 for n in source_degree.values()),
        strong_coverage_percent=100 * sum(strong_labels.values()) / len(flows) if flows else 0,
        native_tuple_without_any_publisher_tuple=no_tuple,
        same_tuple_but_no_temporal_candidate=statuses["unmatched"] - no_tuple, duration_missing_policy="Unknown retained; only independently verified single packet can strongly link without a duration value",
        training_ready=False, suitability="requires_further_validation", binary_labels_created=False,
        historical_pcap_ml_status="pcap_unvalidated", reproducibility="both full extractions byte-identical",
        limitations=["one capture group only; no independent fit/validation/test partitions", "90-second native windows differ from Zeek connection boundaries",
                     "fragmented/non-IPv4 packets outside native extractor scope", "strong links are a selected subset, not complete benign/attack coverage",
                     "publisher labels retained, not guarantees of malicious intent or deployment generalisation"],
        files={"flow_label_links.jsonl": file_sha256(output / "flow_label_links.jsonl")},
        source_sha256=dict(validator=file_sha256(__file__), native=file_sha256(native.__file__), provenance=file_sha256(provenance_path)))
    (output / "validation.json").write_bytes(encode(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("pcap", "labels", "first-run", "repeat-run", "provenance", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = validate(args.pcap, args.labels, args.first_run, args.repeat_run, args.provenance, args.output)
    print(json.dumps({k: result[k] for k in ("official_flow_count", "native_flow_status_counts", "strong_one_to_one_flows", "strong_publisher_label_counts", "strong_coverage_percent", "suitability")}, indent=2))


if __name__ == "__main__":
    main()
