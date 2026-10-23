"""Packet replay and source-record validation of UNSW CSV candidate links.

No heuristic label transfer: empirical corroboration and source authority are
separate. Current files have no publisher packet membership/clock contract.
"""

import argparse
from array import array
from collections import Counter, defaultdict
import csv
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path

from ml.pipeline.schema import encode, digest
from ml.pipeline.store import file_sha256
from ml.preprocessing import audit_unsw_csv as audit
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.validate_unsw_capture import _manifest, _check_flow

NS = 1_000_000_000
POLICY = "unsw-no-transfer-without-established-membership-v1"


def source_checks(flow, candidate, row):
    """Recompute source-key and corroboration facts, never trust saved booleans."""
    key = (row["srcip"], audit._port(row["sport"]), row["dstip"], audit._port(row["dsport"]),
           {"tcp": 6, "udp": 17}.get(row["proto"]))
    actual = (flow["source"]["ip"], flow["source"]["port"], flow["destination"]["ip"],
              flow["destination"]["port"], flow["protocol"])
    direction = "forward" if key == actual else "reverse" if key == (actual[2], actual[3], actual[0], actual[1], actual[4]) else None
    start, end = int(row["Stime"]), int(row["Ltime"])
    if (direction is None or candidate["direction"] != direction or end < start
            or flow["end_epoch_ns"] < start * NS or flow["start_epoch_ns"] >= (end + 1) * NS):
        raise ValueError("Candidate endpoint/protocol/direction/interval mismatch")
    if (candidate["source_label"] != row["Label"] or candidate["attack_category_raw"] != row["attack_cat"]
            or any(row[name] != value for name, value in candidate["source_record"].items())):
        raise ValueError("Candidate differs from original CSV record")
    if row["Label"] not in ("0", "1"):
        raise ValueError("Unsupported source Label; never infer a replacement")
    counts = (flow["features"]["fwd_packets"], flow["features"]["bwd_packets"])
    byte_counts = (flow["features"]["fwd_ip_bytes"], flow["features"]["bwd_ip_bytes"])
    if direction == "reverse":
        counts, byte_counts = counts[::-1], byte_counts[::-1]
    floor_equal = (flow["start_epoch_ns"] // NS == start and flow["end_epoch_ns"] // NS == end)
    packets_equal = counts == (int(row["Spkts"]), int(row["Dpkts"]))
    numeric_equal = flow["start_epoch_ns"] == start * NS and flow["end_epoch_ns"] == end * NS
    if (candidate["floor_time_bounds_equal"] != floor_equal
            or candidate["directional_packet_counts_equal"] != packets_equal
            or candidate["exact_time_bounds"] != numeric_equal):
        raise ValueError("Saved corroboration flags differ from source/flow facts")
    try:
        duration = Decimal(row["dur"])
        duration_equal = duration.is_finite() and duration == Decimal(flow["end_epoch_ns"] - flow["start_epoch_ns"]) / NS
    except InvalidOperation:
        duration_equal = False
    return dict(floor_time_bounds_equal=floor_equal, directional_packet_counts_equal=packets_equal,
                duration_exact_numeric_equal=duration_equal,
                transaction_bytes_equal_native_ip_bytes=byte_counts == (int(row["sbytes"]), int(row["dbytes"]))), key


def validate_linkage(pcap, extraction_dir, audit_dir, dictionary, output_dir):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    capture_sha = file_sha256(pcap)
    extraction, audit_dir = Path(extraction_dir), Path(audit_dir)
    manifest = _manifest(extraction, capture_sha)
    comparison = json.loads((audit_dir / "comparison.json").read_bytes())
    if (comparison["audit_source_sha256"] != file_sha256(audit.__file__)
            or comparison["extraction_manifest_sha256"] != file_sha256(extraction / "manifest.json")
            or comparison["dictionary_sha256"] != file_sha256(dictionary)
            or comparison["native_capture_id"] != manifest["capture_id"]
            or comparison["files_sha256"]["candidate_links.jsonl"] != file_sha256(audit_dir / "candidate_links.jsonl")):
        raise ValueError("Source audit provenance/integrity mismatch")
    with Path(dictionary).open(encoding="cp1252", newline="") as stream:
        names = [r["Name"] for r in csv.DictReader(stream)]
    if names != comparison["field_order"] or len(names) != 49:
        raise ValueError("Source dictionary/schema mismatch")
    flows = []
    flow_index = {}
    owners = array("I", [0]) * (manifest["packets_read"] + 1)
    with (extraction / "flows.jsonl").open("rb") as stream:
        for line in stream:
            row = json.loads(line)
            _check_flow(row, manifest)
            if row["flow_id"] in flow_index:
                raise ValueError("Duplicate native flow")
            position = len(flows) + 1
            flow_index[row["flow_id"]] = position
            for start, end in row["packet_ranges"]:
                for packet in range(start, end + 1):
                    if owners[packet]:
                        raise ValueError("Overlapping packet ownership")
                    owners[packet] = position
            flows.append(row)
    if len(flows) != manifest["flow_count"]:
        raise ValueError("Native flow inventory mismatch")
    links, source_to_flows, needed = {}, defaultdict(set), defaultdict(set)
    file_info = {Path(f["path"]).name: f for f in comparison["files"]}
    with (audit_dir / "candidate_links.jsonl").open("rb") as stream:
        for line in stream:
            link = json.loads(line)
            if (link["flow_id"] not in flow_index or link["flow_id"] in links
                    or link["capture_id"] != manifest["capture_id"] or link["assigned_label"] is not None):
                raise ValueError("Invalid candidate-flow inventory or preassigned label")
            links[link["flow_id"]] = link
            seen = set()
            for c in link["candidates"]:
                prefix = "csv:sha256:" + file_info[c["source_file"]]["sha256"] + "#data-row="
                ref = c["source_reference"]
                if not ref.startswith(prefix) or ref in seen:
                    raise ValueError("Invalid/duplicate source reference")
                ordinal = int(ref[len(prefix):])
                if ordinal < 1:
                    raise ValueError("Invalid source row")
                needed[c["source_file"]].add(ordinal)
                source_to_flows[ref].add(link["flow_id"])
                seen.add(ref)
    if len(links) != len(flows):
        raise ValueError("Missing candidate flow records")
    original, duplicate_keys = {}, defaultdict(list)
    for name, info in file_info.items():
        if file_sha256(info["path"]) != info["sha256"]:
            raise ValueError("Original CSV digest mismatch")
        count = 0
        with Path(info["path"]).open(encoding="utf-8-sig", newline="") as stream:
            for count, values in enumerate(csv.reader(stream, strict=True), 1):
                if len(values) != 49:
                    raise ValueError("Malformed original CSV")
                if count in needed[name]:
                    row = dict(zip(names, values))
                    ref = f"csv:sha256:{info['sha256']}#data-row={count}"
                    original[ref] = row
                    key = (row["srcip"], audit._port(row["sport"]), row["dstip"], audit._port(row["dsport"]),
                           row["proto"], row["Stime"], row["Ltime"])
                    duplicate_keys[key].append(ref)
        if count != info["rows"] or file_sha256(info["path"]) != info["sha256"]:
            raise ValueError("Original CSV count/digest changed")
    checks, windows = {}, defaultdict(list)
    status_counts, source_labels, source_categories = Counter(), Counter(), Counter()
    strong = []
    for flow in flows:
        fid = flow["flow_id"]
        link = links[fid]
        labels = {c["source_label"] for c in link["candidates"]}
        status = ("unmatched" if not labels else "unique_candidate" if len(link["candidates"]) == 1 else
                  "conflicting_labels" if len(labels) > 1 else "multiple_same_label")
        if status != link["status"]:
            raise ValueError("Candidate status mismatch")
        status_counts[status] += 1
        evidence = []
        for c in link["candidates"]:
            row = original[c["source_reference"]]
            flags, key = source_checks(flow, c, row)
            evidence.append(dict(source_reference=c["source_reference"], source_label=row["Label"],
                                 attack_category_raw=row["attack_cat"], source_degree=len(source_to_flows[c["source_reference"]]), **flags))
            if status == "unique_candidate" and flags["floor_time_bounds_equal"] and flags["directional_packet_counts_equal"]:
                strong.append(fid)
                source_labels[row["Label"]] += 1
                source_categories[row["attack_cat"]] += 1
                window = dict(flow_id=fid, lower=int(row["Stime"]) * NS, upper=(int(row["Ltime"]) + 1) * NS,
                              packet_count=0, extra_packet_count=0)
                windows[key].append(window)
                rev = (key[2], key[3], key[0], key[1], key[4])
                if rev != key:
                    windows[rev].append(window)
        checks[fid] = dict(flow_id=fid, capture_id=manifest["capture_id"], status=status,
                           corroborated=len(evidence) == 1 and evidence[0]["floor_time_bounds_equal"] and evidence[0]["directional_packet_counts_equal"],
                           assigned_label=None, assigned_attack_cat=None, source_evidence=evidence)
    # Replay original bytes rather than assuming that stored packet ranges,
    # keys, counters or time boundaries accurately describe this PCAP.
    facts = [dict(first=None, last=None, **{name: 0 for name in native.FEATURES}) for _ in flows]
    excluded, seen = Counter(), 0
    for ordinal, timestamp, linktype, data, truncated in native.records(pcap, {}):
        seen = ordinal
        packet, reason = (None, "truncated_packet") if truncated else native.decode(data, linktype)
        owner = owners[ordinal] if ordinal < len(owners) else 0
        if packet is None:
            excluded[reason] += 1
            if owner:
                raise ValueError("Excluded PCAP packet assigned to a flow")
            continue
        if not owner:
            raise ValueError("Accepted PCAP packet lacks flow owner")
        flow, state = flows[owner - 1], facts[owner - 1]
        src, dst, protocol, size, payload, flags = packet
        forward = (flow["source"]["ip"], flow["source"]["port"])
        reverse = (flow["destination"]["ip"], flow["destination"]["port"])
        if protocol != flow["protocol"] or (src, dst) not in ((forward, reverse), (reverse, forward)):
            raise ValueError("Actual PCAP endpoint/protocol differs from flow")
        direction = "fwd" if src == forward else "bwd"
        if state["first"] is None:
            state["first"] = timestamp
        state["last"] = timestamp
        state[direction + "_packets"] += 1
        state[direction + "_ip_bytes"] += size
        state[direction + "_payload_bytes"] += payload
        state[direction + "_tcp_flag_or"] |= flags
        key = (src[0], src[1], dst[0], dst[1], protocol)
        for window in windows.get(key, ()):
            if window["lower"] <= timestamp < window["upper"]:
                window["packet_count"] += 1
                window["extra_packet_count"] += window["flow_id"] != flow["flow_id"]
    for flow, state in zip(flows, facts):
        if state["first"] != flow["start_epoch_ns"] or state["last"] != flow["end_epoch_ns"]:
            raise ValueError("Actual PCAP flow timestamp mismatch")
        state["duration_seconds"] = (state["last"] - state["first"]) / NS
        if {name: state[name] for name in native.FEATURES} != flow["features"]:
            raise ValueError("Actual PCAP flow features differ from stored features")
    if seen != manifest["packets_read"] or dict(excluded) != manifest["excluded_packets"]:
        raise ValueError("PCAP replay/exclusion accounting mismatch")
    unique_windows = {w["flow_id"]: w for values in windows.values() for w in values}
    strong_counts = Counter()
    with (output / "flow_linkage_checks.jsonl").open("wb") as stream:
        for fid, result in checks.items():
            result["actual_packet_facts_verified"] = True
            if result["corroborated"]:
                window = unique_windows[fid]
                result["source_interval_packet_check"] = window
                e = result["source_evidence"][0]
                for criterion in ("duration_exact_numeric_equal", "transaction_bytes_equal_native_ip_bytes"):
                    strong_counts[criterion] += e[criterion]
                strong_counts["one_to_one_source_reference"] += e["source_degree"] == 1
                strong_counts["no_other_flow_packets_in_source_interval"] += window["extra_packet_count"] == 0
                strong_counts["all_four_corroborators_and_one_to_one"] += (e["duration_exact_numeric_equal"]
                    and e["transaction_bytes_equal_native_ip_bytes"] and e["source_degree"] == 1 and window["extra_packet_count"] == 0)
            result["transfer_decision"] = "withheld; publisher packet membership/clock/boundaries not established"
            stream.write(encode(result) + b"\n")
    if file_sha256(pcap) != capture_sha or _manifest(extraction, capture_sha) != manifest:
        raise ValueError("Capture/extraction changed during validation")
    report = dict(schema_version="nids-unsw-actual-linkage-validation-v1", policy_version=POLICY,
        capture_sha256=capture_sha, native_flow_count=len(flows), actual_packets_replayed=seen,
        all_native_packet_facts_verified=True, candidate_status_counts=dict(status_counts),
        unique_candidate_source_label_counts=dict(Counter(original[c["source_reference"]]["Label"]
            for link in links.values() if link["status"] == "unique_candidate" for c in link["candidates"])),
        corroborated_flow_count=len(strong), corroborated_source_label_counts=dict(source_labels),
        corroborated_source_attack_category_counts=dict(source_categories), corroborated_checks=dict(strong_counts),
        mapping_graph=dict(candidate_edges=sum(len(x["candidates"]) for x in links.values()),
            distinct_source_rows=len(source_to_flows), source_rows_to_multiple_native_flows=sum(len(v) > 1 for v in source_to_flows.values()),
            native_flows_to_multiple_source_rows=sum(len(v["candidates"]) > 1 for v in links.values()),
            duplicate_key_groups_in_candidate_source_rows=sum(len(v) > 1 for v in duplicate_keys.values()),
            duplicate_key_extra_candidate_rows=sum(len(v) - 1 for v in duplicate_keys.values()),
            byte_equivalent_candidate_row_groups=sum(n > 1 for n in Counter(digest(r) for r in original.values()).values()),
            duplicate_keys_with_binary_conflicts=sum(len({original[ref]["Label"] for ref in refs}) > 1 for refs in duplicate_keys.values()),
            scope="All source rows participating in candidate graph, not global CSV duplicate census"),
        coverage_percent=dict(candidate=100 * (len(flows) - status_counts["unmatched"]) / len(flows),
            corroborated=100 * len(strong) / len(flows), trusted_labelled=0.0),
        trusted_attack_labelled_flows=0, trusted_benign_labelled_flows=0, trusted_label_distribution={},
        transferred_labels=0, training_ready=False, disposition="NOT_SUITABLE_FOR_INTEGRATION_MODEL_TRAINING",
        reason="Reproducible empirical links do not establish authoritative source row packet membership or complete benign coverage; no publisher mapping/clock/segmentation contract is present.",
        publisher_membership_evidence_present=False, benign_capture_coverage="unresolved",
        source_sha256=dict(validator=file_sha256(__file__), audit=file_sha256(audit.__file__),
            native_extractor=file_sha256(native.__file__), dictionary=file_sha256(dictionary)),
        input_audit_sha256=file_sha256(audit_dir / "comparison.json"),
        files={"flow_linkage_checks.jsonl": file_sha256(output / "flow_linkage_checks.jsonl")})
    (output / "validation.json").write_bytes(encode(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("pcap", "extraction", "audit", "dictionary", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = validate_linkage(args.pcap, args.extraction, args.audit, args.dictionary, args.output)
    print(json.dumps({k: result[k] for k in ("corroborated_flow_count", "corroborated_checks", "mapping_graph", "coverage_percent", "transferred_labels", "training_ready")}, indent=2))


if __name__ == "__main__":
    main()
