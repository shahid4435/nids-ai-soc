"""Deterministic native integration flows; never imports or changes historical ML.

This is a narrow packet-grounded contract, not a CICIDS/UNSW feature recreation.
PCAP Ethernet/Linux cooked IPv4 TCP/UDP only. Unsupported packets are counted.
"""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import heapq
import ipaddress
import json
from pathlib import Path
import struct

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256

VERSION = "native-integration-flows-v1"
SCHEMA = "native-packet-features-v1"
IDLE_NS = 240_000_000_000
ACTIVE_NS = 90_000_000_000
FEATURES = {
    "duration_seconds": "seconds; last minus first recorded packet epoch",
    "fwd_packets": "packets; first-observed orientation",
    "bwd_packets": "packets; reverse orientation",
    "fwd_ip_bytes": "bytes; sum IPv4 total_length, including IP and transport headers",
    "bwd_ip_bytes": "bytes; sum IPv4 total_length, including IP and transport headers",
    "fwd_payload_bytes": "bytes; TCP IP-length minus IP/TCP headers; UDP length minus 8",
    "bwd_payload_bytes": "bytes; TCP IP-length minus IP/TCP headers; UDP length minus 8",
    "fwd_tcp_flag_or": "bit mask; bitwise OR of low 8 TCP flags; UDP defined zero",
    "bwd_tcp_flag_or": "bit mask; bitwise OR of low 8 TCP flags; UDP defined zero",
}


def utc_ns(value):
    seconds, fraction = divmod(value, 1_000_000_000)
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{fraction:09d}+00:00"


def records(path, statistics):
    """Strict record reader: epoch nanoseconds, original packet ordinal, raw bytes.

    Fail closed on damaged container records and backwards time. Truncated packet
    records remain accounted for but are excluded from numeric features.
    """
    magic = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
             b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    with Path(path).open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in magic:
            raise ValueError("Only complete classic PCAP containers are supported")
        endian, scale = magic[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
        if (major, minor) != (2, 4) or linktype not in (1, 113) or not snaplen:
            raise ValueError("Unsupported PCAP version/link type/snap length")
        statistics.update(linktype=linktype, snaplen=snaplen,
                          timestamp_resolution="nanoseconds" if scale == 1 else "microseconds")
        previous = None
        index = 0
        while raw_header := stream.read(16):
            if len(raw_header) != 16:
                raise ValueError("Incomplete PCAP record header")
            seconds, fraction, captured, wire = struct.unpack(endian + "IIII", raw_header)
            if fraction >= 1_000_000_000 // scale or captured > snaplen or captured > wire:
                raise ValueError("Invalid PCAP record lengths or timestamp")
            data = stream.read(captured)
            if len(data) != captured:
                raise ValueError("Incomplete PCAP record payload")
            timestamp = seconds * 1_000_000_000 + fraction * scale
            if previous is not None and timestamp < previous:
                raise ValueError("Backwards packet timestamps; no silent reordering")
            previous = timestamp
            index += 1
            yield index, timestamp, linktype, data, captured < wire


def decode(data, linktype):
    """Return explicit IPv4 transport facts or an exclusion reason."""
    offset = 14 if linktype == 1 else 16
    if len(data) < offset:
        return None, "short_link_header"
    if struct.unpack("!H", data[offset - 2:offset])[0] != 0x0800:
        return None, "non_ipv4_or_unsupported_encapsulation"
    if len(data) < offset + 20:
        return None, "short_ipv4_header"
    ihl = (data[offset] & 15) * 4
    total = struct.unpack("!H", data[offset + 2:offset + 4])[0]
    if data[offset] >> 4 != 4 or ihl < 20 or total < ihl or len(data) < offset + total:
        return None, "invalid_or_short_ipv4"
    if struct.unpack("!H", data[offset + 6:offset + 8])[0] & 0x3fff:
        return None, "fragmented_ipv4_no_reassembly"
    protocol = data[offset + 9]
    if protocol not in (6, 17):
        return None, "unsupported_transport"
    transport = offset + ihl
    minimum = 20 if protocol == 6 else 8
    if total < ihl + minimum:
        return None, "short_transport_header"
    sport, dport = struct.unpack("!HH", data[transport:transport + 4])
    if protocol == 6:
        size = (data[transport + 12] >> 4) * 4
        if size < 20 or size > total - ihl:
            return None, "invalid_tcp_header_length"
        payload, flags = total - ihl - size, data[transport + 13]
    else:
        size = struct.unpack("!H", data[transport + 4:transport + 6])[0]
        if size < 8 or size > total - ihl:
            return None, "invalid_udp_length"
        payload, flags = size - 8, 0
    src = (str(ipaddress.IPv4Address(data[offset + 12:offset + 16])), sport)
    dst = (str(ipaddress.IPv4Address(data[offset + 16:offset + 20])), dport)
    return (src, dst, protocol, total, payload, flags), None


def extract_capture(pcap, output_directory):
    """Stream a complete capture into immutable deterministic JSONL/CSV + manifest.

    Keys include IP protocol. Direction is first observed, not assumed attacker or
    TCP initiator. Boundaries use capture time only: idle >=240 s, active >=90 s.
    FIN/RST do not imply complete session boundaries. EOF ends partial flows.
    """
    source = Path(pcap)
    source_digest = file_sha256(source)
    capture_id = "capture:sha256:" + source_digest
    output = Path(output_directory)
    output.mkdir(parents=True, exist_ok=False)
    active, expiry = {}, []
    excluded, count = Counter(), 0
    packets_read = packets_accepted = 0
    packet_metadata = {}
    first = last = None
    with (output / "flows.jsonl").open("wb") as rows, (output / "features.csv").open("w", newline="") as csv_stream:
        writer = csv.writer(csv_stream, lineterminator="\n")
        writer.writerow(["flow_id", *FEATURES])

        def emit(state, reason):
            nonlocal count
            row = state["row"]
            row["features"]["duration_seconds"] = (row["end_epoch_ns"] - row["start_epoch_ns"]) / 1_000_000_000
            row.update(start_utc=utc_ns(row["start_epoch_ns"]), end_utc=utc_ns(row["end_epoch_ns"]),
                       end_basis=reason, boundary_completeness="unverified")
            row["flow_id"] = "flow:" + digest(row)
            rows.write(encode(row) + b"\n")
            writer.writerow([row["flow_id"], *(row["features"][name] for name in FEATURES)])
            count += 1

        for index, timestamp, linktype, data, truncated in records(source, packet_metadata):
            packets_read = index
            first = timestamp if first is None else first
            last = timestamp
            # Expire in deterministic deadline / creation order, before any new
            # packet at the boundary. Lazy idle deadlines never use wall time.
            while expiry and expiry[0][0] <= timestamp:
                deadline, sequence, key = heapq.heappop(expiry)
                state = active.get(key)
                if state is None or state["sequence"] != sequence:
                    continue
                due = min(state["row"]["start_epoch_ns"] + ACTIVE_NS,
                          state["row"]["end_epoch_ns"] + IDLE_NS)
                if due > timestamp:
                    heapq.heappush(expiry, (due, sequence, key))
                else:
                    emit(state, "capture_time_timeout")
                    del active[key]
            if truncated:
                excluded["truncated_packet"] += 1
                continue
            packet, reason = decode(data, linktype)
            if reason:
                excluded[reason] += 1
                continue
            src, dst, protocol, size, payload, flags = packet
            key = (protocol, *sorted((src, dst)))
            if key not in active:
                row = dict(schema_version=SCHEMA, extractor_version=VERSION, capture_id=capture_id,
                           source=dict(ip=src[0], port=src[1]), destination=dict(ip=dst[0], port=dst[1]),
                           protocol=protocol, start_epoch_ns=timestamp, end_epoch_ns=timestamp,
                           packet_ranges=[], features={name: 0 for name in FEATURES})
                state = dict(row=row, sequence=index)
                active[key] = state
                heapq.heappush(expiry, (timestamp + min(ACTIVE_NS, IDLE_NS), index, key))
            state = active[key]
            row = state["row"]
            direction = "fwd" if src == (row["source"]["ip"], row["source"]["port"]) else "bwd"
            row["end_epoch_ns"] = timestamp
            for suffix, value in (("packets", 1), ("ip_bytes", size), ("payload_bytes", payload)):
                row["features"][direction + "_" + suffix] += value
            row["features"][direction + "_tcp_flag_or"] |= flags
            ranges = row["packet_ranges"]
            if ranges and ranges[-1][1] + 1 == index:
                ranges[-1][1] = index
            else:
                ranges.append([index, index])
            packets_accepted += 1
        for state in sorted(active.values(), key=lambda state: state["sequence"]):
            emit(state, "capture_eof")
    if file_sha256(source) != source_digest:
        raise ValueError("Capture changed during extraction; output incomplete")
    assert packets_read == packets_accepted + sum(excluded.values())
    manifest = dict(schema_version=SCHEMA, extractor_version=VERSION,
                    extractor_source_sha256=file_sha256(__file__), capture_id=capture_id,
                    capture_sha256=source_digest, capture_bytes=source.stat().st_size,
                    packets_read=packets_read, packets_accepted=packets_accepted,
                    excluded_packets=dict(sorted(excluded.items())), flow_count=count,
                    capture_metadata=packet_metadata, first_epoch_ns=first, last_epoch_ns=last,
                    feature_order=list(FEATURES), feature_semantics=FEATURES,
                    timing_basis="recorded PCAP epoch; timezone rendered UTC; clock accuracy unknown",
                    packet_reference_format="<capture_id>#packet=<original 1-based ordinal>; inclusive packet_ranges",
                    segmentation=dict(idle_ns=IDLE_NS, active_ns=ACTIVE_NS, direction="first_observed",
                                      closure="timeouts/eof; FIN/RST retained as flags, not session proof"),
                    labels="none; unmatched traffic is unknown", model_inference="pcap_unvalidated",
                    files={name: file_sha256(output / name) for name in ("flows.jsonl", "features.csv")})
    (output / "manifest.json").write_bytes(encode(manifest))
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(extract_capture(args.pcap, args.output), indent=2))


if __name__ == "__main__":
    main()
