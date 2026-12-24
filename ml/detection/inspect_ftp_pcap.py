"""Read-only plaintext FTP evidence check. Never prints or saves credentials.

Run: python ml/detection/inspect_ftp_pcap.py
Default input: data/pcap/bruteforce.pcap. Requires Scapy (used by CICFlowMeter).
Reassembles TCP payload segments, removes retransmission overlap, counts USER /
PASS commands and numeric reply codes. Replies are NOT paired to passwords.
Encrypted FTP, nonstandard ports, fragmented IP and incomplete captures need
further analysis. Counts are evidence, not ground-truth malicious-flow labels.
"""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re

if __package__:
    from .pcap_time import packet_seconds, utc
else:
    from pcap_time import packet_seconds, utc


def reassemble(segments):
    """Produce contiguous byte runs; exclude ambiguous conflicting/wrapped streams."""
    if not segments:
        return [], 0, 0, False
    ordered = sorted(segments, key=lambda item: item[0])
    if ordered[-1][0] - ordered[0][0] >= 2**31:
        return [], 0, 0, True
    chunks = []
    start, payload = ordered[0]
    buf = bytearray(payload)
    gaps = overlap_bytes = 0
    for seq, data in ordered[1:]:
        end = start + len(buf)
        if seq > end:
            chunks.append(bytes(buf))
            start, buf = seq, bytearray(data)
            gaps += 1
            continue
        overlap = min(len(data), max(0, end - seq))
        offset = seq - start
        if bytes(buf[offset:offset + overlap]) != data[:overlap]:
            return [], gaps, overlap_bytes, True
        overlap_bytes += overlap
        buf.extend(data[overlap:])
    chunks.append(bytes(buf))
    return chunks, gaps, overlap_bytes, False


def count_lines(chunks, client_direction):
    counts = Counter()
    for chunk in chunks:
        multiline = None
        # Only complete lines: never join bytes across a capture gap.
        for line in chunk.split(b"\n")[:-1]:
            line = line.rstrip(b"\r")
            if client_direction:
                match = re.match(rb"^(USER|PASS)(?:[ \t]|$)", line, re.IGNORECASE)
                if match:
                    counts[match[1].decode("ascii").upper()] += 1
            else:
                match = re.match(rb"^(\d{3})([ -])", line)
                if not match:
                    continue
                code, separator = match.groups()
                if multiline is not None:
                    if code == multiline and separator == b" ":
                        counts[code.decode("ascii")] += 1
                        multiline = None
                elif separator == b"-":
                    multiline = code
                else:
                    counts[code.decode("ascii")] += 1
    return counts


def inspect_records(records, *, packet_references=None):
    """Consume sanitized transport metadata and payloads; emit counts only."""
    active, sessions = {}, []
    total_bytes = 0
    for record_index, record in enumerate(records):
        src, dst, sport, dport, seq, flags, timestamp, payload = record
        client_direction = dport == 21
        key = (src, sport, dst, dport) if client_direction else (dst, dport, src, sport)
        opening_syn = client_direction and flags & 2 and not flags & 16
        session = active.get(key)
        if session is None or (opening_syn and session["syn_seq"] != seq):
            session = {"key": key, "syn_seq": seq if opening_syn else None,
                       "first": timestamp, "last": timestamp, "client": [], "server": [],
                       "packet_references": []}
            active[key] = session
            sessions.append(session)
        session["first"] = min(session["first"], timestamp)
        session["last"] = max(session["last"], timestamp)
        if packet_references is not None:
            session["packet_references"].append(packet_references[record_index])
        if payload:
            total_bytes += len(payload)
            if total_bytes > 64 * 1024 * 1024:
                raise ValueError("FTP payload exceeds this small diagnostic's 64 MiB limit")
            direction = "client" if client_direction else "server"
            session[direction].append(((seq + int(bool(flags & 2))) % 2**32, payload))
    rows = []
    for number, session in enumerate(sessions, 1):
        counts = Counter()
        gaps = overlaps = ambiguous = 0
        for direction in ("client", "server"):
            chunks, gap_count, overlap_count, excluded = reassemble(session[direction])
            gaps += gap_count
            overlaps += overlap_count
            ambiguous += int(excluded)
            counts.update(count_lines(chunks, direction == "client"))
        client, client_port, server, server_port = session["key"]
        span = session["last"] - session["first"]
        rows.append({
            "session": number, "client_ip": client, "client_port": client_port,
            "server_ip": server, "server_port": server_port,
            "first_seen_utc": utc(session["first"]),
            "last_seen_utc": utc(session["last"]),
            "duration_seconds": format(span, "f") if isinstance(span, Decimal) else round(span, 6),
            "USER_commands": counts["USER"], "PASS_commands": counts["PASS"],
            "reply_331_password_required": counts["331"],
            "reply_530_not_logged_in": counts["530"],
            "reply_230_logged_in": counts["230"],
            "reply_421_service_closing": counts["421"],
            "all_reply_codes": json.dumps({k: v for k, v in sorted(counts.items()) if k.isdigit()}),
            "capture_gaps": gaps, "overlap_bytes_removed": overlaps,
            "ambiguous_directions_excluded": ambiguous,
            "opening_syn_missing": int(session["syn_seq"] is None),
        })
        if packet_references is not None:
            rows[-1]["packet_references"] = session["packet_references"]
    return rows


def read_capture(path, stats):
    try:
        from scapy.all import IP, IPv6, TCP, PcapReader
    except ImportError:
        raise SystemExit("Scapy is missing in this environment. Activate the same venv used by CICFlowMeter.")
    with PcapReader(str(path)) as packets:
        stats["timestamp_fraction_digits"] = 9 if packets.nano else 6
        for packet in packets:
            stats["packets_read"] += 1
            if TCP not in packet:
                continue
            tcp = packet[TCP]
            if (tcp.sport == 21) == (tcp.dport == 21):
                continue
            ip = packet.getlayer(IP) or packet.getlayer(IPv6)
            if ip is None:
                continue
            stats["ftp_control_packets"] += 1
            yield (str(ip.src), str(ip.dst), int(tcp.sport), int(tcp.dport),
                   int(tcp.seq), int(tcp.flags), packet_seconds(packet, packets.nano), bytes(tcp.payload))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, default=Path("data/pcap/bruteforce.pcap"))
    args = parser.parse_args()
    if not args.pcap.is_file():
        parser.error(f"Missing capture: {args.pcap}")
    stats = Counter()
    rows = inspect_records(read_capture(args.pcap, stats))
    totals = {name: sum(row[name] for row in rows) for name in (
        "USER_commands", "PASS_commands", "reply_331_password_required", "reply_530_not_logged_in",
        "reply_230_logged_in", "reply_421_service_closing", "capture_gaps",
        "overlap_bytes_removed", "ambiguous_directions_excluded", "opening_syn_missing")}
    pairs = defaultdict(Counter)
    for row in rows:
        pair = pairs[(row["client_ip"], row["server_ip"])]
        pair["sessions"] += 1
        for name in ("PASS_commands", "reply_530_not_logged_in", "reply_230_logged_in"):
            pair[name] += row[name]
    digest = hashlib.sha256()
    with args.pcap.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    output = Path("ml/results/ftp_capture_check") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    output.mkdir(parents=True, exist_ok=False)
    with (output / "sessions.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]) if rows else ["session"])
        writer.writeheader()
        writer.writerows(rows)
    report = {"capture": str(args.pcap.resolve()), "sha256": digest.hexdigest(),
              "packets": dict(stats), "sessions": len(rows), "totals": totals,
              "limits": ["Plaintext TCP port 21 only; no IP-fragment reassembly.",
                         "530 means not logged in; responses are not matched to individual PASS commands.",
                         "Incomplete capture lines, encrypted traffic and excluded ambiguous streams can reduce counts.",
                         "Repeated login activity is not by itself proof of malicious intent or a flow-level ground-truth label.",
                         "No usernames, passwords, payload text or password-derived hashes are saved."]}
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("FTP CAPTURE EVIDENCE (credentials omitted)")
    print("Packets read:", stats["packets_read"], "| FTP control sessions:", len(rows))
    for name, count in totals.items():
        print(f"{name}: {count}")
    print("\nCLIENT -> SERVER SUMMARY")
    for (client, server), counts in sorted(pairs.items()):
        print(f"{client} -> {server}: sessions={counts['sessions']}, PASS={counts['PASS_commands']}, "
              f"530={counts['reply_530_not_logged_in']}, 230={counts['reply_230_logged_in']}")
    print("\nSaved:", output)
    print("530 means 'not logged in'; these counts are evidence, not automatic attack labels.")


if __name__ == "__main__":
    main()
