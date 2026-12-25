"""PCAP -> existing FTP evidence/rules -> linked JSON store. No ML inference.

Run: python -m ml.pipeline.offline --pcap data/pcap/bruteforce.pcap
    --output /tmp/nids-evidence-demo
"""

import argparse
from collections import Counter
from decimal import Decimal
from importlib.metadata import version
import json
from pathlib import Path
import platform
import struct

from ml.detection import pcap_time
from ml.detection import ftp_attempt_rule as attempts
from ml.detection import ftp_login_rule as session_rule
from ml.detection import inspect_ftp_pcap as inspector
from ml.peelsight.capture import LINK_TYPES, MAGIC
from .schema import SCHEMA, PIPELINE, make_event, validate
from .store import DirectoryStore, file_sha256

ROOT = Path(__file__).resolve().parents[2]
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_PACKETS = 100_000
MAX_FTP_PAYLOAD_BYTES = 4 * 1024 * 1024
ML_STATUS = dict(status="pcap_unvalidated", available=False, inference_attempted=False,
                 model_reference="historical-rf-standalone-v1", prediction=None, attack_score=None)


def _pcap_header(stream):
    header = stream.read(24)
    if len(header) != 24 or header[:4] not in MAGIC:
        raise ValueError("Incomplete or unsupported classic PCAP header")
    endian, scale = MAGIC[header[:4]]
    major, minor, snaplen, link = struct.unpack(endian + "HH8xII", header[4:])
    if (major, minor) != (2, 4) or not 0 < snaplen <= MAX_CAPTURE_BYTES or link not in LINK_TYPES:
        raise ValueError("Unsupported PCAP version, snap length or link type")
    return endian, scale, snaplen, link


def _pcap_records(stream, endian, scale, snaplen):
    """Consume fully before publishing results. Keep original offline clock order."""
    count = 0
    while record := stream.read(16):
        if len(record) != 16:
            raise ValueError("Incomplete PCAP packet header")
        seconds, fraction, captured, wire = struct.unpack(endian + "IIII", record)
        if fraction >= 1_000_000_000 // scale or not 0 < captured <= snaplen or captured != wire:
            raise ValueError("Invalid or truncated PCAP packet length or timestamp")
        payload = stream.read(captured)
        if len(payload) != captured:
            raise ValueError("Incomplete PCAP packet payload")
        count += 1
        if count > MAX_PACKETS:
            raise ValueError("Capture exceeds 100,000 packet limit")
        yield seconds * pcap_time.NS + fraction * scale, payload


def _validate_container(path):
    """Scapy tolerates short reads. Check framing first, retaining offline clock order."""
    with path.open("rb") as stream:
        endian, scale, snaplen, _ = _pcap_header(stream)
        return sum(1 for _ in _pcap_records(stream, endian, scale, snaplen))


def process_capture(pcap):
    """Return a JSON-compatible bundle. The raw capture is read-only.

    Bounded in-memory processing intentionally matches existing diagnostic limits.
    Packet references are one-based original capture ordinals, not FTP-only indexes.
    """
    pcap = Path(pcap).resolve()
    if pcap.stat().st_size > MAX_CAPTURE_BYTES:
        raise ValueError("Capture exceeds 16 MiB offline pipeline limit")
    original_digest = file_sha256(pcap)
    expected_packets = _validate_container(pcap)
    capture_id = "capture:sha256:" + original_digest
    stats, records, packets = Counter(), [], []
    payload_bytes = 0
    for record in inspector.read_capture(pcap, stats):
        if stats["packets_read"] > MAX_PACKETS:
            raise ValueError("Capture exceeds 100,000 packet limit")
        payload_bytes += len(record[7])
        if payload_bytes > MAX_FTP_PAYLOAD_BYTES:
            raise ValueError("FTP payload exceeds existing 4 MiB attempt-parser limit")
        records.append(record)
        src, dst, sport, dport, seq, flags, timestamp, payload = record
        packets.append(dict(packet_index=stats["packets_read"],
                            packet_ref=f"{capture_id}#packet={stats['packets_read']}",
                            timestamp=pcap_time.utc(timestamp), timestamp_epoch_seconds=format(timestamp, "f"),
                            timestamp_epoch_ns=int(timestamp * pcap_time.NS),
                            source=dict(ip=src, port=sport), destination=dict(ip=dst, port=dport),
                            protocol="TCP", sequence=seq, flags=flags, payload_bytes=len(payload)))
    if stats["packets_read"] > MAX_PACKETS:
        raise ValueError("Capture exceeds 100,000 packet limit")
    if stats["packets_read"] != expected_packets:
        raise ValueError("Decoded packet count disagrees with PCAP container")
    if file_sha256(pcap) != original_digest:
        raise ValueError("Capture changed during processing")
    digits = stats.pop("timestamp_fraction_digits")
    packet_refs = [p["packet_ref"] for p in packets]
    packet_by_ref = {p["packet_ref"]: p for p in packets}
    sessions = inspector.inspect_records(records, packet_references=packet_refs)
    observations, excluded, count = attempts.extract(records)
    if count != len(sessions):
        raise ValueError("Session parsers disagree; refuse ambiguous cross-parser evidence links")
    session_by_number = {row["session"]: row for row in sessions}
    for observed in observations:
        row = session_by_number[observed["session"]]
        endpoints = ("client_ip", "client_port", "server_ip", "server_port")
        if (any(observed[key] != row[key] for key in endpoints)
                or not (pcap_time.epoch_ns(row["first_seen_utc"])
                        <= pcap_time.epoch_ns(observed["command_time_utc"])
                        <= pcap_time.epoch_ns(observed["reply_time_utc"])
                        <= pcap_time.epoch_ns(row["last_seen_utc"]))):
            raise ValueError("Session parsers disagree on endpoints/timing; evidence links refused")
    source_files = [Path(__file__), Path(inspector.__file__), Path(attempts.__file__),
                    Path(session_rule.__file__), Path(pcap_time.__file__), Path(__file__).with_name("schema.py"),
                    Path(__file__).with_name("store.py")]
    provenance = dict(pipeline_version=PIPELINE, python=platform.python_version(), scapy=version("scapy"),
                      source_sha256={str(p.relative_to(ROOT)): file_sha256(p) for p in source_files},
                      timing_source="Exact PCAP epoch timestamps; source timezone not recorded")
    events = []

    def event(**kwargs):
        row = make_event(capture_id=capture_id, provenance=provenance, **kwargs)
        events.append(row)
        return row["event_id"]

    session_ids, attempt_ids = {}, {}
    for row in sessions:
        details = {k: v for k, v in row.items() if k != "packet_references"}
        session_ids[row["session"]] = event(
            event_type="ftp_session", category="observed_fact", detection_source="observed_fact",
            detection_name="FTP_SESSION_OBSERVATIONS", timestamp=row["last_seen_utc"],
            original_timestamp=max((packet_by_ref[ref]["timestamp_epoch_seconds"]
                                    for ref in row["packet_references"]), key=Decimal),
            timing_basis="session_last_observed_packet", source=dict(ip=row["client_ip"], port=row["client_port"]),
            destination=dict(ip=row["server_ip"], port=row["server_port"]), protocol="FTP/TCP",
            evidence_refs=row["packet_references"], details=details)
    for observed in observations:
        sid = session_ids[observed["session"]]
        attempt_ids[observed["event_id"]] = event(
            event_type="ftp_authentication_attempt", category="observed_fact", detection_source="observed_fact",
            detection_name="FTP_PASS_REPLY_PAIR", timestamp=observed["reply_time_utc"],
            original_timestamp=observed["reply_timestamp"], timing_basis="reply_line_completion_capture_time",
            source=dict(ip=observed["client_ip"], port=observed["client_port"]),
            destination=dict(ip=observed["server_ip"], port=observed["server_port"]), protocol="FTP/TCP",
            session_ref=sid, evidence_refs=[sid],
            details={k: v for k, v in observed.items() if k not in ("event_id", "session")})
    for exclusion in excluded:
        sid = session_ids[exclusion["session"]]
        event(event_type="ftp_pairing_excluded", category="pipeline_status", detection_source="pipeline",
              detection_name="FTP_PAIRING_UNAVAILABLE", session_ref=sid, evidence_refs=[sid],
              details=dict(status="excluded", reason=exclusion["reason"]))
    for alert in attempts.evaluate(observations):
        event(event_type="rule_alert", category="rule_alert", detection_source="rule",
              detection_name=alert["rule_id"], timestamp=alert["alert_time_utc"],
              timing_basis="reply_line_completion_capture_time", protocol="FTP/TCP",
              source=dict(ip=alert["client_ip"], port=None),
              destination=dict(ip=alert["server_ip"], port=alert["server_port"]),
              evidence_refs=[attempt_ids[ref] for ref in alert["evidence_event_ids"]],
              details=dict(status="NEEDS_REVIEW", threshold=5, window_seconds=60,
                           interpretation="Repeated PASS/530 rejections; malicious intent not established"))
    # evaluate() needs parsed times; reuse its existing rule without a CSV roundtrip.
    parsed = [dict(row, start=session_rule.parse_time(row["first_seen_utc"]),
                   end=session_rule.parse_time(row["last_seen_utc"])) for row in sessions]
    _, alerts = session_rule.evaluate(parsed)
    for alert in alerts:
        event(event_type="rule_alert", category="rule_alert", detection_source="rule",
              detection_name=alert["rule_id"], timestamp=alert["alert_time_utc"],
              timing_basis="session_end_proxy", protocol="FTP/TCP",
              source=dict(ip=alert["client_ip"], port=None),
              destination=dict(ip=alert["server_ip"], port=int(alert["server_port"])),
              evidence_refs=[session_ids[int(n)] for n in alert["evidence_session_ids"].split(";")],
              details=dict(status="NEEDS_REVIEW", threshold=5, window_seconds=60,
                           window_start_utc=alert["window_start_utc"],
                           interpretation="Qualifying session counts; PASS and 530 co-occurrence is not explicit pairing"))
    event(event_type="ml_unavailable", category="pipeline_status", detection_source="ml",
          detection_name="PCAP_ML_COMPATIBILITY_GATE", evidence_refs=[capture_id], details=dict(ML_STATUS))
    if not records:
        event(event_type="unsupported_traffic", category="pipeline_status", detection_source="pipeline",
              detection_name="NO_SUPPORTED_FTP_CONTROL_TRAFFIC", evidence_refs=[capture_id],
              details=dict(status="no_supported_traffic", interpretation="Not evidence of benign traffic"))
    bundle = dict(schema_version=SCHEMA, pipeline_version=PIPELINE,
                  capture=dict(capture_id=capture_id, sha256=original_digest,
                               original_path=str(pcap), size_bytes=pcap.stat().st_size,
                               stored_reference="capture.pcap", source_timezone=None,
                               timestamp_resolution="nanoseconds" if digits == 9 else "microseconds",
                               timing_source="PCAP epoch; original timezone unavailable",
                               packet_statistics=dict(stats)),
                  packets=packets, events=events, ml=dict(ML_STATUS),
                  summary=dict(sessions=len(sessions), attempts=len(observations),
                               pairing_excluded_sessions=len(excluded),
                               rule_alerts=sum(e["category"] == "rule_alert" for e in events)),
                  limitations=["Plaintext FTP/TCP port 21 only; no IP-fragment reassembly or TCP wrap support.",
                               "Whole-session exclusions on ambiguous/incomplete pairing; absence of alerts is not benign classification.",
                               "Capture clock unverified; timestamps retain source resolution.",
                               "One alert per rule/endpoint pair/capture; slow failures can evade 60-second rules.",
                               "No credentials in JSON; raw capture retains original sensitive payloads.",
                               "No incidents, IOCs, hypotheses, model predictions or causal conclusions generated."])
    return validate(bundle)


def run(pcap, output):
    store = DirectoryStore(output)
    if store.directory.exists():
        raise FileExistsError("Output already exists; choose a new directory")
    bundle = process_capture(pcap)
    store.save(bundle, pcap)
    return store.load()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        bundle = run(args.pcap, args.output)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(dict(capture_id=bundle["capture"]["capture_id"], **bundle["summary"],
                          event_count=len(bundle["events"]), ml_status=bundle["ml"]["status"],
                          output=str(args.output.resolve())), indent=2))


if __name__ == "__main__":
    main()
