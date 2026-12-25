"""Versioned JSON envelope and integrity/link checks; no incident interpretation."""

from datetime import datetime
import hashlib
import json

from ml.detection.pcap_time import epoch_ns, iso_ns, NS

SCHEMA = "nids-evidence-v1"
PIPELINE = "offline-ftp-evidence-v1"


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def make_event(*, capture_id, event_type, category, detection_source,
               detection_name, timestamp=None, timing_basis="not_applicable",
               original_timestamp=None,
               source=None, destination=None, protocol=None, session_ref=None,
               evidence_refs=(), details=None, provenance=None):
    event = dict(schema_version=SCHEMA, capture_id=capture_id,
                 event_type=event_type, category=category,
                 detection_source=detection_source, detection_name=detection_name,
                 timestamp=timestamp, original_timestamp=original_timestamp,
                 original_timezone=None,
                 timing_basis=timing_basis,
                 clock_quality="capture_clock_unverified" if timestamp else "not_applicable",
                 source=source, destination=destination, protocol=protocol,
                 session_ref=session_ref, flow_ref=None, severity=None, confidence=None,
                 evidence_refs=list(evidence_refs), details=details or {},
                 provenance=provenance or {})
    event["event_id"] = "event:" + digest(event)
    return event


def validate(bundle):
    """Reject damaged identity, dangling links, or invented ML results on reload."""
    if bundle.get("schema_version") != SCHEMA or bundle.get("pipeline_version") != PIPELINE:
        raise ValueError("Unsupported bundle schema/pipeline version")
    capture = bundle["capture"]
    capture_id = "capture:sha256:" + capture["sha256"]
    if capture["capture_id"] != capture_id:
        raise ValueError("Capture identity mismatch")
    digits = None
    if "timestamp_resolution" in capture:
        digits = {"microseconds": 6, "nanoseconds": 9}.get(capture["timestamp_resolution"])
        if not digits:
            raise ValueError("Unknown PCAP timestamp resolution")
    events = bundle["events"]
    for packet in bundle["packets"]:
        if digits:
            stamp = packet.get("timestamp_epoch_ns")
            if type(stamp) is not int or not 0 <= stamp < (1 << 32) * NS:
                raise ValueError("Invalid PCAP epoch")
            seconds, fraction = divmod(stamp, NS)
            if ((digits == 6 and fraction % 1000)
                    or packet.get("timestamp_epoch_seconds") != f"{seconds}." + f"{fraction:09d}"[:digits]
                    or packet.get("timestamp") != iso_ns(stamp, digits)):
                raise ValueError("Inconsistent packet timestamps")
        elif "timestamp_epoch_ns" in packet:
            raise ValueError("Missing timestamp resolution")
        index = packet["packet_index"]
        if (not isinstance(index, int) or isinstance(index, bool) or index < 1
                or index > capture["packet_statistics"].get("packets_read", 0)):
            raise ValueError("Invalid original capture packet index")
        if packet["packet_ref"] != f"{capture_id}#packet={index}":
            raise ValueError("Packet evidence identity mismatch")
    packet_refs = {f"{capture_id}#packet={p['packet_index']}" for p in bundle["packets"]}
    if len(packet_refs) != len(bundle["packets"]):
        raise ValueError("Duplicate packet indexes")
    ids = {e["event_id"] for e in events}
    if len(ids) != len(events):
        raise ValueError("Duplicate event IDs")
    refs = ids | packet_refs | {capture_id}
    by_id = {e["event_id"]: e for e in events}
    ml_events = []
    for event in events:
        content = {k: v for k, v in event.items() if k != "event_id"}
        if event["event_id"] != "event:" + digest(content):
            raise ValueError("Event identity mismatch")
        if event["schema_version"] != SCHEMA or event["capture_id"] != capture_id:
            raise ValueError("Event schema/capture mismatch")
        if event["timestamp"] is not None:
            if digits:
                epoch_ns(event["timestamp"])
            elif datetime.fromisoformat(event["timestamp"]).tzinfo is None:
                raise ValueError("Event timestamps require timezone information")
        if any(ref not in refs for ref in event["evidence_refs"]):
            raise ValueError("Dangling evidence reference")
        if event["session_ref"] is not None:
            session = by_id.get(event["session_ref"], {})
            if session.get("event_type") != "ftp_session":
                raise ValueError("Invalid session reference")
        if event["category"] == "rule_alert":
            if event["detection_source"] != "rule" or not event["evidence_refs"]:
                raise ValueError("Rule alerts require explicit evidence")
            if any(by_id.get(ref, {}).get("category") != "observed_fact" for ref in event["evidence_refs"]):
                raise ValueError("Rule alerts must reference observed events")
        elif event["category"] == "observed_fact":
            if event["detection_source"] != "observed_fact":
                raise ValueError("Observed facts cannot be predictions")
        elif event["category"] != "pipeline_status":
            raise ValueError("This pipeline does not generate predictions, hypotheses or analyst decisions")
        if event["event_type"] == "ftp_session" and any(ref not in packet_refs for ref in event["evidence_refs"]):
            raise ValueError("Session evidence must reference original packets")
        if event["detection_source"] == "ml":
            ml_events.append(event)
    if bundle["ml"] != dict(status="pcap_unvalidated", available=False, inference_attempted=False,
                            model_reference="historical-rf-standalone-v1", prediction=None, attack_score=None):
        raise ValueError("PCAP ML must remain blocked without predictions")
    if (len(ml_events) != 1 or ml_events[0]["category"] != "pipeline_status"
            or ml_events[0]["event_type"] != "ml_unavailable"
            or ml_events[0]["details"] != bundle["ml"]):
        raise ValueError("Exactly one blocked ML status event is required")
    return bundle
