"""Allowlisted contextual values from freshly verified incident observations only."""

from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import re

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from .investigation import Investigator
from .repository import MUTABLE

SCHEMA = "nids-observables-v1"
EXTRACTOR = "incident-observed-fields-v1"


def normalize(kind, value):
    """Normalize a typed field, without DNS, reputation, inference or text scraping."""
    if kind == "ip_address":
        if not isinstance(value, str) or "%" in value:
            raise ValueError("Expected an unscoped IP address")
        return ipaddress.ip_address(value.strip()).compressed.lower()
    if kind in ("port", "ftp_reply_code"):
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            raise ValueError("Expected an integer network field")
        if isinstance(value, str) and (not value.strip().isascii() or not value.strip().isdecimal()):
            raise ValueError("Expected decimal digits")
        number = int(value)
        lower, upper = (0, 65535) if kind == "port" else (100, 599)
        if not lower <= number <= upper:
            raise ValueError("Network field is outside its valid range")
        return number
    if kind == "protocol":
        if not isinstance(value, str) or value.strip().upper() not in ("FTP/TCP", "TCP", "UDP", "FTP"):
            raise ValueError("Unsupported structured protocol label")
        return value.strip().upper()
    if kind == "ftp_authentication_outcome":
        if value not in ("failure", "success", "other"):
            raise ValueError("Unsupported recorded authentication outcome")
        return value
    if kind == "session_identifier":
        if not isinstance(value, str) or re.fullmatch(r"event:[0-9a-f]{64}", value) is None:
            raise ValueError("Expected an observed session event ID")
        return value
    raise ValueError("Unsupported observable type")


def _utc(value):
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("Observation time requires a timezone")
    return result.astimezone(timezone.utc).isoformat()


class ObservableExtractor:
    """Public extraction accepts a repository, never a user-supplied 'verified' flag."""

    def __init__(self, repository):
        self.investigator = Investigator(repository)

    def extract(self, incident_id):
        result = self.investigator.investigate(incident_id)
        if result["integrity"]["verified"] is not True:
            raise ValueError("Observable extraction requires verified incident evidence")
        incident = result["incident"]
        sessions = {s["event_id"]: s for s in result["sessions"]}
        packets = {p["packet_ref"] for p in result["packets"]}
        source_ids = set(incident["related_event_ids"])
        capture_id = result["capture"]["capture_id"]
        integrity = dict(records_sha256=result["integrity"]["records_sha256"],
                         capture_sha256=result["integrity"]["capture_sha256"],
                         incident_context_sha256=digest({k: v for k, v in incident.items() if k not in MUTABLE}))
        provenance = dict(extractor_version=EXTRACTOR, extractor_source_sha256=file_sha256(Path(__file__)),
                          integrity_reference=integrity, source_evidence_schema="nids-evidence-v1")
        grouped, omissions = {}, []

        def add(event, session, kind, raw, field, first, last, time_basis, role=None):
            try:
                value = normalize(kind, raw)
            except (ValueError, TypeError):
                omissions.append(dict(event_id=event["event_id"], field=field, reason="unsupported_or_invalid_typed_value"))
                return
            key = encode([kind, value])
            if key not in grouped:
                identity = dict(schema_version=SCHEMA, extractor_version=EXTRACTOR,
                                incident_id=incident_id, observable_type=kind, normalized_value=value)
                grouped[key] = dict(
                    **identity, observable_id="observable:" + digest(identity), status="observed",
                    classification="ioc_candidate", maliciousness="not_assessed", confidence=None,
                    raw_values={}, occurrences=[], source_event_ids=set(), source_session_ids=set(),
                    source_evidence_refs=set(), protocols=set(), endpoint_roles=set(),
                    capture_refs=[capture_id], provenance=provenance)
            candidate = grouped[key]
            candidate["raw_values"][encode(raw)] = raw
            candidate["source_event_ids"].add(event["event_id"])
            candidate["source_session_ids"].add(session["event_id"])
            candidate["source_evidence_refs"].update([capture_id, session["event_id"], *session["evidence_refs"], *event["evidence_refs"]])
            if event["protocol"]:
                candidate["protocols"].add(event["protocol"])
            if role:
                candidate["endpoint_roles"].add(role)
            candidate["occurrences"].append(dict(
                source_event_id=event["event_id"], source_session_id=session["event_id"],
                field=field, raw_value=raw, first_observed=first, last_observed=last,
                timestamp_basis=time_basis, support_granularity="session",
                clock_quality=event["clock_quality"], original_timezone=event["original_timezone"],
                source_evidence_refs=sorted({capture_id, session["event_id"], *session["evidence_refs"], *event["evidence_refs"]})))

        for event in sorted(result["sessions"] + result["observations"], key=lambda e: e["event_id"]):
            if event["category"] != "observed_fact" or event["event_id"] not in source_ids:
                continue
            if event["event_type"] not in ("ftp_session", "ftp_authentication_attempt"):
                continue
            sid = event["event_id"] if event["event_type"] == "ftp_session" else event["session_ref"]
            session = sessions.get(sid)
            if (session is None or sid not in incident["related_session_ids"]
                    or session["category"] != "observed_fact" or session["capture_id"] != capture_id
                    or not session["evidence_refs"]
                    or not set(session["evidence_refs"]) <= packets
                    or event["capture_id"] != capture_id):
                omissions.append(dict(event_id=event["event_id"], reason="insufficient_session_packet_provenance"))
                continue
            if event["event_type"] == "ftp_session":
                first, last = _utc(event["details"]["first_seen_utc"]), _utc(event["details"]["last_seen_utc"])
                time_basis = "session_interval_bounds; not exact sightings of each field"
            else:
                first = last = _utc(event["timestamp"])
                time_basis = event["timing_basis"]
            for role in ("source", "destination"):
                endpoint = event[role] or {}
                for field, kind in (("ip", "ip_address"), ("port", "port")):
                    if endpoint.get(field) is not None:
                        add(event, session, kind, endpoint[field], f"{role}.{field}", first, last, time_basis, role)
            if event["protocol"]:
                add(event, session, "protocol", event["protocol"], "protocol", first, last, time_basis)
            add(event, session, "session_identifier", sid,
                "event_id" if event["event_type"] == "ftp_session" else "session_ref", first, last, time_basis)
            if event["event_type"] == "ftp_authentication_attempt":
                for field, kind in (("reply_code", "ftp_reply_code"), ("outcome", "ftp_authentication_outcome")):
                    if field in event["details"]:
                        add(event, session, kind, event["details"][field], f"details.{field}", first, last, time_basis)
        candidates = []
        for key in sorted(grouped):
            candidate = grouped[key]
            candidate["raw_values"] = [candidate["raw_values"][k] for k in sorted(candidate["raw_values"])]
            for field in ("source_event_ids", "source_session_ids", "source_evidence_refs", "protocols", "endpoint_roles"):
                candidate[field] = sorted(candidate[field])
            candidate["occurrences"].sort(key=lambda item: encode(item))
            candidate["first_observed"] = min(o["first_observed"] for o in candidate["occurrences"])
            candidate["last_observed"] = max(o["last_observed"] for o in candidate["occurrences"])
            candidate["timestamp_basis"] = sorted({o["timestamp_basis"] for o in candidate["occurrences"]})
            candidate["original_capture_reference"] = dict(capture_id=capture_id, sha256=result["capture"]["sha256"],
                                                           original_path=result["capture"]["original_path"], stored_reference="capture.pcap")
            candidates.append(candidate)
        return dict(schema_version=SCHEMA, extractor_version=EXTRACTOR, incident_id=incident_id,
                    candidates=candidates, omissions=omissions, integrity_reference=integrity,
                    ml=dict(result["ml"]), provenance=provenance,
                    limitations=["Observed values and context only; no maliciousness, reputation, attribution or ATT&CK assessment.",
                                 "Endpoint/session time ranges are interval bounds; reply values use recorded line-completion times.",
                                 "Only allowlisted structured observed fields are extracted; no free-text, hostname, credential or payload scanning.",
                                 "Source evidence is session-granular; exact reply packet attribution is not available in the current event schema."])
