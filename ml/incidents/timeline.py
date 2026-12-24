"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from ml.detection.pcap_time import canonical as _utc, epoch_ns
from . import _ftp_timeline_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__") and name != "_utc"})

def time_range(state, earliest=None, latest=None, *, basis, anchor=None):
    """Explicit open-ended bounds; exact means recorded timestamp, not wall-clock truth."""
    earliest, latest, anchor = _utc(earliest), _utc(latest), _utc(anchor)
    valid = {
        "exact_timestamp": earliest is not None and earliest == latest,
        "session_start_bound": earliest is None and latest is not None,
        "session_end_bound": earliest is not None and latest is None,
        "interval": earliest is not None and latest is not None,
        "unknown": earliest is None and latest is None and anchor is None,
    }
    if not valid.get(state, False):
        raise ValueError("Invalid timeline timing state/bounds")
    if earliest and latest and epoch_ns(earliest) > epoch_ns(latest):
        raise ValueError("Reversed timeline interval")
    return dict(state=state, earliest=earliest, latest=latest,
                timestamp=earliest if state == "exact_timestamp" else None,
                display_anchor=anchor or earliest or latest, basis=basis,
                precision="source_record_only; source resolution preserved; accuracy not certified",
                absolute_clock_accuracy="unverified", numeric_error_bound_seconds=None)


def temporal_relation(left, right):
    """Compare feasible ranges; a display tie never invents a temporal order."""
    if left["state"] == "unknown" or right["state"] == "unknown":
        return "indeterminate_unknown_time"
    if left["latest"] and right["earliest"]:
        if epoch_ns(left["latest"]) < epoch_ns(right["earliest"]):
            return "left_before_recorded_range"
    if right["latest"] and left["earliest"]:
        if epoch_ns(right["latest"]) < epoch_ns(left["earliest"]):
            return "right_before_recorded_range"
    if left["state"] == right["state"] == "exact_timestamp" and epoch_ns(left["timestamp"]) == epoch_ns(right["timestamp"]):
        return "indeterminate_equal_recorded_time"
    return "indeterminate_overlapping_or_touching_ranges"


def order_entries(entries):
    if len(entries) > _legacy.MAX_ENTRIES:
        raise ValueError(f"Timeline exceeds {_legacy.MAX_ENTRIES} entries; bounded query required (no truncation)")
    entries = sorted(entries, key=lambda e: (
        e["timing"]["display_anchor"] is None,
        epoch_ns(e["timing"]["display_anchor"]) if e["timing"]["display_anchor"] else 0,
        e["timeline_event_id"]))
    for index, entry in enumerate(entries):
        entry["display_index"] = index
    relationships = [dict(left=a["timeline_event_id"], right=b["timeline_event_id"],
                          relation=temporal_relation(a["timing"], b["timing"]))
                     for index, a in enumerate(entries) for b in entries[index + 1:]]
    return entries, relationships


class TimelineGenerator(_legacy.TimelineGenerator):
    def __new__(cls, repository):
        from ml.peelsight.web_auth_evidence import is_web_repository
        if cls is TimelineGenerator and is_web_repository(repository):
            from ml.peelsight import web_auth_adapters
            return web_auth_adapters.TimelineGenerator(repository)
        return super().__new__(cls)

    def generate(self, incident_id):
        investigation = self.investigator.investigate(incident_id)
        if "timestamp_resolution" not in investigation["capture"]:
            return super().generate(incident_id)
        if investigation["integrity"]["verified"] is not True:
            raise ValueError("Timeline requires verified incident evidence")
        incident = investigation["incident"]
        binding = dict(records_sha256=investigation["integrity"]["records_sha256"],
                       capture_sha256=investigation["integrity"]["capture_sha256"],
                       incident_context_sha256=digest({k: v for k, v in incident.items() if k not in MUTABLE}))
        # The existing observable extractor requires reply timestamps. Do not
        # invent those times (or modify its semantics) for a partially timed input.
        if any(e["event_type"] == "ftp_authentication_attempt" and e["timestamp"] is None
               for e in investigation["observations"]):
            observables = dict(candidates=[], integrity_reference=binding,
                               status="unavailable_incomplete_authentication_timing")
        else:
            observables = ObservableExtractor(self.investigator.repository).extract(incident_id)
        if binding != observables["integrity_reference"]:
            raise ValueError("Evidence changed between investigation and observable queries")
        provenance = dict(generator_version=GENERATOR, generator_source_sha256=file_sha256(Path(__file__)),
                          integrity_reference=binding, observable_collection_sha256=digest(observables))
        events = investigation["sessions"] + investigation["observations"] + investigation["alerts"] + investigation["pipeline_status"]
        by_id = {event["event_id"]: event for event in events}
        if set(by_id) != set(incident["related_event_ids"]):
            raise ValueError("Investigation event coverage mismatch")
        capture_id = investigation["capture"]["capture_id"]
        entries = []

        def add(event, variant, timing, description):
            sessions = _sessions(event, by_id)
            identity = dict(schema_version=SCHEMA, generator_version=GENERATOR,
                            incident_id=incident_id, source_event_id=event["event_id"], variant=variant)
            refs = {capture_id, *event["evidence_refs"]}
            for sid in sessions:
                refs.add(sid)
                refs.update(by_id[sid]["evidence_refs"])
            entries.append(dict(
                **identity, timeline_event_id="timeline-event:" + digest(identity),
                event_type=variant, category=event["category"], detection_source=event["detection_source"],
                description=description, timing=timing, source_event_ids=[event["event_id"]],
                related_session_ids=sorted(sessions),
                related_observable_ids=sorted(c["observable_id"] for c in observables["candidates"]
                                              if set(c["source_event_ids"]) & {event["event_id"], *event["evidence_refs"]}),
                observable_link_basis="same source event or direct supporting observation; not causal",
                evidence_refs=sorted(refs), capture_refs=[capture_id],
                source_timing=dict(timestamp=event["timestamp"], original_timestamp=event["original_timestamp"],
                                   original_timezone=event["original_timezone"], timing_basis=event["timing_basis"],
                                   clock_quality=event["clock_quality"],
                                   session_first_seen=event["details"].get("first_seen_utc"),
                                   session_last_seen=event["details"].get("last_seen_utc"),
                                   command_time_utc=event["details"].get("command_time_utc"),
                                   reply_time_utc=event["details"].get("reply_time_utc")),
                source_provenance=event["provenance"], provenance=provenance))

        for event in sorted(events, key=lambda e: e["event_id"]):
            sessions = _sessions(event, by_id)
            intervals = [(by_id[s]["details"].get("first_seen_utc"), by_id[s]["details"].get("last_seen_utc")) for s in sessions]
            valid = [(_utc(start), _utc(end)) for start, end in intervals if start and end]
            if any(epoch_ns(a) > epoch_ns(b) for a, b in valid):
                raise ValueError("Reversed source session interval")
            first = min((a for a, _ in valid), key=epoch_ns) if valid else None
            last = max((b for _, b in valid), key=epoch_ns) if valid else None
            if event["event_type"] == "ftp_session":
                if first and last:
                    add(event, "session_start_bound", time_range("session_start_bound", latest=first,
                        basis="first retained packet; actual session start may be earlier"),
                        "Session first observed; actual start may be earlier.")
                    add(event, "session_end_bound", time_range("session_end_bound", earliest=last,
                        basis="last retained packet; actual session end may be later"),
                        "Session last observed; actual end may be later.")
                    add(event, "session_observed_interval", time_range("interval", first, last,
                        basis="retained session coverage, not continuous activity or full session duration"),
                        "Recorded session observation window; activity throughout is not established.")
                else:
                    add(event, "session_timing_unknown", time_range("unknown", basis="insufficient session timing"),
                        "Session evidence retained; timing is insufficient.")
            elif (event["category"] != "pipeline_status" and event["timestamp"]
                  and event["timing_basis"] in ("reply_line_completion_capture_time", "capture_timestamp")):
                add(event, event["event_type"], time_range("exact_timestamp", event["timestamp"], event["timestamp"],
                    basis=event["timing_basis"] + "; exact only as recorded, not server action time"),
                    (f"FTP reply {event['details'].get('reply_code')} recorded; outcome {event['details'].get('outcome')}."
                     if event["event_type"] == "ftp_authentication_attempt" else
                     f"Rule match {event['detection_name']}; analyst review required."
                     if event["category"] == "rule_alert" else
                     f"Recorded observation {event['event_type']}; no causal finding."))
            elif first and last and event["category"] in ("observed_fact", "rule_alert"):
                add(event, event["event_type"], time_range("interval", first, last,
                    basis=event["timing_basis"] + "; supporting session bounds only; not exact event time"),
                    (f"Rule match {event['detection_name']} uses session timing proxy; analyst review required."
                     if event["category"] == "rule_alert" else "Observation supported within session bounds; exact timing unavailable."))
            else:
                add(event, event["event_type"], time_range("unknown", basis="insufficient event timing; no fallback timestamp invented"),
                    "Evidence/status retained; event timing is unknown.")
        entries, ordering = order_entries(entries)
        return dict(schema_version=SCHEMA, generator_version=GENERATOR, incident_id=incident_id,
                    timeline_id="timeline:" + digest(dict(incident_id=incident_id, generator=GENERATOR, binding=binding)),
                    entries=entries, pairwise_ordering=ordering, ordering_policy=ORDERING_POLICY,
                    display_order_is_temporal_assertion=False, integrity_reference=binding, provenance=provenance,
                    observable_refs=sorted(c["observable_id"] for c in observables["candidates"]),
                    observable_link_status=observables.get("status", "verified"),
                    capture=investigation["capture"], ml=dict(investigation["ml"]),
                    limitations=["Capture-clock accuracy, original timezone and numeric error bounds are unknown.",
                                 "Exact timestamps mean recorded capture observations only, never exact server-side action times.",
                                 "Session boundaries are open-ended bounds; coverage intervals do not prove continuous activity.",
                                 "Indeterminate ordering does not prove simultaneous/concurrent actions; display tie-breaks are presentation only.",
                                 "No causal reconstruction, malicious-intent conclusion, enrichment, AI or ATT&CK analysis."])
