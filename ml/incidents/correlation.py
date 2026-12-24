"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from ml.detection.pcap_time import epoch_ns
from . import _ftp_correlation_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__")})

def correlate(bundle):
    if bundle.get("pipeline_version") == "web-auth-evidence-v1":
        from ml.peelsight.web_auth_evidence import correlate_web
        return correlate_web(bundle)
    if "timestamp_resolution" not in bundle["capture"]:
        return _legacy.correlate(bundle)
    return _correlate_exact(bundle)

def _sessions(event, by_id):
    if event.get("event_type") == "web_auth_session":
        return {event["event_id"]}
    if event.get("protocol") == "HTTP":
        result = set()
        for ref in event["evidence_refs"]:
            if ref in by_id:
                result.update(_sessions(by_id[ref], by_id))
        return result
    return _legacy._sessions(event, by_id)


def _correlate_exact(bundle):
    """Pure, order-independent grouping of one validated capture bundle.

    No alert means no incident. No temporal/endpoint-only heuristic is used.
    Creation/review timestamps belong to persistence, not the stable identity.
    """
    validate(bundle)
    by_id = {e["event_id"]: e for e in bundle["events"]}
    alerts = sorted((e for e in by_id.values() if e["category"] == "rule_alert"),
                    key=lambda e: e["event_id"])
    support = {a["event_id"]: _legacy._sessions(a, by_id) for a in alerts}
    for alert in alerts:
        if not support[alert["event_id"]]:
            raise ValueError("Alert has no supported session evidence")
        key = _endpoint_key(alert)
        for sid in support[alert["event_id"]]:
            if _endpoint_key(by_id[sid]) != key:
                raise ValueError("Alert/session endpoint context disagrees")
    # Connected components are supported by explicit shared-session edges.
    remaining = {a["event_id"] for a in alerts}
    components = []
    while remaining:
        seed = min(remaining)
        remaining.remove(seed)
        component, pending = {seed}, [seed]
        while pending:
            current = pending.pop()
            neighbors = [other for other in sorted(remaining)
                         if _endpoint_key(by_id[current]) == _endpoint_key(by_id[other])
                         and support[current] & support[other]]
            remaining.difference_update(neighbors)
            component.update(neighbors)
            pending.extend(neighbors)
        components.append(component)
    incidents = []
    for component in components:
        sessions = set().union(*(support[a] for a in component))
        members = set(component) | sessions
        members.update(e["event_id"] for e in by_id.values()
                       if e["session_ref"] in sessions and e["category"] in ("observed_fact", "pipeline_status"))
        pending = list(members)
        while pending:
            row = by_id[pending.pop()]
            for ref in row["evidence_refs"]:
                if ref in by_id and ref not in members:
                    members.add(ref)
                    pending.append(ref)
        related = [by_id[i] for i in sorted(members)]
        references = sorted({ref for e in related for ref in e["evidence_refs"]} |
                            {bundle["capture"]["capture_id"]})
        times = [e["timestamp"] for e in related if e["timestamp"]]
        times += [by_id[s]["details"]["first_seen_utc"] for s in sessions]
        endpoints = {encode(endpoint): endpoint for e in related
                     for endpoint in (e["source"], e["destination"]) if endpoint is not None}
        identity = dict(schema_version=SCHEMA, policy=POLICY,
                        capture_id=bundle["capture"]["capture_id"], alert_ids=sorted(component))
        edges = []
        for left in sorted(component):
            for right in sorted(component):
                if left < right and support[left] & support[right]:
                    edges.append(dict(relationship="shared_session_evidence", left=left, right=right,
                                      supporting_session_ids=sorted(support[left] & support[right])))
        incidents.append(dict(
            schema_version=SCHEMA, incident_id="incident:" + digest(identity),
            status="OPEN", created_at=None, updated_at=None, lifecycle_history=[],
            observed_start=min(times, key=epoch_ns),
            observed_end=max(times, key=epoch_ns),
            capture_refs=[bundle["capture"]["capture_id"]], related_event_ids=sorted(members),
            alert_ids=sorted(component), related_session_ids=sorted(sessions),
            evidence_refs=references, involved_endpoints=[endpoints[k] for k in sorted(endpoints)],
            detection_sources=sorted({e["detection_source"] for e in related}),
            detection_names=sorted({by_id[a]["detection_name"] for a in component}),
            correlations=dict(category="correlation", policy=POLICY, edges=edges,
                              alert_session_links=[dict(alert_id=a, session_ids=sorted(support[a]))
                                                   for a in sorted(component)],
                              interpretation="Shared observed session context; no causal conclusion"),
            hypotheses=[], analyst_decisions=[], ml=dict(bundle["ml"]), limitations=list(LIMITATIONS),
            provenance=dict(correlation_source_sha256=file_sha256(Path(__file__)),
                            evidence_schema_version=bundle["schema_version"],
                            pipeline_version=bundle["pipeline_version"])))
    return sorted(incidents, key=lambda i: i["incident_id"])
