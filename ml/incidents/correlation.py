"""Alert-seeded connected components over shared, explicitly linked sessions."""

from datetime import datetime
from pathlib import Path

from ml.pipeline.schema import digest, encode, validate
from ml.pipeline.store import file_sha256

SCHEMA = "nids-incident-v1"
POLICY = "same-capture-endpoints-shared-session-v1"
LIMITATIONS = [
    "FTP rule alerts require analyst review; grouping does not establish malicious intent or causation.",
    "Only alert-linked sessions and their observations are included; unrelated or later suppressed activity is not automatically added.",
    "No cross-capture correlation, temporal-only merging, IOC extraction or attack attribution.",
    "Capture clocks and original timezone remain unverified; PCAP ML stays pcap_unvalidated.",
]


def _endpoint_key(alert):
    if not alert.get("source") or not alert.get("destination"):
        raise ValueError("Alert endpoints are required for this correlation policy")
    return (alert["capture_id"], alert["source"]["ip"], alert["destination"]["ip"],
            alert["destination"]["port"], alert["protocol"])


def _sessions(event, by_id):
    """Follow explicit evidence only; reject cyclic or unsupported event graphs."""
    found, visiting = set(), set()

    def visit(row):
        identity = row["event_id"]
        if identity in visiting:
            raise ValueError("Cyclic event evidence cannot be correlated")
        visiting.add(identity)
        if row["event_type"] == "ftp_session":
            found.add(identity)
        else:
            refs = set(row["evidence_refs"])
            if row["session_ref"]:
                refs.add(row["session_ref"])
            for ref in sorted(refs):
                if ref in by_id:
                    visit(by_id[ref])
        visiting.remove(identity)

    visit(event)
    return found


def correlate(bundle):
    """Pure, order-independent grouping of one validated capture bundle.

    No alert means no incident. No temporal/endpoint-only heuristic is used.
    Creation/review timestamps belong to persistence, not the stable identity.
    """
    validate(bundle)
    by_id = {e["event_id"]: e for e in bundle["events"]}
    alerts = sorted((e for e in by_id.values() if e["category"] == "rule_alert"),
                    key=lambda e: e["event_id"])
    support = {a["event_id"]: _sessions(a, by_id) for a in alerts}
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
            observed_start=min(times, key=datetime.fromisoformat),
            observed_end=max(times, key=datetime.fromisoformat),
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
