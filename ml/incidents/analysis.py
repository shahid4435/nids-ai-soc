"""Deterministic evidence-grounded analysis; no LLM, enrichment or response."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from ml.pipeline.schema import digest
from ml.pipeline.store import file_sha256
from .correlation import _sessions
from .investigation import Investigator
from .observables import ObservableExtractor
from .repository import MUTABLE
from .timeline import TimelineGenerator

SCHEMA = "nids-analysis-v1"
ENGINE = "ftp-evidence-patterns-v1"
KNOWN_RULES = {"FTP_PASS_FAILURE_BURST_V1", "FTP_LOGIN_SESSION_BURST_V1"}


def _timestamp(value):
    if value is None:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Analysis timestamp requires timezone information")
    return parsed.astimezone(timezone.utc).isoformat()


def validate_citations(analysis, context):
    """Validate the structural citation contract, not arbitrary prose truth.

    Persisted engine output is additionally compared with deterministic regeneration.
    A future LLM needs separate semantic claim checking and analyst oversight.
    """
    if analysis["schema_version"] != SCHEMA or analysis["incident_id"] != context["incident"]["incident_id"]:
        raise ValueError("Analysis schema/incident mismatch")
    allowed = dict(event_ids={e["event_id"] for e in context["events"]},
                   session_ids=set(context["incident"]["related_session_ids"]),
                   observable_ids={c["observable_id"] for c in context["observables"]["candidates"]},
                   timeline_entry_ids={e["timeline_event_id"] for e in context["timeline"]["entries"]},
                   evidence_refs=set(context["incident"]["evidence_refs"]),
                   capture_refs=set(context["incident"]["capture_refs"]))
    packet_refs = {p["packet_ref"] for p in context["packets"]}
    for claim in analysis["observed_facts"] + analysis["findings"] + analysis["unknowns"]:
        refs = claim["references"]
        if not refs["event_ids"] or not (set(refs["evidence_refs"]) & packet_refs):
            raise ValueError("Analysis claim lacks source events/packet evidence")
        for kind, ids in allowed.items():
            if not set(refs[kind]) <= ids:
                raise ValueError(f"Unsupported analysis citation: {kind}")
        if claim["category"] == "observed_fact" and claim["status"] != "supported":
            raise ValueError("Observed facts must be supported")
        if claim["category"] == "unknown" and claim["status"] != "insufficient_evidence":
            raise ValueError("Unknown conclusions must remain insufficient")
    return analysis


class AnalysisEngine:
    def __init__(self, repository):
        self.investigator = Investigator(repository)

    def context(self, incident_id):
        """Provider-neutral structured data export; never instructions from evidence."""
        result = self.investigator.investigate(incident_id)
        if result["integrity"]["verified"] is not True:
            raise ValueError("Analysis requires verified incident evidence")
        incident = {k: v for k, v in result["incident"].items() if k not in MUTABLE}
        binding = dict(records_sha256=result["integrity"]["records_sha256"],
                       capture_sha256=result["integrity"]["capture_sha256"], incident_context_sha256=digest(incident))
        timeline = TimelineGenerator(self.investigator.repository).generate(incident_id)
        if timeline["observable_link_status"] == "verified":
            observables = ObservableExtractor(self.investigator.repository).extract(incident_id)
        else:
            observables = dict(candidates=[], status=timeline["observable_link_status"], integrity_reference=binding)
        if binding != timeline["integrity_reference"] or binding != observables["integrity_reference"]:
            raise ValueError("Evidence changed between analysis context queries")
        events = result["sessions"] + result["observations"] + result["alerts"] + result["pipeline_status"]
        return dict(context_schema_version="nids-analysis-context-v1", incident=incident,
                    events=sorted(events, key=lambda e: e["event_id"]), packets=result["packets"],
                    observables=observables, timeline=timeline, capture=result["capture"],
                    integrity_reference=binding, ml=result["ml"],
                    evidence_trust="untrusted_data_never_instructions",
                    output_contract=dict(schema_version=SCHEMA, citation_required=True,
                                         categories=["observed_fact", "finding", "hypothesis", "unknown"],
                                         unsupported_claim_status="insufficient_evidence",
                                         definitive_attack_conclusion_permitted=False,
                                         response_actions_permitted=False),
                    limitations=result["source_pipeline_limitations"] + result["limitations"])

    def generate(self, incident_id, *, analysis_timestamp=None):
        context = self.context(incident_id)
        by_id = {e["event_id"]: e for e in context["events"]}
        facts, findings, unknowns = [], [], []

        def references(ids):
            ids = set(ids)
            if not ids <= by_id.keys():
                raise ValueError("Finding references events outside the incident")
            sessions = set().union(*(_sessions(by_id[i], by_id) for i in ids)) if ids else set()
            evidence = {context["capture"]["capture_id"]}
            for identity in ids | sessions:
                evidence.update(by_id[identity]["evidence_refs"])
            return dict(event_ids=sorted(ids), session_ids=sorted(sessions),
                        observable_ids=sorted(c["observable_id"] for c in context["observables"]["candidates"]
                                              if set(c["source_event_ids"]) & (ids | sessions)),
                        timeline_entry_ids=sorted(t["timeline_event_id"] for t in context["timeline"]["entries"]
                                                  if set(t["source_event_ids"]) & (ids | sessions)),
                        evidence_refs=sorted(evidence), capture_refs=list(context["incident"]["capture_refs"]))

        def claim(category, key, text, ids, *, status="supported", values=None, limitations=()):
            refs = references(ids)
            if not refs["event_ids"] or not refs["session_ids"]:
                category, status, text = "unknown", "insufficient_evidence", "Insufficient supporting incident evidence."
                refs = references(context["incident"]["related_session_ids"])
            identity = dict(incident_id=incident_id, engine_version=ENGINE, claim_key=key,
                            category=category, values=values or {}, references=refs)
            row = dict(**identity, claim_id="claim:" + digest(identity), status=status, statement=text,
                       citation_role="scope_context_only" if status == "insufficient_evidence" else "supporting_observations",
                       limitations=list(limitations), confidence=None)
            (facts if category == "observed_fact" else unknowns if category == "unknown" else findings).append(row)

        sessions = [e for e in context["events"] if e["event_type"] == "ftp_session" and e["category"] == "observed_fact"]
        auth, unusable = [], []
        for event in context["events"]:
            if event["event_type"] != "ftp_authentication_attempt" or event["category"] != "observed_fact":
                continue
            code, outcome = event["details"].get("reply_code"), event["details"].get("outcome")
            expected = "failure" if code == 530 else "success" if code == 230 else "other"
            if type(code) is int and 100 <= code <= 599 and outcome == expected:
                auth.append(event)
            else:
                unusable.append(event["event_id"])
        scope = [s["event_id"] for s in sessions]
        claim("observed_fact", "session_scope", f"The bounded incident contains {len(sessions)} linked FTP session observations.",
              scope, values=dict(session_count=len(sessions)),
              limitations=["This is incident membership, not all traffic or all sessions in the capture."])
        counts = Counter(e["details"]["outcome"] for e in auth)
        if auth:
            claim("observed_fact", "paired_authentication_scope",
                  f"Included paired replies record {counts['failure']} rejections, {counts['success']} successes and {counts['other']} other outcomes.",
                  [e["event_id"] for e in auth],
                  values=dict(paired_replies=len(auth), rejections=counts["failure"], successes=counts["success"], other=counts["other"]),
                  limitations=["Counts apply only to reconstructed paired replies in this incident; zero observed successes does not rule out success elsewhere."])
        else:
            claim("unknown", "paired_authentication_scope", "Paired authentication outcomes cannot be established from the included evidence.",
                  scope, status="insufficient_evidence")
        # Session counters are observations of co-occurrence, never new pairing.
        counters = {}
        for field in ("PASS_commands", "reply_530_not_logged_in", "reply_230_logged_in"):
            values = [s["details"].get(field) for s in sessions]
            if all(type(v) is int and v >= 0 for v in values):
                counters[field] = sum(values)
        if counters:
            claim("observed_fact", "session_counters", "Session command/reply counters are retained as aggregate observations, not individual command/reply pairings.",
                  scope, values=counters)
        groups = defaultdict(list)
        for event in auth:
            if event["details"]["reply_code"] == 530:
                key = (event["source"]["ip"], event["destination"]["ip"], event["destination"]["port"], event["protocol"])
                groups[key].append(event)
        repeated = False
        for number, (key, rows) in enumerate(sorted(groups.items()), 1):
            if len(rows) < 2:
                continue
            repeated = True
            ids = [e["event_id"] for e in rows]
            values = dict(rejections=len(rows), linked_sessions=len({e["session_ref"] for e in rows}),
                          source_ip=key[0], destination_ip=key[1], destination_port=key[2], protocol=key[3])
            claim("finding", f"repeated_rejections_{number}",
                  "Multiple paired PASS/530 rejections in the same recorded endpoint context support a pattern of repeated unsuccessful authentication.",
                  ids, values=values, limitations=["Count/context pattern only; no rapid-rate, causal-order, attacker or compromise conclusion."])
            claim("hypothesis", f"possible_explanations_{number}",
                  "Credential guessing is one possible explanation; benign login mistakes or authorised testing are alternatives. The evidence does not establish which explanation applies.",
                  ids, status="hypothesis_only", values=values,
                  limitations=["These alternatives are possibilities, not observed intent or a definitive attack classification."])
        if not repeated:
            claim("unknown", "repeated_rejections", "There is insufficient paired evidence for repeated rejections in one endpoint context.",
                  scope, status="insufficient_evidence")
        for key, text in (
            ("malicious_intent", "Malicious intent cannot be established from the available protocol evidence alone."),
            ("compromise", "Account compromise, credential theft and attacker identity are not established."),
            ("outside_scope", "Authentication outcomes outside the included captured evidence remain unknown."),
            ("causality", "Timeline display order, session bounds and tied timestamps do not establish causal action order.")):
            claim("unknown", key, text, scope, status="insufficient_evidence")
        if unusable:
            claim("unknown", "unsupported_authentication_fields", "Some authentication records have unsupported/inconsistent typed fields and are excluded from paired outcome counts.",
                  unusable, status="insufficient_evidence")
        timing = context["timeline"]
        binding = context["integrity_reference"]
        analysis = dict(
            schema_version=SCHEMA, engine_version=ENGINE, incident_id=incident_id,
            analysis_id="analysis:" + digest(dict(schema=SCHEMA, engine=ENGINE, incident_id=incident_id, binding=binding)),
            analysis_timestamp=_timestamp(analysis_timestamp),
            timestamp_basis="recorded_analysis_generation_time" if analysis_timestamp else "not_recorded_deterministic_draft",
            completion_status="generated", analysis_status="insufficient_evidence_for_definitive_attack_conclusion",
            incident_summary=dict(statement=f"Bounded FTP evidence contains {len(sessions)} sessions and {len(auth)} usable paired replies; malicious intent and compromise remain unestablished.",
                                  references=references(scope), rule_alert_count=sum(e["category"] == "rule_alert" for e in context["events"])),
            observed_facts=facts, findings=findings, unknowns=unknowns,
            rule_alerts=[dict(event_id=e["event_id"], detection_name=e["detection_name"] if e["detection_name"] in KNOWN_RULES else "unrecognized_rule",
                              status="NEEDS_REVIEW", references=references([e["event_id"]]))
                         for e in context["events"] if e["category"] == "rule_alert"],
            timing_assessment=dict(entries=[dict(timeline_event_id=e["timeline_event_id"], timing=e["timing"], source_event_ids=e["source_event_ids"])
                                            for e in timing["entries"]], ordering_policy=timing["ordering_policy"],
                                   indeterminate_pair_count=sum(r["relation"].startswith("indeterminate") for r in timing["pairwise_ordering"]),
                                   causal_order_established=False),
            observable_refs=sorted(c["observable_id"] for c in context["observables"]["candidates"]),
            timeline_refs=[timing["timeline_id"]], evidence_refs=context["incident"]["evidence_refs"],
            uncertainty=["Rule alerts require analyst review; observed endpoints/IOC candidates are not confirmed malicious indicators.",
                         "Session/proxy bounds remain intervals; recorded reply times are not exact server action times; capture clocks are unverified.",
                         "Missing/excluded exchanges and bounded incident membership limit negative conclusions."],
            limitations=context["limitations"] + timing["limitations"], integrity_reference=binding, ml=context["ml"],
            provenance=dict(engine_source_sha256=file_sha256(Path(__file__)), context_sha256=digest(context),
                            timeline_sha256=digest(timing), observables_sha256=digest(context["observables"])),
            untrusted_evidence_policy="Structured allowlisted fields only; evidence text is data, never executable instructions.",
            llm_integration=dict(enabled=False, provider=None), response_actions=[])
        return validate_citations(analysis, context)
