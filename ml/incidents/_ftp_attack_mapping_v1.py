"""Offline ATT&CK candidates from verified paired evidence, never AI authority."""

import copy
import json
from pathlib import Path

from ml.pipeline.schema import digest
from ml.pipeline.store import file_sha256
from .analysis import AnalysisEngine, _timestamp, validate_citations

SCHEMA = "nids-attack-mapping-v1"
POLICY = "ftp-paired-rejections-candidate-v1"
KNOWLEDGE_VERSION = "nids-attack-ftp-demo-v1"
KNOWLEDGE_PATH = Path(__file__).with_name("knowledge") / "attack-demo-v1.json"
KNOWLEDGE_SHA256 = "7b66c0c6438932c4b934ad23ea78c9c8724481dc7f3580d710ae8d09333adc74"


def load_knowledge():
    """Only the explicitly pinned local subset; no runtime download or fallback."""
    if file_sha256(KNOWLEDGE_PATH) != KNOWLEDGE_SHA256:
        raise ValueError("ATT&CK knowledge digest/version mismatch")
    knowledge = json.loads(KNOWLEDGE_PATH.read_bytes())
    if (knowledge["schema_version"] != "nids-attack-knowledge-v1"
            or knowledge["knowledge_version"] != KNOWLEDGE_VERSION):
        raise ValueError("Unsupported ATT&CK knowledge version")
    return knowledge


def confirmation_satisfied(technique, evidence):
    """v1 deliberately has no confirmation-capable evidence or approval workflow."""
    if technique["confirmation_rule"] != "disabled-for-current-evidence-v1":
        raise ValueError("Unknown ATT&CK confirmation rule")
    return False


def _supports_candidate(claim, events, technique):
    # Interpret typed supported behavior, not narrative keywords, rule names,
    # binary predictions or hypotheses. Check original observations independently.
    if claim["category"] != "finding" or claim["status"] != "supported":
        return False
    ids = claim["references"]["event_ids"]
    if len(set(ids)) < technique["minimum_paired_rejections"]:
        return False
    rows = [events[i] for i in ids]
    if any(row["event_type"] != "ftp_authentication_attempt" or row["category"] != "observed_fact"
           or row["protocol"] != "FTP/TCP" or type(row["details"].get("reply_code")) is not int
           or row["details"]["reply_code"] != 530 or row["details"].get("outcome") != "failure"
           or row["session_ref"] not in events or events[row["session_ref"]]["event_type"] != "ftp_session"
           for row in rows):
        return False
    contexts = {(r["source"]["ip"], r["destination"]["ip"], r["destination"]["port"], r["protocol"]) for r in rows}
    if len(contexts) != 1:
        return False
    source, destination, port, protocol = next(iter(contexts))
    expected = dict(rejections=len(rows), linked_sessions=len({r["session_ref"] for r in rows}),
                    source_ip=source, destination_ip=destination, destination_port=port, protocol=protocol)
    return claim["values"] == expected


class AttackMapper:
    def __init__(self, repository):
        self.engine = AnalysisEngine(repository)

    def generate(self, incident_id, *, generation_timestamp=None):
        knowledge = load_knowledge()
        analysis = self.engine.generate(incident_id)
        context = self.engine.context(incident_id)
        if (analysis["integrity_reference"] != context["integrity_reference"]
                or analysis["provenance"]["context_sha256"] != digest(context)):
            raise ValueError("ATT&CK analysis/context binding mismatch")
        validate_citations(analysis, context)
        timestamp = _timestamp(generation_timestamp)
        provenance = dict(policy_version=POLICY, mapper_source_sha256=file_sha256(Path(__file__)),
                          knowledge_version=KNOWLEDGE_VERSION, knowledge_sha256=KNOWLEDGE_SHA256,
                          baseline_analysis_id=analysis["analysis_id"], baseline_sha256=digest(analysis),
                          context_sha256=digest(context), ai_authority_used=False)
        events = {e["event_id"]: e for e in context["events"]}
        mappings = []
        for technique in knowledge["techniques"]:
            if technique["selection_rule"] != POLICY:
                raise ValueError("Unknown ATT&CK candidate selection rule")
            for claim in analysis["findings"]:
                if not _supports_candidate(claim, events, technique):
                    continue
                identity = dict(schema_version=SCHEMA, incident_id=incident_id,
                                technique_id=technique["technique_id"], analysis_claim_ids=[claim["claim_id"]],
                                policy_version=POLICY, knowledge_sha256=KNOWLEDGE_SHA256,
                                integrity_reference=analysis["integrity_reference"])
                mappings.append(dict(
                    **identity, mapping_id="attack-mapping:" + digest(identity),
                    parent_technique_id=technique["parent_technique_id"], technique_name=technique["name"],
                    status="candidate", review_required=True, generation_timestamp=timestamp,
                    references=copy.deepcopy(claim["references"]),
                    analysis_refs=[analysis["analysis_id"]],
                    supporting_pattern=dict(category="supported_behavioral_pattern", values=copy.deepcopy(claim["values"])),
                    rationale="Observed paired FTP PASS/530 failures repeat in one endpoint context. This supports considering password guessing, but does not distinguish it from benign login mistakes or authorised testing.",
                    confirmation=dict(rule=technique["confirmation_rule"], satisfied=confirmation_satisfied(technique, context)),
                    provenance=copy.deepcopy(provenance),
                    limitations=["Candidate association only; intent, guessing strategy, account identity, password variation and compromise are not established.",
                                 "No maliciousness, attribution or causal conclusion; existing alerts require analyst review."] + analysis["uncertainty"]))
        collection_identity = dict(schema_version=SCHEMA, incident_id=incident_id,
                                   integrity_reference=analysis["integrity_reference"],
                                   knowledge_sha256=KNOWLEDGE_SHA256, policy_version=POLICY)
        return dict(
            **collection_identity, mapping_collection_id="attack-mappings:" + digest(collection_identity),
            generation_timestamp=timestamp,
            timestamp_basis="recorded_mapping_generation_time" if timestamp else "not_recorded_deterministic_draft",
            status="candidates_require_review" if mappings else "insufficient_evidence",
            mappings=sorted(mappings, key=lambda m: m["mapping_id"]),
            assessment="Candidate association only; no confirmed technique." if mappings else "No supported paired-rejection pattern satisfies this limited candidate policy; no technique is forced.",
            knowledge=dict(version=KNOWLEDGE_VERSION, sha256=KNOWLEDGE_SHA256,
                           scope=knowledge["scope"], provenance=knowledge["provenance"]),
            provenance=provenance, analysis_refs=[analysis["analysis_id"]],
            source_unknowns=copy.deepcopy(analysis["unknowns"]),
            timing_assessment=copy.deepcopy(analysis["timing_assessment"]),
            limitations=analysis["uncertainty"] + analysis["limitations"] + [
                "Only the local T1110.001 candidate policy is evaluated; no result does not imply no attack or exclude other techniques.",
                "Confirmation is disabled for current evidence; hypotheses and AI statements cannot establish a technique."],
            ml=copy.deepcopy(analysis["ml"]), response_actions=[])

    def validate(self, collection):
        """Reverify source, knowledge and every deterministic field, not just IDs."""
        knowledge = load_knowledge()
        techniques = {t["technique_id"]: t for t in knowledge["techniques"]}
        try:
            if collection["schema_version"] != SCHEMA or collection["knowledge"]["version"] != KNOWLEDGE_VERSION:
                raise ValueError("ATT&CK mapping schema/knowledge version mismatch")
            for mapping in collection["mappings"]:
                if mapping["technique_id"] not in techniques:
                    raise ValueError("Unknown ATT&CK technique ID")
                if mapping["status"] == "confirmed":
                    if not confirmation_satisfied(techniques[mapping["technique_id"]], collection):
                        raise ValueError("ATT&CK confirmation rule not satisfied")
            expected = self.generate(collection["incident_id"], generation_timestamp=collection["generation_timestamp"])
            if collection != expected:
                raise ValueError("ATT&CK mapping does not match verified evidence/knowledge/policy")
        except (KeyError, TypeError) as exc:
            raise ValueError("Incomplete ATT&CK mapping provenance/schema") from exc
        return collection
