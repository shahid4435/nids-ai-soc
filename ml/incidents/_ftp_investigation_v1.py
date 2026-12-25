"""Read-only retrieval of existing incident evidence; no inference or enrichment."""

from pathlib import Path

from ml.pipeline.schema import digest
from .repository import IncidentRepository


class Investigator:
    def __init__(self, repository):
        self.repository = repository if isinstance(repository, IncidentRepository) else IncidentRepository(repository)

    def observables(self, incident_id, *, persisted=False):
        """Retrieve contextual candidates separately from correlation/investigation."""
        if persisted:
            return self.repository.load_observables(incident_id)
        from .observables import ObservableExtractor
        return ObservableExtractor(self.repository).extract(incident_id)

    def timeline(self, incident_id, *, persisted=False):
        if persisted:
            return self.repository.load_timeline(incident_id)
        from .timeline import TimelineGenerator
        return TimelineGenerator(self.repository).generate(incident_id)

    def analysis(self, incident_id, *, persisted=False):
        if persisted:
            return self.repository.load_analysis(incident_id)
        from .analysis import AnalysisEngine
        return AnalysisEngine(self.repository).generate(incident_id)

    def analysis_context(self, incident_id):
        from .analysis import AnalysisEngine
        return AnalysisEngine(self.repository).context(incident_id)

    def ai_analysis(self, incident_id, provider=None, **metadata):
        """Guarded augmentation; deterministic analysis remains authoritative."""
        from .ai_analysis import GuardedAnalysisAdapter
        return GuardedAnalysisAdapter(self.repository, provider, **metadata).generate(incident_id)

    def attack_mappings(self, incident_id, *, persisted=False):
        if persisted:
            return self.repository.load_attack_mappings(incident_id)
        from .attack_mapping import AttackMapper
        return AttackMapper(self.repository).generate(incident_id)

    def review_target(self, incident_id, mapping_id=None):
        return self.repository.review_target(incident_id, mapping_id)

    def reviews(self, incident_id):
        return self.repository.load_reviews(incident_id)

    def response_recommendations(self, incident_id, review_id, *, persisted=False):
        if persisted:
            return self.repository.load_response_recommendations(incident_id, review_id)
        from .response_recommendations import ResponseRecommendations
        return ResponseRecommendations(self.repository).generate(incident_id, review_id)

    def report(self, incident_id, *, persisted=False, report_id=None):
        if persisted:
            return self.repository.load_report(incident_id, report_id)
        from .reporting import IncidentReporter
        return IncidentReporter(self.repository).generate(incident_id)

    def report_markdown(self, model):
        from .reporting import IncidentReporter
        return IncidentReporter(self.repository).markdown(model)

    def investigate(self, incident_id):
        # Every query checks revisions, the bound records and the raw capture.
        snapshot, bundle = self.repository.load()
        incident = next((i for i in snapshot["incidents"] if i["incident_id"] == incident_id), None)
        if incident is None:
            raise KeyError(incident_id)
        by_id = {e["event_id"]: e for e in bundle["events"]}
        events = [by_id[i] for i in incident["related_event_ids"]]
        refs = set(incident["evidence_refs"])
        packets = [p for p in bundle["packets"] if p["packet_ref"] in refs]
        edges = [dict(source=incident_id, target=e["event_id"], relationship="contains_event") for e in events]
        edges += [dict(source=e["event_id"], target=ref, relationship="supported_by")
                  for e in events for ref in e["evidence_refs"]]
        edges += [dict(source=p["packet_ref"], target=bundle["capture"]["capture_id"],
                       relationship="packet_in_capture") for p in packets]
        return dict(
            investigation_schema_version="nids-investigation-v1", incident=incident,
            alerts=[e for e in events if e["category"] == "rule_alert"],
            observations=[e for e in events if e["category"] == "observed_fact" and e["event_type"] != "ftp_session"],
            sessions=[e for e in events if e["event_type"] == "ftp_session"],
            pipeline_status=[e for e in events if e["category"] == "pipeline_status"],
            endpoints=incident["involved_endpoints"], packets=packets,
            timestamps=[dict(event_id=e["event_id"], timestamp=e["timestamp"],
                             original_timestamp=e["original_timestamp"], original_timezone=e["original_timezone"],
                             timing_basis=e["timing_basis"], clock_quality=e["clock_quality"]) for e in events],
            evidence_chain=edges, capture=bundle["capture"],
            stored_capture_path=str(Path(snapshot["evidence_directory"]) / "capture.pcap"),
            integrity=dict(verified=True, scope="revision chain, source records, event IDs/links, raw capture digests",
                           revision=snapshot["revision"], latest_revision_sha256=digest(snapshot),
                           records_sha256=snapshot["evidence_records_sha256"],
                           capture_sha256=snapshot["capture_sha256"],
                           limitation="Digest checks are not signatures or adversarial tamper-proof storage"),
            ml=dict(bundle["ml"]), source_pipeline_limitations=bundle["limitations"],
            limitations=incident["limitations"],
            interpretation="Evidence retrieval and explicit relationship grouping only; no malicious-intent or causal finding")
