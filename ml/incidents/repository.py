"""Incident revisions bound to the existing verified DirectoryStore evidence.

    Evidence is referenced, never rewritten. Revisions are immutable JSON files
    with content digests and a previous-revision hash. Single-writer local use.
"""

import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import DirectoryStore, file_sha256
from .correlation import SCHEMA, POLICY, correlate

MUTABLE = {"status", "created_at", "updated_at", "lifecycle_history"}
TRANSITIONS = {"OPEN": {"REVIEWED"}, "REVIEWED": {"CLOSED"}, "CLOSED": set()}


def now():
    return datetime.now(timezone.utc).isoformat()


def _validate_lifecycle(incident):
    history = incident["lifecycle_history"]
    if not history or history[0] != dict(previous_status=None, status="OPEN", at=incident["created_at"]):
        raise ValueError("Invalid initial lifecycle record")
    previous, last_time = "OPEN", datetime.fromisoformat(incident["created_at"])
    if last_time.tzinfo is None:
        raise ValueError("Lifecycle timestamps require timezone information")
    for change in history[1:]:
        at = datetime.fromisoformat(change["at"])
        if (at.tzinfo is None or at < last_time or change["previous_status"] != previous
                or change["status"] not in TRANSITIONS[previous]):
            raise ValueError("Invalid lifecycle transition")
        previous, last_time = change["status"], at
    if incident["status"] != previous or incident["updated_at"] != history[-1]["at"]:
        raise ValueError("Lifecycle state does not match history")


class IncidentRepository:
    def __init__(self, directory):
        self.directory = Path(directory)

    def require_writable(self):
        from ml.peelsight.web_auth_evidence import is_web_repository
        if is_web_repository(self):
            raise PermissionError('Historical Platform Authentication Audit is read-only')

    def evidence_directory(self, snapshot):
        """Resolve a PeelSight run's retained store without rewriting provenance.

        Run-local copies must match BOTH persisted evidence digests in load().
        Never fall back to the old absolute location if this local copy is absent
        or corrupt. Standalone repositories retain their original path behavior.
        """
        if self.directory.name == 'incidents' and re.fullmatch('[0-9a-f]{32}', self.directory.parent.name):
            return self.directory.parent / 'evidence'
        return Path(snapshot['evidence_directory'])

    @classmethod
    def create(cls, evidence_directory, directory):
        repository = cls(directory)
        evidence_directory = Path(evidence_directory).resolve()
        if repository.directory.resolve() == evidence_directory:
            raise ValueError("Incident repository must be separate from raw evidence store")
        from ml.peelsight.web_auth_evidence import is_web_store
        if is_web_store(evidence_directory):
            raise ValueError('Platform authentication evidence cannot create NIDS incidents')
        bundle = DirectoryStore(evidence_directory).load()
        incidents = correlate(bundle)
        created_at = now()
        for incident in incidents:
            incident.update(created_at=created_at, updated_at=created_at,
                            lifecycle_history=[dict(previous_status=None, status="OPEN", at=created_at)])
        snapshot = dict(schema_version=SCHEMA, policy=POLICY, revision=0, previous_sha256=None,
                        evidence_directory=str(evidence_directory),
                        evidence_records_sha256=file_sha256(evidence_directory / "records.json"),
                        capture_sha256=bundle["capture"]["sha256"], incidents=incidents)
        repository.directory.mkdir(parents=True, exist_ok=False)
        repository._write(snapshot)
        return repository

    def _write(self, snapshot):
        self.require_writable()
        wrapper = dict(sha256=digest(snapshot), snapshot=snapshot)
        destination = self.directory / f"revision-{snapshot['revision']:08d}.json"
        # Publish a fully written file without overwriting an existing revision.
        with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".revision-", delete=True) as temp:
            temp.write(encode(wrapper))
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, destination)

    def load(self):
        paths = sorted(self.directory.glob("revision-*.json"))
        if not paths:
            raise ValueError("No complete incident revision found")
        previous_digest, previous_snapshot = None, None
        for number, path in enumerate(paths):
            if path.name != f"revision-{number:08d}.json":
                raise ValueError("Missing or unexpected incident revision")
            wrapper = json.loads(path.read_bytes())
            snapshot = wrapper["snapshot"]
            if digest(snapshot) != wrapper["sha256"]:
                raise ValueError("Incident revision digest mismatch")
            if (snapshot["revision"] != number or snapshot["previous_sha256"] != previous_digest
                    or snapshot["schema_version"] != SCHEMA or snapshot["policy"] != POLICY):
                raise ValueError("Invalid incident revision chain/version")
            if previous_snapshot is not None:
                for field in ("evidence_directory", "evidence_records_sha256", "capture_sha256"):
                    if snapshot[field] != previous_snapshot[field]:
                        raise ValueError("Evidence binding changed across incident revisions")
                before = {i["incident_id"]: i for i in previous_snapshot["incidents"]}
                if set(before) != {i["incident_id"] for i in snapshot["incidents"]}:
                    raise ValueError("Incident membership changed across revisions")
                modifications = 0
                for incident in snapshot["incidents"]:
                    old = before[incident["incident_id"]]
                    if ({k: v for k, v in incident.items() if k not in MUTABLE}
                            != {k: v for k, v in old.items() if k not in MUTABLE}
                            or incident["created_at"] != old["created_at"]):
                        raise ValueError("Immutable incident metadata was rewritten")
                    if old != incident:
                        modifications += 1
                        if incident["lifecycle_history"][:-1] != old["lifecycle_history"]:
                            raise ValueError("Lifecycle history was rewritten")
                if modifications != 1:
                    raise ValueError("A revision must contain one lifecycle transition")
            for incident in snapshot["incidents"]:
                _validate_lifecycle(incident)
            previous_digest, previous_snapshot = wrapper["sha256"], snapshot
        directory = self.evidence_directory(snapshot)
        bundle = DirectoryStore(directory).load()
        if (file_sha256(directory / "records.json") != snapshot["evidence_records_sha256"]
                or bundle["capture"]["sha256"] != snapshot["capture_sha256"]):
            raise ValueError("Incident/evidence binding mismatch")
        expected = correlate(bundle)
        if len(expected) != len(snapshot["incidents"]):
            raise ValueError("Incident coverage mismatch")
        for actual, target in zip(sorted(snapshot["incidents"], key=lambda i: i["incident_id"]), expected):
            if {k: v for k, v in actual.items() if k not in MUTABLE} != {k: v for k, v in target.items() if k not in MUTABLE}:
                raise ValueError("Incident evidence/provenance mismatch")
            _validate_lifecycle(actual)
        return snapshot, bundle

    def list_incidents(self):
        snapshot, _ = self.load()
        return snapshot["incidents"]

    def save_observables(self, incident_id):
        self.require_writable()
        """Publish a derived sidecar; never change incidents or source evidence."""
        from .observables import ObservableExtractor
        collection = ObservableExtractor(self).extract(incident_id)
        destination = self.directory / f"observables-v1-{incident_id.split(':')[1]}.json"
        if destination.exists():
            return self.load_observables(incident_id)
        wrapper = dict(sha256=digest(collection), collection=collection)
        with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".observables-", delete=True) as temp:
            temp.write(encode(wrapper))
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, destination)
        return collection

    def load_observables(self, incident_id):
        """Re-verify bound evidence and rederive candidates before returning saved data."""
        from .observables import ObservableExtractor
        expected = ObservableExtractor(self).extract(incident_id)
        path = self.directory / f"observables-v1-{incident_id.split(':')[1]}.json"
        wrapper = json.loads(path.read_bytes())
        if digest(wrapper["collection"]) != wrapper["sha256"]:
            raise ValueError("Observable collection digest mismatch")
        if wrapper["collection"] != expected:
            raise ValueError("Observable collection does not match verified incident evidence/extractor")
        return wrapper["collection"]

    def save_timeline(self, incident_id):
        self.require_writable()
        """Publish a verified derived timeline without editing source records."""
        from .timeline import TimelineGenerator
        timeline = TimelineGenerator(self).generate(incident_id)
        destination = self.directory / f"timeline-v1-{incident_id.split(':')[1]}.json"
        if destination.exists():
            return self.load_timeline(incident_id)
        wrapper = dict(sha256=digest(timeline), timeline=timeline)
        with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".timeline-", delete=True) as temp:
            temp.write(encode(wrapper))
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, destination)
        return timeline

    def load_timeline(self, incident_id):
        from .timeline import TimelineGenerator
        expected = TimelineGenerator(self).generate(incident_id)
        path = self.directory / f"timeline-v1-{incident_id.split(':')[1]}.json"
        wrapper = json.loads(path.read_bytes())
        if digest(wrapper["timeline"]) != wrapper["sha256"]:
            raise ValueError("Timeline digest mismatch")
        if wrapper["timeline"] != expected:
            raise ValueError("Timeline does not match verified source evidence/generator")
        return wrapper["timeline"]

    def save_analysis(self, incident_id):
        self.require_writable()
        """Persist a timestamped deterministic analysis without changing evidence."""
        from .analysis import AnalysisEngine
        engine = AnalysisEngine(self)
        analysis = engine.generate(incident_id)
        destination = self.directory / f"analysis-v1-{incident_id.split(':')[1]}.json"
        if destination.exists():
            return self.load_analysis(incident_id)
        timestamp = now()
        analysis["analysis_timestamp"] = timestamp
        analysis["timestamp_basis"] = "recorded_analysis_generation_time"
        wrapper = dict(sha256=digest(analysis), analysis=analysis)
        with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".analysis-", delete=True) as temp:
            temp.write(encode(wrapper))
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, destination)
        return analysis

    def load_analysis(self, incident_id):
        from .analysis import AnalysisEngine
        engine = AnalysisEngine(self)
        # Verify identity/source before using it in a path.
        engine.investigator.investigate(incident_id)
        path = self.directory / f"analysis-v1-{incident_id.split(':')[1]}.json"
        wrapper = json.loads(path.read_bytes())
        analysis = wrapper["analysis"]
        if digest(analysis) != wrapper["sha256"]:
            raise ValueError("Analysis digest mismatch")
        if analysis["analysis_timestamp"] is None:
            raise ValueError("Persisted analysis requires a generation timestamp")
        expected = engine.generate(incident_id, analysis_timestamp=analysis["analysis_timestamp"])
        if analysis != expected:
            raise ValueError("Analysis does not match verified source evidence/engine")
        return analysis

    def save_attack_mappings(self, incident_id):
        self.require_writable()
        """Publish an evidence-bound ATT&CK candidate sidecar without overwrite."""
        from .attack_mapping import AttackMapper
        mapper = AttackMapper(self)
        collection = mapper.generate(incident_id, generation_timestamp=now())
        destination = self.directory / f"attack-mappings-v1-{incident_id.split(':')[1]}.json"
        if destination.exists():
            return self.load_attack_mappings(incident_id)
        wrapper = dict(sha256=digest(collection), collection=collection)
        with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".attack-mappings-", delete=True) as temp:
            temp.write(encode(wrapper))
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, destination)
        return collection

    def load_attack_mappings(self, incident_id):
        from .attack_mapping import AttackMapper
        # Verify identity and source before using the incident ID in a path.
        from .investigation import Investigator
        Investigator(self).investigate(incident_id)
        path = self.directory / f"attack-mappings-v1-{incident_id.split(':')[1]}.json"
        wrapper = json.loads(path.read_bytes())
        collection = wrapper["collection"]
        if digest(collection) != wrapper["sha256"]:
            raise ValueError("ATT&CK mapping digest mismatch")
        if collection["incident_id"] != incident_id or collection["generation_timestamp"] is None:
            raise ValueError("Persisted ATT&CK mapping identity/timestamp mismatch")
        return AttackMapper(self).validate(collection)

    def review_target(self, incident_id, mapping_id=None):
        from .analyst_review import AnalystWorkflow
        return AnalystWorkflow(self).target(incident_id, mapping_id)

    def submit_review(self, incident_id, **decision):
        self.require_writable()
        from .analyst_review import AnalystWorkflow
        return AnalystWorkflow(self).submit(incident_id, **decision)

    def load_reviews(self, incident_id):
        from .analyst_review import AnalystWorkflow
        return AnalystWorkflow(self).history(incident_id)

    def save_response_recommendations(self, incident_id, review_id):
        self.require_writable()
        from .response_recommendations import ResponseRecommendations
        return ResponseRecommendations(self).save(incident_id, review_id)

    def load_response_recommendations(self, incident_id, review_id):
        from .response_recommendations import ResponseRecommendations
        return ResponseRecommendations(self).load(incident_id, review_id)

    def save_ai_analysis(self, incident_id, provider=None, **metadata):
        self.require_writable()
        from .ai_artifact import AIArtifact
        return AIArtifact(self).save(incident_id, provider, **metadata)

    def load_ai_analysis(self, incident_id):
        from .ai_artifact import AIArtifact
        return AIArtifact(self).load(incident_id)

    def save_report(self, incident_id):
        self.require_writable()
        from .reporting import IncidentReporter
        return IncidentReporter(self).save(incident_id)

    def load_report(self, incident_id, report_id):
        from .reporting import IncidentReporter
        return IncidentReporter(self).load(incident_id, report_id)

    def set_status(self, incident_id, status):
        self.require_writable()
        snapshot, _ = self.load()
        revised = copy.deepcopy(snapshot)
        incident = next((i for i in revised["incidents"] if i["incident_id"] == incident_id), None)
        if incident is None:
            raise KeyError(incident_id)
        if status not in TRANSITIONS[incident["status"]]:
            raise ValueError("Allowed lifecycle: OPEN -> REVIEWED -> CLOSED (no response approval)")
        at = now()
        incident["lifecycle_history"].append(dict(previous_status=incident["status"], status=status, at=at))
        incident.update(status=status, updated_at=at)
        _validate_lifecycle(incident)
        revised.update(revision=snapshot["revision"] + 1, previous_sha256=digest(snapshot))
        self._write(revised)
        return incident
