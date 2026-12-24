"""Append-only caller-attributed reviews; no evidence mutation or execution."""

import copy
from datetime import datetime
import json
import os
from pathlib import Path
import tempfile

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from .analysis import AnalysisEngine, _timestamp
from .attack_mapping import AttackMapper
from .investigation import Investigator
from .repository import IncidentRepository, now

SCHEMA = "nids-analyst-review-v1"
POLICY = "exact-evidence-target-review-v1"
DECISIONS = ("approved", "rejected", "needs_more_evidence")
# Exact digest of the pre-guard v1 serializer. Only replay may use this
# provenance. Newly submitted reviews bind to the running source as before.
_ORIGINAL_V1_SHA256 = 'a3645a6044452161f7173efd31c74f624fe5469a4de62f9a91c13fe1c1fa6a4c'


def publish(directory, destination, record):
    """Atomic non-overwriting publication, matching existing sidecar storage."""
    parent = Path(destination).parent.resolve()
    IncidentRepository(parent).require_writable()
    if parent != Path(directory).resolve():
        raise ValueError('Publication must stay in the repository directory')
    wrapper = dict(sha256=digest(record), record=record)
    with tempfile.NamedTemporaryFile(dir=directory, prefix='.review-response-', delete=True) as temp:
        temp.write(encode(wrapper))
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, destination)


def read_record(path):
    wrapper = json.loads(path.read_bytes())
    if digest(wrapper['record']) != wrapper['sha256']:
        raise ValueError('Review/recommendation digest mismatch')
    return wrapper['record']


def _text(value, field, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f'{field} must be a nonempty string <= {limit} characters')
    return value


class AnalystWorkflow:
    def __init__(self, repository):
        self.repository = Investigator(repository).repository

    def target(self, incident_id, mapping_id=None):
        """Return exact deterministic review target and its caller submission token.

        Mapping/analysis drafts exclude administrative generation timestamps.
        Existing persisted artifacts, if present, are also verified before use.
        """
        collection = AttackMapper(self.repository).generate(incident_id)
        analysis = AnalysisEngine(self.repository).generate(incident_id)
        if (collection['integrity_reference'] != analysis['integrity_reference']
                or collection['provenance']['baseline_sha256'] != digest(analysis)):
            raise ValueError('Review source analysis/mapping mismatch')
        suffix = incident_id.split(':')[1]
        if (self.repository.directory / f'attack-mappings-v1-{suffix}.json').exists():
            self.repository.load_attack_mappings(incident_id)
        if (self.repository.directory / f'analysis-v1-{suffix}.json').exists():
            self.repository.load_analysis(incident_id)
        mapping = None
        if mapping_id is not None:
            mapping = next((m for m in collection['mappings'] if m['mapping_id'] == mapping_id), None)
            if mapping is None:
                raise ValueError('Unknown mapping reference for incident')
        target = dict(incident_id=incident_id, scope='attack_candidate' if mapping else 'analysis',
                      integrity_reference=analysis['integrity_reference'],
                      analysis_id=analysis['analysis_id'], analysis_sha256=digest(analysis),
                      analysis_engine_version=analysis['engine_version'],
                      mapping_id=mapping_id, mapping_sha256=digest(mapping) if mapping else None,
                      mapping_collection_id=collection['mapping_collection_id'],
                      mapping_collection_sha256=digest(collection),
                      knowledge=copy.deepcopy(collection['knowledge']),
                      mapping_policy_version=collection['policy_version'])
        refs = mapping['references'] if mapping else analysis['incident_summary']['references']
        return dict(target=target, target_sha256=digest(target), references=copy.deepcopy(refs),
                    ml=copy.deepcopy(analysis['ml']),
                    analysis_claim_ids=copy.deepcopy(mapping['analysis_claim_ids'] if mapping else [
                        c['claim_id'] for c in analysis['observed_facts']]),
                    review_policy_version=POLICY,
                    limitations=['Review is caller-attributed judgment, not authenticated identity or proof of maliciousness.',
                                 'Approval does not confirm an ATT&CK technique or approve execution.'])

    def _record(self, snapshot, *, decision, reviewer, rationale, timestamp, sequence, previous,
                replay_source=None):
        if decision not in DECISIONS:
            raise ValueError('Unsupported analyst decision')
        _text(reviewer, 'reviewer', 256)
        _text(rationale, 'rationale', 8192)
        timestamp = _timestamp(timestamp)
        if timestamp is None:
            raise ValueError('Review requires a decision timestamp')
        record = dict(schema_version=SCHEMA, incident_id=snapshot['target']['incident_id'],
                      sequence=sequence, previous_review_id=previous['review_id'] if previous else None,
                      previous_sha256=digest(previous) if previous else None,
                      decision=decision, reviewer=reviewer, rationale=rationale, decision_timestamp=timestamp,
                      resolution='unresolved' if decision=='needs_more_evidence' else 'decision_recorded',
                      reviewed_target=copy.deepcopy(snapshot),
                      interpretation='Analyst judgment only; evidence and candidate/analysis semantics remain unchanged.',
                      execution_authorized=False, executed=False,
                      provenance=dict(policy_version=POLICY, source_sha256=(
                          _ORIGINAL_V1_SHA256 if replay_source == _ORIGINAL_V1_SHA256
                          else file_sha256(Path(__file__)))))
        record['review_id'] = 'review:' + digest(record)
        return record

    def history(self, incident_id):
        # Verifies the incident before using its identity in a filename.
        default = self.target(incident_id)
        suffix = incident_id.split(':')[1]
        paths = sorted(self.repository.directory.glob(f'analyst-review-v1-{suffix}-*.json'))
        rows = []
        targets = {None: default}
        try:
            for sequence, path in enumerate(paths):
                if path.name != f'analyst-review-v1-{suffix}-{sequence:08d}.json':
                    raise ValueError('Missing or unexpected analyst review revision')
                row = read_record(path)
                mapping_id = row['reviewed_target']['target']['mapping_id']
                if mapping_id not in targets:
                    targets[mapping_id] = self.target(incident_id, mapping_id)
                expected = self._record(targets[mapping_id], decision=row['decision'], reviewer=row['reviewer'],
                                        replay_source=row['provenance']['source_sha256'],
                                        rationale=row['rationale'], timestamp=row['decision_timestamp'],
                                        sequence=sequence, previous=rows[-1] if rows else None)
                if row != expected:
                    raise ValueError('Stale/tampered analyst review target or chain')
                if rows and datetime.fromisoformat(row['decision_timestamp']) < datetime.fromisoformat(rows[-1]['decision_timestamp']):
                    raise ValueError('Analyst review timestamps must be chronological')
                rows.append(row)
        except (KeyError, TypeError) as exc:
            raise ValueError('Incomplete analyst review schema/provenance') from exc
        return rows

    def submit(self, incident_id, *, decision, reviewer, rationale, expected_target_sha256, mapping_id=None):
        self.repository.require_writable()
        snapshot = self.target(incident_id, mapping_id)
        if expected_target_sha256 != snapshot['target_sha256']:
            raise ValueError('Stale analyst review target; retrieve and review the current context')
        rows = self.history(incident_id)
        record = self._record(snapshot, decision=decision, reviewer=reviewer, rationale=rationale,
                              timestamp=now(), sequence=len(rows), previous=rows[-1] if rows else None)
        if rows and datetime.fromisoformat(record['decision_timestamp']) < datetime.fromisoformat(rows[-1]['decision_timestamp']):
            raise ValueError('Analyst review clock moved backwards')
        # A second binding check closes changes during chain verification.
        if snapshot != self.target(incident_id, mapping_id):
            raise ValueError('Review context changed during submission')
        path = self.repository.directory / f"analyst-review-v1-{incident_id.split(':')[1]}-{len(rows):08d}.json"
        publish(self.repository.directory, path, record)
        return record
