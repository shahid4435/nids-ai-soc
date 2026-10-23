"""Evidence preservation/investigation proposals only; no action execution API."""

import copy
from datetime import datetime
from pathlib import Path

from ml.pipeline.schema import digest
from ml.pipeline.store import file_sha256
from .analysis import _timestamp
from .analyst_review import AnalystWorkflow, publish, read_record
from .repository import now

SCHEMA = 'nids-response-recommendation-v1'
POLICY = 'bounded-evidence-investigation-only-v1'


class ResponseRecommendations:
    def __init__(self, repository):
        self.workflow = AnalystWorkflow(repository)
        self.repository = self.workflow.repository

    def _review(self, incident_id, review_id, *, require_latest):
        rows = self.workflow.history(incident_id)
        review = next((r for r in rows if r['review_id']==review_id), None)
        if review is None:
            raise ValueError('Unknown analyst review reference')
        if require_latest and review != rows[-1]:
            raise ValueError('Superseded review; recommendations require the latest decision')
        return review

    def _build(self, review, timestamp):
        timestamp = _timestamp(timestamp)
        if timestamp and datetime.fromisoformat(timestamp) < datetime.fromisoformat(review['decision_timestamp']):
            raise ValueError('Recommendation predates its analyst review')
        target = review['reviewed_target']
        provenance = dict(policy_version=POLICY, source_sha256=file_sha256(Path(__file__)),
                          review_sha256=digest(review), target_sha256=target['target_sha256'])
        recommendations = []
        # Current evidence never establishes a need for disruptive containment.
        # An approved candidate does not increase confidence or establish intent.
        for action, rationale in (
            ('preserve_evidence', 'Retain the existing capture, evidence digests and review history to preserve the bounded observations for further examination.'),
            ('collect_additional_logs', 'Seek authorised authentication/service logs to clarify rejected exchanges and distinguish testing or mistakes from intentional guessing.'),
            ('investigate_additional_sessions', 'Inspect available sessions outside the bounded incident and document coverage limits; do not assume they share intent or cause.')):
            identity = dict(schema_version=SCHEMA, incident_id=review['incident_id'], review_id=review['review_id'],
                            action_type=action, policy_version=POLICY)
            recommendations.append(dict(
                **identity, recommendation_id='recommendation:'+digest(identity),
                status='requires_analyst_approval', requires_analyst_approval=True,
                recommendation_only=True, execution_authorized=False, executed=False,
                rationale=rationale, review_decision=review['decision'],
                mapping_refs=[target['target']['mapping_id']] if target['target']['mapping_id'] else [],
                analysis_refs=[target['target']['analysis_id']],
                references=copy.deepcopy(target['references']), analysis_claim_ids=copy.deepcopy(target['analysis_claim_ids']),
                priority=None, severity=None, confidence=None,
                uncertainty=['Analyst approval is not proof of maliciousness, compromise, attribution or causality.',
                             'Current evidence justifies preservation and investigation only; no disruptive action is proposed.',
                             'Review decision applies to the referenced analysis/candidate, not to these recommendations.'],
                generation_timestamp=timestamp, provenance=copy.deepcopy(provenance)))
        collection_id = dict(incident_id=review['incident_id'],review_id=review['review_id'], policy_version=POLICY)
        return dict(schema_version=SCHEMA, incident_id=review['incident_id'],
                    recommendation_collection_id='recommendations:'+digest(collection_id),
                    review_id=review['review_id'], review_decision=review['decision'],
                    generation_timestamp=timestamp,
                    timestamp_basis='recorded_recommendation_generation_time' if timestamp else 'not_recorded_deterministic_draft',
                    status='requires_analyst_approval', recommendations=recommendations,
                    reviewed_target=copy.deepcopy(target), provenance=provenance,
                    ml=copy.deepcopy(target['ml']),
                    evidence_sufficiency='insufficient_for_disruptive_response',
                    execution_authorized=False, executed=False, executed_actions=[],
                    limitations=['No execution mechanism exists in this layer.',
                                 'Saved recommendations are bound to their historical review; consult review history for subsequent decisions.',
                                 'No automatic retention change, log collection or packet/session investigation is performed.'])

    def generate(self, incident_id, review_id):
        return self._build(self._review(incident_id,review_id,require_latest=True), None)

    def save(self, incident_id, review_id):
        review = self._review(incident_id,review_id,require_latest=True)
        record = self._build(review, now())
        path = self.repository.directory / f"response-recommendations-v1-{review_id.split(':')[1]}.json"
        if path.exists():
            return self.load(incident_id,review_id)
        publish(self.repository.directory,path,record)
        return record

    def load(self, incident_id, review_id):
        # Historical records remain readable after later decisions, but cannot be
        # used to generate a new recommendation from a superseded review.
        review = self._review(incident_id,review_id,require_latest=False)
        path = self.repository.directory / f"response-recommendations-v1-{review_id.split(':')[1]}.json"
        record = read_record(path)
        if record['generation_timestamp'] is None or record != self._build(review,record['generation_timestamp']):
            raise ValueError('Recommendation does not match verified review/evidence/policy')
        return record
