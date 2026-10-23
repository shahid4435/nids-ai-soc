"""Replayable audit sidecar for the unchanged guarded AI adapter.

Only explicitly requested generation contacts a supplied provider. Loading replays
bounded structured output locally; provider exceptions and malformed text are not
stored. Raw valid provider output is untrusted audit data, never report prose.
"""

import copy
from pathlib import Path

from ml.pipeline.store import file_sha256
from .analysis import _timestamp
from .ai_analysis import GuardedAnalysisAdapter, MockProvider
from .analyst_review import publish, read_record

SCHEMA = 'nids-ai-artifact-v1'


class _Replay:
    def __init__(self, raw=None, fail=False):
        self.raw, self.fail = raw, fail

    def generate(self, request):
        if self.fail:
            raise RuntimeError('Sanitized provider failure replay')
        return self.raw


class _ReplayMock(_Replay, MockProvider):
    pass


class _Capture:
    def __init__(self, provider):
        self.provider, self.raw = provider, None

    def generate(self, request):
        self.raw = self.provider.generate(request)
        return self.raw


class _CaptureMock(_Capture, MockProvider):
    pass


class AIArtifact:
    def __init__(self, repository):
        from .investigation import Investigator
        self.repository = Investigator(repository).repository

    def _path(self, incident_id):
        return self.repository.directory / f"ai-analysis-v1-{incident_id.split(':')[1]}.json"

    def save(self, incident_id, provider=None, **metadata):
        # Verify identity before building the path; do not call provider on reuse.
        GuardedAnalysisAdapter(self.repository).request(incident_id)
        path = self._path(incident_id)
        if path.exists():
            return self.load(incident_id)
        captured = (_CaptureMock(provider) if isinstance(provider, MockProvider) else _Capture(provider)) if provider else None
        result = GuardedAnalysisAdapter(self.repository, captured, **metadata).generate(incident_id)
        if result['status'] in ('validated_baseline_selection', 'needs_review'):
            replay = dict(mode='structured_response', raw_output=captured.raw)
        elif result['status'] == 'rejected':
            replay = dict(mode='rejected')  # Discard malformed/sensitive text.
        else:
            replay = dict(mode=result['error_code'])  # Fixed sanitized code only.
        record = dict(schema_version=SCHEMA, incident_id=incident_id, result=result, replay=replay,
                      source_sha256=file_sha256(Path(__file__)))
        self.validate(record, incident_id)
        publish(self.repository.directory, path, record)
        return record

    def validate(self, record, incident_id):
        try:
            if (record['schema_version'] != SCHEMA or record['incident_id'] != incident_id
                    or record['source_sha256'] != file_sha256(Path(__file__))):
                raise ValueError('AI artifact schema/incident/source version mismatch')
            result, replay = record['result'], record['replay']
            timestamp = _timestamp(result['generation_timestamp'])
            if timestamp is None or timestamp != result['generation_timestamp']:
                raise ValueError('AI artifact requires canonical generation time')
            metadata = result['provider_metadata']
            mode = replay['mode']
            if mode == 'structured_response' and set(replay) == {'mode', 'raw_output'}:
                provider = (_ReplayMock if metadata['mock'] else _Replay)(replay['raw_output'])
            elif mode in ('rejected', 'provider_failure') and set(replay) == {'mode'}:
                provider = (_ReplayMock if metadata['mock'] else _Replay)('{}', fail=mode=='provider_failure')
            elif mode == 'provider_not_configured' and set(replay) == {'mode'}:
                provider = None
            else:
                raise ValueError('Invalid AI replay mode')
            expected = GuardedAnalysisAdapter(self.repository, provider,
                provider_name=metadata['provider'], model_name=metadata['model']).generate(incident_id)
            expected['generation_timestamp'] = timestamp
            canonical = dict(schema_version=SCHEMA, incident_id=incident_id, result=expected,
                             replay=copy.deepcopy(replay), source_sha256=file_sha256(Path(__file__)))
            if record != canonical:
                raise ValueError('AI artifact does not match verified context/guarded output')
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError('Incomplete AI artifact schema/provenance') from exc
        return record

    def load(self, incident_id):
        GuardedAnalysisAdapter(self.repository).request(incident_id)
        return self.validate(read_record(self._path(incident_id)), incident_id)
