"""Derived incident reports from revalidated local artifacts; no provider calls."""

import copy
import html
import json
from pathlib import Path
import re

from ml.pipeline.schema import digest
from ml.pipeline.store import file_sha256
from .analysis import AnalysisEngine, _timestamp
from .ai_artifact import AIArtifact
from .analyst_review import publish, read_record
from .attack_mapping import AttackMapper
from .investigation import Investigator
from .repository import now

SCHEMA = 'nids-incident-report-v1'
POLICY = 'validated-artifact-presentation-v1'


def _section(data, *, source, artifact_id=None, schema=None):
    return dict(status='available', source=source, artifact_id=artifact_id,
                schema_version=schema or data.get('schema_version'), sha256=digest(data), data=copy.deepcopy(data))


def _unavailable(reason):
    return dict(status='unavailable', reason=reason, data=None)


class IncidentReporter:
    def __init__(self, repository):
        self.investigator = Investigator(repository)
        self.repository = self.investigator.repository

    def _inventory(self):
        # Exclude generated report snapshots and unpublished temporary writes.
        prefixes = ('revision-', 'observables-v1-', 'timeline-v1-', 'analysis-v1-',
                    'ai-analysis-v1-', 'attack-mappings-v1-', 'analyst-review-v1-',
                    'response-recommendations-v1-')
        return {p.name:file_sha256(p) for p in sorted(self.repository.directory.iterdir())
                if p.is_file() and p.name.startswith(prefixes) and p.suffix=='.json'}

    def generate(self, incident_id, *, generation_timestamp=None):
        inventory = self._inventory()
        investigation = self.investigator.investigate(incident_id)
        suffix = incident_id.split(':')[1]
        sections = {}
        exclusions = []
        def artifact(name, prefix, load, derive, id_field):
            saved = (self.repository.directory / f'{prefix}-{suffix}.json').exists()
            data = load(incident_id) if saved else derive(incident_id)
            sections[name] = _section(data, source='persisted' if saved else 'derived',
                                      artifact_id=data.get(id_field), schema=data['schema_version'])
            return data
        timeline = artifact('timeline','timeline-v1',self.repository.load_timeline,
                            self.investigator.timeline,'timeline_id')
        if (self.repository.directory/f'observables-v1-{suffix}.json').exists():
            observables = self.repository.load_observables(incident_id)
            sections['observables'] = _section(observables,source='persisted')
        elif timeline['observable_link_status'] == 'verified':
            sections['observables'] = _section(self.investigator.observables(incident_id),source='derived')
        else:
            sections['observables'] = _unavailable(timeline['observable_link_status'])
        analysis = artifact('analysis','analysis-v1',self.repository.load_analysis,
                            self.investigator.analysis,'analysis_id')
        mappings = artifact('attack_mappings','attack-mappings-v1',self.repository.load_attack_mappings,
                            self.investigator.attack_mappings,'mapping_collection_id')
        if (self.repository.directory/f'ai-analysis-v1-{suffix}.json').exists():
            audit = AIArtifact(self.repository).load(incident_id)
            ai = audit['result']
            sections['ai_analysis'] = _section(ai,source='persisted_replayed',artifact_id=ai.get('ai_analysis_id'))
            sections['ai_analysis']['audit_sha256'] = digest(audit)
            sections['ai_analysis']['guarded_status'] = ai['status']
            if ai['status'] in ('unavailable','rejected'):
                exclusions.append(dict(section='ai_analysis',reason=ai['error_code'],
                                       detail='Validated failure record retained; no successful AI analysis fabricated'))
        else:
            sections['ai_analysis'] = _unavailable('no_persisted_ai_artifact; no provider invoked')
        reviews = self.repository.load_reviews(incident_id)
        sections['analyst_reviews'] = _section(dict(schema_version='nids-analyst-review-v1',
            history=reviews, latest_review_id=reviews[-1]['review_id'] if reviews else None),source='persisted_history')
        recommendations = []
        known_reviews = {r['review_id'] for r in reviews}
        # Do not silently ignore a saved recommendation for a missing review.
        for path in sorted(self.repository.directory.glob('response-recommendations-v1-*.json')):
            record = read_record(path)
            if record['incident_id'] == incident_id and record['review_id'] not in known_reviews:
                raise ValueError('Report recommendation references an absent review')
        for review in reviews:
            rid = review['review_id']
            path = self.repository.directory/f"response-recommendations-v1-{rid.split(':')[1]}.json"
            if path.exists():
                data = self.repository.load_response_recommendations(incident_id,rid)
                source = 'persisted'
            elif review == reviews[-1]:
                data = self.investigator.response_recommendations(incident_id,rid)
                source = 'derived'
            else:
                exclusions.append(dict(section='response_recommendations',review_id=rid,
                                       reason='no_saved_recommendations_for_superseded_review'))
                continue
            item = _section(data,source=source,artifact_id=data['recommendation_collection_id'])
            item['is_latest_review'] = review == reviews[-1]
            recommendations.append(item)
        sections['response_recommendations'] = (_section(dict(schema_version='nids-response-recommendation-v1',
            collections=recommendations),source='validated_derived_presentation') if reviews else _unavailable('no_recorded_analyst_review'))
        for name in ('observables','timeline','analysis','ai_analysis','attack_mappings',
                     'analyst_reviews','response_recommendations'):
            section = sections[name]
            if section['status']=='unavailable':
                exclusions.append(dict(section=name,reason=section['reason']))
        # Bind every component to this freshly reverified baseline evidence.
        baseline = AnalysisEngine(self.repository).generate(incident_id)
        for data in (timeline,analysis,mappings):
            if data['integrity_reference'] != baseline['integrity_reference']:
                raise ValueError('Report artifact evidence binding mismatch')
        if investigation != self.investigator.investigate(incident_id) or inventory != self._inventory():
            raise ValueError('Report inputs changed during generation')
        timestamp = _timestamp(generation_timestamp)
        endpoint_roles = {}
        for event in investigation['sessions'] + investigation['observations']:
            for role in ('source','destination'):
                if event[role] is not None:
                    key = (role,digest(event[role]))
                    endpoint_roles.setdefault(key,dict(role=role,endpoint=copy.deepcopy(event[role]),event_ids=[]))['event_ids'].append(event['event_id'])
        role_records = [dict(row,event_ids=sorted(set(row['event_ids']))) for _,row in sorted(endpoint_roles.items())]
        model = dict(schema_version=SCHEMA, incident_id=incident_id, generation_timestamp=timestamp,
            timestamp_basis='recorded_report_generation_time' if timestamp else 'not_recorded_deterministic_draft',
            authority='derived presentation only; original evidence and validated artifacts remain authoritative',
            incident=copy.deepcopy(investigation['incident']),
            executive_summary=copy.deepcopy(analysis['incident_summary']),
            technical_summary=dict(session_count=len(investigation['sessions']), observation_count=len(investigation['observations']),
                rule_alert_count=len(investigation['alerts']), scope='bounded incident membership only',
                references=copy.deepcopy(analysis['incident_summary']['references'])),
            endpoints=dict(classification='observed endpoints; affected/compromised status not established',
                           values=copy.deepcopy(investigation['endpoints']), roles=role_records),
            evidence=dict(capture=copy.deepcopy(investigation['capture']),
                stored_capture_reference=investigation['stored_capture_path'],
                evidence_chain=copy.deepcopy(investigation['evidence_chain']),
                integrity=copy.deepcopy(investigation['integrity'])),
            sections=sections, unavailable_or_excluded=exclusions,
            execution_status='not_executed', execution_authorized=False, executed_actions=[],
            ml=copy.deepcopy(investigation['ml']),
            limitations=copy.deepcopy(analysis['uncertainty']+analysis['limitations']) + [
                'Report generation neither performs nor approves response actions.',
                'AI output is an analytical aid; candidates, hypotheses and analyst decisions are not proof of maliciousness.',
                'Historical recommendations remain proposals; latest-review flags distinguish superseded decisions.',
                'Local digests are consistency checks, not signatures or an external immutable audit log.'],
            provenance=dict(policy_version=POLICY, reporter_source_sha256=file_sha256(Path(__file__)),
                source_artifacts=inventory, baseline_sha256=digest(baseline),
                knowledge=copy.deepcopy(mappings['knowledge']), integrity_reference=baseline['integrity_reference']))
        identity = {k:v for k,v in model.items() if k not in ('generation_timestamp','timestamp_basis')}
        model['report_id'] = 'report:'+digest(identity)
        return model

    def validate(self, model):
        try:
            if model['schema_version'] != SCHEMA:
                raise ValueError('Unsupported incident report schema')
            expected = self.generate(model['incident_id'], generation_timestamp=model['generation_timestamp'])
            if model != expected:
                raise ValueError('Stale/tampered incident report or dependencies')
        except (KeyError,TypeError) as exc:
            raise ValueError('Incomplete incident report schema/provenance') from exc
        return model

    def save(self, incident_id):
        model = self.generate(incident_id,generation_timestamp=now())
        path = self.repository.directory/f"report-v1-{model['report_id'].split(':')[1]}.json"
        if path.exists():
            return self.load(incident_id,model['report_id'])
        publish(self.repository.directory,path,model)
        return model

    def load(self, incident_id, report_id):
        self.investigator.investigate(incident_id)
        if not isinstance(report_id,str) or re.fullmatch(r'report:[0-9a-f]{64}',report_id) is None:
            raise ValueError('Invalid report ID')
        model = read_record(self.repository.directory/f"report-v1-{report_id.split(':')[1]}.json")
        if model['incident_id'] != incident_id or model['report_id'] != report_id or model['generation_timestamp'] is None:
            raise ValueError('Persisted report identity/timestamp mismatch')
        return self.validate(model)

    def markdown(self, model):
        """Validate before rendering. Untrusted strings cannot inject Markdown/HTML."""
        self.validate(model)
        def text(value):
            value = html.escape(str(value),quote=True).replace('\n',' ')
            return re.sub(r'([\\`*_{}\[\]()#+.!|>~-])',r'\\\1',value)
        sections = model['sections']
        analysis = sections['analysis']['data']
        technical = model['technical_summary']
        lines = ['# Incident report', '', text(model['incident_id']), '',
                 'Derived presentation; consult original evidence and artifact digests.', '',
                 f"Lifecycle: {text(model['incident']['status'])}",
                 '**Response execution: not_executed. No action was automatically executed.**', '',
                 '## Executive summary','',text(model['executive_summary']['statement']), '',
                 '## Technical summary','',
                 f"{technical['session_count']} sessions, {technical['observation_count']} observations, {technical['rule_alert_count']} rule alerts; bounded incident membership only.", '',
                 '## Observed endpoints','',text(model['endpoints']['classification']),'']
        for row in model['endpoints']['roles']:
            lines.append(f"- {text(row['role'])}: {text(row['endpoint']['ip'])}:{text(row['endpoint']['port'])}; source event IDs retained in the JSON appendix.")
        lines.append('')
        for title,key in [('Observed facts','observed_facts'),('Supported patterns and hypotheses','findings'),('Unknowns / insufficient evidence','unknowns')]:
            lines += ['## '+title,'']
            for row in analysis[key]:
                lines += [f"- {text(row['category'])} / {text(row['status'])}: {text(row['statement'])}",
                          f"  Claim: {text(row['claim_id'])}; citations retained in the validated JSON appendix."]
            lines.append('')
        for name in ('observables','timeline','analysis','ai_analysis','attack_mappings',
                     'analyst_reviews','response_recommendations'):
            section = sections[name]
            lines += ['## '+name.replace('_',' ').title(), '', f"Status: {text(section['status'])}"]
            if section['status']=='unavailable':
                lines += [text(section['reason']),'']
                continue
            lines += [f"Source: {text(section['source'])}; SHA-256: {text(section['sha256'])}",'']
            data = section['data']
            if name=='observables':
                for row in data['candidates']:
                    lines.append(f"- {text(row['observable_type'])}: {text(row['normalized_value'])} — observed/IOC candidate, maliciousness not assessed; {text(row['observable_id'])}")
            elif name=='timeline':
                lines.append(text(data['ordering_policy']))
                for row in data['entries']:
                    timing=row['timing']
                    lines.append(f"- {text(timing['state'])}: [{text(timing['earliest'])}, {text(timing['latest'])}] — {text(row['description'])}; {text(row['timeline_event_id'])}")
            elif name=='ai_analysis':
                lines += [f"Guarded status: {text(data['status'])}; outcome: {text(data['outcome'])}.",
                          'AI output is an analytical aid; unsupported claims are not findings.']
                lines.extend(text(json.dumps(r,sort_keys=True)) for r in data['unsupported_claims'])
            elif name=='attack_mappings':
                lines.append(text(data['assessment']))
                for row in data['mappings']:
                    lines.append(f"- {text(row['technique_id'])} {text(row['technique_name'])}: {text(row['status'])}; {text(row['rationale'])}; {text(row['mapping_id'])}")
            elif name=='analyst_reviews':
                for row in data['history']:
                    lines.append(f"- Caller-supplied reviewer {text(row['reviewer'])}, {text(row['decision_timestamp'])}: {text(row['decision'])}; rationale: {text(row['rationale'])}; {text(row['review_id'])}")
            elif name=='response_recommendations':
                for item in data['collections']:
                    lines.append(f"Latest review: {text(item['is_latest_review'])}; {text(item['data']['review_id'])}")
                    for row in item['data']['recommendations']:
                        lines.append(f"- {text(row['action_type'])}: {text(row['rationale'])} — requires analyst approval, not executed; {text(row['recommendation_id'])}")
            lines.append('')
        lines += ['## Uncertainty and limitations','']+[f'- {text(v)}' for v in model['limitations']]
        lines += ['', '## Validated JSON appendix', '',
                  'All artifact versions, citations, timing states, exclusions and digests are preserved below.','']
        payload = json.dumps(model,indent=2,sort_keys=True,ensure_ascii=True,allow_nan=False)
        fence = '`'*max(3,1+max((len(r) for r in re.findall(r'`+',payload)),default=0))
        lines += [fence+'json',payload,fence,'']
        return '\n'.join(lines)
