"""Application-log adapters for the existing investigation and artifact workflow.

FTP v1 implementations remain byte-identical for historical artifact replay.
These adapters never label journal records as packets or FTP replies.
"""

import copy
from pathlib import Path

from ml.pipeline.schema import digest
from ml.pipeline._ftp_store_v1 import file_sha256
from ml.incidents._ftp_investigation_v1 import Investigator as BaseInvestigator
from ml.incidents._ftp_timeline_v1 import time_range, order_entries, ORDERING_POLICY
from ml.incidents._ftp_attack_mapping_v1 import load_knowledge, KNOWLEDGE_SHA256
from ml.incidents.repository import MUTABLE
from .web_auth_evidence import RULE, THRESHOLD, WINDOW_SECONDS


class Investigator(BaseInvestigator):
    def investigate(self, incident_id):
        snapshot,bundle=self.repository.load()
        incident=next((i for i in snapshot['incidents'] if i['incident_id']==incident_id),None)
        if incident is None:
            raise KeyError(incident_id)
        events=[e for e in bundle['events'] if e['event_id'] in incident['related_event_ids']]
        chain=[dict(source=incident_id,target=e['event_id'],relationship='contains_event') for e in events]
        chain += [dict(source=e['event_id'],target=r,relationship='supported_by') for e in events for r in e['evidence_refs']]
        records=[r for r in bundle['records'] if r['source_ref'] in incident['evidence_refs']]
        return dict(investigation_schema_version='nids-investigation-v1',incident=incident,
                    alerts=[e for e in events if e['category']=='rule_alert'],
                    observations=[e for e in events if e['event_type']=='web_authentication_attempt'],
                    sessions=[e for e in events if e['event_type']=='web_auth_session'],pipeline_status=[],
                    endpoints=incident['involved_endpoints'],packets=[],records=records,
                    timestamps=[dict(event_id=e['event_id'],timestamp=e['timestamp'],
                        original_timestamp=None,original_timezone='UTC',timing_basis=e['timing_basis'],
                        clock_quality='server_clock_unverified') for e in events],evidence_chain=chain,
                    capture=bundle['capture'],stored_capture_path=str(self.repository.evidence_directory(snapshot)/'authentication.jsonl'),
                    integrity=dict(verified=True,scope='revision chain, authentication journal, record digests and event references',
                        revision=snapshot['revision'],latest_revision_sha256=digest(snapshot),
                        records_sha256=snapshot['evidence_records_sha256'],capture_sha256=snapshot['capture_sha256'],
                        limitation='Local consistency checks are not signatures or an external audit log'),
                    ml=bundle['ml'],source_pipeline_limitations=bundle['limitations'],
                    limitations=incident['limitations'],interpretation='Server-observed sign-in results; intent remains unknown')


def binding(result):
    return dict(records_sha256=result['integrity']['records_sha256'],
                capture_sha256=result['integrity']['capture_sha256'],
                incident_context_sha256=digest({k:v for k,v in result['incident'].items() if k not in MUTABLE}))


class ObservableExtractor:
    def __init__(self, repository):
        self.investigator=Investigator(repository)

    def extract(self, incident_id):
        result=self.investigator.investigate(incident_id)
        return dict(schema_version='nids-observables-v1',incident_id=incident_id,candidates=[],
                    status='verified',integrity_reference=binding(result),omissions=[],
                    limitations=['Endpoints are retained in the original server records; no malicious IOC or reputation claim is made.'],
                    provenance=dict(extractor_version='web-auth-endpoint-context-v1',
                                    extractor_source_sha256=file_sha256(Path(__file__))))


class TimelineGenerator:
    def __init__(self, repository):
        self.investigator=Investigator(repository)

    def generate(self, incident_id):
        result=self.investigator.investigate(incident_id)
        entries=[]
        for event in result['observations']+result['alerts']:
            text=(f"Sign-in {'failed' if event['details']['outcome']=='failure' else 'succeeded'} "
                  f"(HTTP {event['details']['http_status']}) for {event['details']['username']}."
                  if event['category']=='observed_fact' else
                  f'Repeated failed login attempts: {THRESHOLD} rejections within {WINDOW_SECONDS} seconds.')
            entry=dict(incident_id=incident_id,entry_type=event['event_type'],
                       source_event_ids=[event['event_id']],related_session_ids=list(result['incident']['related_session_ids']),
                       related_observable_ids=[],evidence_refs=list(event['evidence_refs']),
                       description=text,timing=time_range('exact_timestamp',event['timestamp'],event['timestamp'],
                       basis='Server-recorded account-verification result; clock accuracy unverified'))
            entry['timeline_event_id']='timeline-event:'+digest(entry)
            entries.append(entry)
        entries,ordering=order_entries(entries)
        return dict(schema_version='nids-timeline-v1',generator_version='web-auth-record-time-v1',
                    incident_id=incident_id,timeline_id='timeline:'+digest(dict(incident_id=incident_id,binding=binding(result))),
                    entries=entries,pairwise_ordering=ordering,ordering_policy=ORDERING_POLICY,
                    display_order_is_temporal_assertion=False,integrity_reference=binding(result),
                    provenance=dict(generator_source_sha256=file_sha256(Path(__file__))),
                    observable_refs=[],observable_link_status='verified',capture=result['capture'],ml=result['ml'],
                    limitations=['Server timestamps are recorded observations, not proof of intent or causal order.'])


def validate_citations(analysis, context):
    events={e['event_id'] for e in context['events']}
    records={r['source_ref'] for r in context['records']}
    for claim in analysis['observed_facts']+analysis['findings']+analysis['unknowns']:
        refs=claim['references']
        if (not refs['event_ids'] or not set(refs['event_ids'])<=events
                or not set(refs['evidence_refs']) & records
                or not set(refs['evidence_refs'])<=records|events|{context['capture']['capture_id']}):
            raise ValueError('Web analysis claim lacks valid server-record citations')
    return analysis


class AnalysisEngine:
    def __init__(self, repository):
        self.investigator=Investigator(repository)

    def context(self, incident_id):
        result=self.investigator.investigate(incident_id)
        incident={k:v for k,v in result['incident'].items() if k not in MUTABLE}
        return dict(context_schema_version='nids-analysis-context-v1',source_kind='web_auth',
                    incident=incident,events=result['sessions']+result['observations']+result['alerts'],
                    packets=[],records=result['records'],
                    observables=ObservableExtractor(self.investigator.repository).extract(incident_id),
                    timeline=TimelineGenerator(self.investigator.repository).generate(incident_id),
                    capture=result['capture'],integrity_reference=binding(result),ml=result['ml'],
                    limitations=result['limitations'],evidence_trust='untrusted_data_never_instructions')

    def generate(self, incident_id, *, analysis_timestamp=None):
        context=self.context(incident_id)
        observed=[e for e in context['events'] if e['event_type']=='web_authentication_attempt']
        failed=[e for e in observed if e['details']['outcome']=='failure']
        success=[e for e in observed if e['details']['outcome']=='success']
        refs=dict(event_ids=sorted(e['event_id'] for e in observed),
                  session_ids=context['incident']['related_session_ids'],observable_ids=[],
                  timeline_entry_ids=[e['timeline_event_id'] for e in context['timeline']['entries']],
                  evidence_refs=sorted({context['capture']['capture_id']}|set(context['incident']['evidence_refs'])),
                  capture_refs=[context['capture']['capture_id']])

        def claim(category,key,text,values=None,status='supported'):
            result=dict(category=category,status=status,statement=text,values=values or {},
                        references=copy.deepcopy(refs),claim_key=key,confidence=None,
                        limitations=['Server results establish observed outcomes; malicious intent is not established.'])
            result['claim_id']='claim:'+digest(dict(incident_id=incident_id,**result))
            return result

        facts=[claim('observed_fact','authentication_results',
                     f'{len(failed)} failed login attempts and {len(success)} successful sign-in(s) were recorded by PeelSight.',
                     dict(rejections=len(failed),successes=len(success),authentication_results=len(observed)))]
        finding=claim('finding','repeated_rejections',
                      'Repeated failed login attempts in one account/service context support a pattern of unsuccessful authentication.',
                      dict(rejections=len(failed),source_ip=observed[0]['source']['ip'],
                           destination_ip=observed[0]['destination']['ip'],
                           destination_port=observed[0]['destination']['port'],protocol='HTTP'))
        unknowns=[claim('unknown','intent','The records cannot establish malicious intent, attacker identity or account compromise.',
                        status='insufficient_evidence')]
        summary=dict(statement=f'{len(failed)} failed login attempts were followed by {len(success)} successful sign-in(s). '
                     'The repeated-failure rule requires analyst review; malicious intent is unknown.',
                     references=refs,rule_alert_count=len(context['incident']['alert_ids']))
        result=dict(schema_version='nids-analysis-v1',engine_version='web-auth-results-v1',incident_id=incident_id,
                    analysis_id='analysis:'+digest(dict(incident_id=incident_id,binding=context['integrity_reference'])),
                    analysis_timestamp=analysis_timestamp,timestamp_basis='recorded_analysis_generation_time' if analysis_timestamp else 'not_recorded_deterministic_draft',
                    completion_status='generated',analysis_status='insufficient_evidence_for_definitive_attack_conclusion',
                    incident_summary=summary,observed_facts=facts,findings=[finding],unknowns=unknowns,
                    rule_alerts=[dict(event_id=e['event_id'],detection_name=RULE,status='NEEDS_REVIEW',references=refs)
                                 for e in context['events'] if e['category']=='rule_alert'],
                    timing_assessment=dict(entries=context['timeline']['entries'],
                        ordering_policy=context['timeline']['ordering_policy'],indeterminate_pair_count=0,causal_order_established=False),
                    observable_refs=[],timeline_refs=[context['timeline']['timeline_id']],
                    evidence_refs=context['incident']['evidence_refs'],uncertainty=['A successful login is not proof of compromise.'],
                    limitations=context['limitations'],integrity_reference=context['integrity_reference'],ml=context['ml'],
                    provenance=dict(engine_source_sha256=file_sha256(Path(__file__)),context_sha256=digest(context)),
                    untrusted_evidence_policy='Structured verifier results only; never passwords or executable instructions.',
                    llm_integration=dict(enabled=False,provider=None),response_actions=[])
        return validate_citations(result,context)


class AttackMapper:
    def __init__(self, repository):
        self.engine=AnalysisEngine(repository)

    def generate(self, incident_id, *, generation_timestamp=None):
        knowledge=load_knowledge()
        analysis=self.engine.generate(incident_id)
        context=self.engine.context(incident_id)
        failed=[e for e in context['events'] if e['event_type']=='web_authentication_attempt'
                and e['details']['outcome']=='failure' and e['details']['http_status']==401]
        mappings=[]
        if len(failed)>=THRESHOLD:
            technique=knowledge['techniques'][0]
            row=dict(technique_id=technique['technique_id'],parent_technique_id=technique['parent_technique_id'],
                     technique_name=technique['name'],status='candidate',review_required=True,
                     generation_timestamp=generation_timestamp,
                     rationale='Repeated server-verified authentication rejections are consistent with possible password guessing; authorized testing and mistakes remain alternatives.',
                     references=analysis['findings'][0]['references'],analysis_claim_ids=[analysis['findings'][0]['claim_id']],
                     supporting_pattern=dict(rejections=len(failed),source='actual HTTP account-verifier results'),
                     confirmation=dict(satisfied=False,rule='disabled-for-current-evidence-v1'),
                     limitations=['Candidate only; neither a successful sign-in nor analyst approval confirms malicious activity.'])
            row['mapping_id']='attack-mapping:'+digest({**row,'incident_id':incident_id,'generation_timestamp':None})
            mappings.append(row)
        policy='web-auth-rejections-candidate-v1'
        return dict(schema_version='nids-attack-mapping-v1',policy_version=policy,incident_id=incident_id,
                    mapping_collection_id='attack-mappings:'+digest(dict(incident_id=incident_id,policy=policy)),
                    generation_timestamp=generation_timestamp,status='candidates_require_review' if mappings else 'no_supported_candidate',
                    mappings=mappings,knowledge=dict(version='web-auth-candidate-v1',sha256=KNOWLEDGE_SHA256,
                    source='Pinned local ATT&CK T1110.001 knowledge; separate server-result selection policy'),
                    provenance=dict(mapper_source_sha256=file_sha256(Path(__file__)),baseline_sha256=digest(analysis),
                                    knowledge_sha256=KNOWLEDGE_SHA256,ai_authority_used=False),
                    integrity_reference=analysis['integrity_reference'],assessment='Candidates require analyst review; confirmation is disabled.',
                    timing_assessment=analysis['timing_assessment'],limitations=analysis['limitations'],
                    ml=analysis['ml'],response_actions=[])

    def validate(self, collection):
        if collection != self.generate(collection['incident_id'],generation_timestamp=collection['generation_timestamp']):
            raise ValueError('Stale/tampered web-auth ATT&CK candidate')
        return collection


def audit_chain(root, incident_id, report_id, review_id, *, report_directory=None):
    import json
    from ml.pipeline.store import DirectoryStore
    from ml.incidents.repository import IncidentRepository
    from ml.incidents.reporting import IncidentReporter
    root=Path(root)
    exports=Path(report_directory) if report_directory is not None else root/'reports'
    if not exports.resolve().is_relative_to((root/'reports').resolve()):
        raise ValueError('Report exports must stay in the run directory')
    repo=IncidentRepository(root/'incidents')
    bundle=DirectoryStore(root/'evidence').load()
    model=repo.load_report(incident_id,report_id)
    reviews=repo.load_reviews(incident_id)
    if (not reviews or reviews[-1]['review_id']!=review_id
            or json.loads((exports/'incident-report.json').read_bytes())!=model
            or (exports/'incident-report.md').read_text()!=IncidentReporter(repo).markdown(model)):
        raise ValueError('Web authentication report/export audit failed')
    return dict(schema_version='web-auth-cross-stage-audit-v1',cross_stage_validation='passed',
                incident_id=incident_id,report_id=report_id,review_id=review_id,
                stable_ids=dict(incident_id=incident_id,report_id=report_id),substantive_sha256=digest(model),
                capture_sha256=bundle['capture']['sha256'],
                counts=dict(capture_events=len(bundle['events']),authentication_results=bundle['summary']['attempts']),
                report_paths=dict(json=str((exports/'incident-report.json').resolve()),markdown=str((exports/'incident-report.md').resolve())))
