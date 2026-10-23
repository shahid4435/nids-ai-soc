"""Reproducible offline SOC demo/audit; composes existing validated stages.

Reviewer/decision/rationale are explicit demonstration inputs, not an inferred
analyst identity or an automated security judgment. No ML or response execution.
"""

import argparse
import json
from pathlib import Path

from ml.pipeline.offline import ROOT, run as evidence_run
from ml.pipeline.schema import digest, encode
from ml.pipeline.store import DirectoryStore, file_sha256
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.ai_analysis import MockProvider
from ml.incidents.analyst_review import publish, read_record
from ml.incidents.reporting import IncidentReporter
from ml.inference.compatibility import pcap_compatibility_status

SCHEMA = 'nids-offline-integration-v1'


def require(condition, message):
    if not condition:
        raise ValueError('Cross-stage audit: '+message)


def inventory(root):
    return {str(p.relative_to(root)):file_sha256(p) for p in sorted(root.rglob('*'))
            if p.is_file() and p.name!='integration-manifest.json' and not p.name.startswith('.')}


def audit_chain(root, incident_id, report_id, review_id, *, report_directory=None):
    """Reload everything through public validators and check cross-stage closure."""
    root=Path(root)
    exports = Path(report_directory) if report_directory is not None else root/'reports'
    if not exports.resolve().is_relative_to((root/'reports').resolve()):
        raise ValueError('Report exports must remain within the run reports directory')
    bundle=DirectoryStore(root/'evidence').load()
    repo=IncidentRepository(root/'incidents')
    investigator=Investigator(repo)
    investigation=investigator.investigate(incident_id)
    model=repo.load_report(incident_id,report_id)
    sections=model['sections']
    events={e['event_id']:e for e in bundle['events']}
    incident=investigation['incident']
    members=set(incident['related_event_ids'])
    sessions={e['event_id'] for e in investigation['sessions']}
    packets={p['packet_ref'] for p in investigation['packets']}
    capture=bundle['capture']['capture_id']
    refs=members|packets|{capture}
    require(members<=events.keys(),'incident event membership')
    require(set(incident['alert_ids'])=={a['event_id'] for a in investigation['alerts']},'incident alerts')
    require(set(incident['related_session_ids'])==sessions,'incident sessions')
    require(file_sha256(root/'evidence'/'capture.pcap')==bundle['capture']['sha256'],'original capture digest')
    observables=sections['observables']['data']
    observable_ids={o['observable_id'] for o in observables['candidates']} if observables else set()
    timeline=sections['timeline']['data']
    timeline_ids={e['timeline_event_id'] for e in timeline['entries']}
    require(len(timeline_ids)==len(timeline['entries']),'duplicate timeline entries')
    if observables:
        require(len(observable_ids)==len(observables['candidates']),'duplicate observables')
        for row in observables['candidates']:
            require(set(row['source_event_ids'])<=members and set(row['source_session_ids'])<=sessions,'observable sources')
            require(set(row['source_evidence_refs'])<=refs,'observable packet closure')
            require(row['original_capture_reference']['sha256']==bundle['capture']['sha256'],'observable capture')
            require(row['maliciousness']=='not_assessed','observable promoted to malicious IOC')
    for row in timeline['entries']:
        require(set(row['source_event_ids'])<=members,'timeline source event')
        require(set(row['related_session_ids'])<=sessions,'timeline session')
        require(set(row['related_observable_ids'])<=observable_ids,'timeline observable')
        require(set(row['evidence_refs'])<=refs,'timeline evidence closure')
        require(row['capture_refs']==[capture],'timeline capture')
        if row['timing']['state'] in ('interval','session_start_bound','session_end_bound','unknown'):
            require(row['timing']['timestamp'] is None,'timing bound promoted to exact')
    def citations(row):
        r=row['references']
        for kind,allowed in dict(event_ids=members,session_ids=sessions,observable_ids=observable_ids,
                                 timeline_entry_ids=timeline_ids,evidence_refs=refs,capture_refs={capture}).items():
            require(set(r[kind])<=allowed,kind+' contains an invalid cross-stage reference')
        require(bool(set(r['evidence_refs'])&packets),'claim lacks packet evidence')
        require(r['capture_refs']==[capture],'claim missing original capture')
    analysis=sections['analysis']['data']
    claims={c['claim_id']:c for c in analysis['observed_facts']+analysis['findings']+analysis['unknowns']}
    for row in claims.values():citations(row)
    require(all(c['category']=='observed_fact' and c['status']=='supported' for c in analysis['observed_facts']),'fact category changed')
    require(all(c['status']=='hypothesis_only' for c in analysis['findings'] if c['category']=='hypothesis'),'hypothesis promoted')
    require(all(c['status']=='insufficient_evidence' for c in analysis['unknowns']),'unknown promoted')
    ai=sections['ai_analysis']['data']
    if ai:
        for row in ai['findings']+ai['hypotheses']+ai['unknowns']:
            require(row['claim_id'] in claims and row==claims[row['claim_id']],'AI overrides deterministic baseline')
            citations(row)
    mappings=sections['attack_mappings']['data']
    for mapping in mappings['mappings']:
        citations(mapping)
        require(mapping['status']=='candidate' and mapping['confirmation']['satisfied'] is False,'unexpected confirmed mapping')
        require(all(c in claims and claims[c]['category']=='finding' and claims[c]['status']=='supported'
                    for c in mapping['analysis_claim_ids']),'mapping lacks supported behavioral finding')
    reviews=repo.load_reviews(incident_id)
    require(sections['analyst_reviews']['data']['history']==reviews,'report review history mismatch')
    require(reviews and reviews[-1]['review_id']==review_id,'demo review is not current')
    for review in reviews:
        require(review['executed'] is False and review['execution_authorized'] is False,'review authorises execution')
        citations(dict(references=review['reviewed_target']['references']))
    collections=sections['response_recommendations']['data']['collections']
    require(any(c['data']['review_id']==review_id for c in collections),'no reviewed recommendations')
    for item in collections:
        data=item['data']
        require(data['review_id'] in {r['review_id'] for r in reviews},'recommendation review missing')
        require(data['executed'] is False and data['executed_actions']==[],'response executed')
        for row in data['recommendations']:
            citations(row)
            require(row['requires_analyst_approval'] is True and row['execution_authorized'] is False,'proposal became approval')
    require(model['execution_status']=='not_executed' and model['executed_actions']==[],'report claims execution')
    require(bundle['ml']==model['ml'] and model['ml']['status']=='pcap_unvalidated','ML boundary changed')
    require(model['provenance']['integrity_reference']==analysis['integrity_reference'],'report integrity binding')
    require(model['provenance']['knowledge']==mappings['knowledge'],'report knowledge version')
    exported=json.loads((exports/'incident-report.json').read_bytes())
    require(exported==model,'exported JSON differs from validated report')
    require((exports/'incident-report.md').read_text()==investigator.report_markdown(model),'exported Markdown differs from validated report')
    stable_ids=dict(capture_id=capture,event_ids=sorted(events),session_ids=sorted(sessions),
        alert_ids=sorted(incident['alert_ids']),incident_id=incident_id,observable_ids=sorted(observable_ids),
        timeline_id=timeline['timeline_id'],timeline_entry_ids=sorted(timeline_ids),
        analysis_id=analysis['analysis_id'],analysis_claim_ids=sorted(claims),
        mapping_ids=sorted(m['mapping_id'] for m in mappings['mappings']))
    substantive=dict(stable_ids=stable_ids,analysis_status=analysis['analysis_status'],
        facts=analysis['observed_facts'],findings=analysis['findings'],unknowns=analysis['unknowns'],
        timing=analysis['timing_assessment'],ai_status=ai['status'] if ai else 'unavailable_missing',
        review=dict(decision=reviews[-1]['decision'],reviewer=reviews[-1]['reviewer'],rationale=reviews[-1]['rationale']),
        action_types=[r['action_type'] for c in collections if c['is_latest_review'] for r in c['data']['recommendations']],
        execution_status=model['execution_status'])
    return dict(schema_version=SCHEMA,incident_id=incident_id,capture_id=capture,capture_sha256=bundle['capture']['sha256'],
        counts=dict(capture_packets=bundle['capture']['packet_statistics']['packets_read'],
            capture_events=len(bundle['events']),capture_sessions=bundle['summary']['sessions'],
            capture_alerts=bundle['summary']['rule_alerts'],incident_events=len(members),incident_sessions=len(sessions),
            incident_alerts=len(investigation['alerts']),observables=len(observable_ids),timeline_entries=len(timeline_ids),
            analyst_reviews=len(reviews),recommendations=len(substantive['action_types'])),
        deterministic_analysis_status=analysis['analysis_status'],ai_analysis_status=substantive['ai_status'],
        attack_status=mappings['status'],attack_candidates=[dict(mapping_id=m['mapping_id'],technique_id=m['technique_id'],status=m['status']) for m in mappings['mappings']],
        review_id=review_id,review_decision=reviews[-1]['decision'],report_id=report_id,
        execution_status=model['execution_status'],ml_status=model['ml']['status'],
        ml_compatibility=pcap_compatibility_status(),stable_ids=stable_ids,
        substantive_sha256=digest(substantive),cross_stage_validation='passed',
        report_paths=dict(json=str((exports/'incident-report.json').resolve()),markdown=str((exports/'incident-report.md').resolve())))


def run(output, *, pcap=ROOT/'data/pcap/bruteforce.pcap', reviewer, decision, rationale, ai_mode='mock'):
    """One fixture/one incident demo; identical reruns validate/reuse, never append."""
    root,pcap=Path(output).resolve(),Path(pcap).resolve()
    require(ai_mode in ('mock','unavailable','missing'),'unsupported demo AI mode')
    require(decision in ('approved','rejected','needs_more_evidence'),'unsupported demo review decision')
    require(isinstance(reviewer,str) and bool(reviewer.strip()),'explicit reviewer is required')
    require(isinstance(rationale,str) and bool(rationale.strip()),'explicit review rationale is required')
    config=dict(pcap=str(pcap),capture_sha256=file_sha256(pcap),reviewer=reviewer,decision=decision,
                rationale=rationale,ai_mode=ai_mode)
    manifest_path=root/'integration-manifest.json'
    if root.exists():
        if not manifest_path.exists():
            raise ValueError('Incomplete/existing integration output; choose a new directory')
        record=read_record(manifest_path)
        require(record['schema_version']==SCHEMA and record['config']==config,'workspace configuration/version mismatch')
        require(record['source_sha256']==file_sha256(Path(__file__)),'integration runner version changed')
        require(record['files']==inventory(root),'workspace digest/inventory mismatch')
        previous=record['summary']
        summary=audit_chain(root,previous['incident_id'],previous['report_id'],previous['review_id'])
        require(summary==previous,'integration result changed during replay')
        return summary
    root.mkdir(parents=True,exist_ok=False)
    evidence_run(pcap,root/'evidence')
    repo=IncidentRepository.create(root/'evidence',root/'incidents')
    incidents=repo.list_incidents()
    require(len(incidents)==1,'this bounded demo requires exactly one rule-seeded incident')
    incident_id=incidents[0]['incident_id']
    repo.save_observables(incident_id);repo.save_timeline(incident_id);repo.save_analysis(incident_id)
    if ai_mode!='missing':
        repo.save_ai_analysis(incident_id,MockProvider() if ai_mode=='mock' else None,
            provider_name='offline-mock' if ai_mode=='mock' else 'unconfigured',
            model_name='deterministic-fixture-v1' if ai_mode=='mock' else 'unspecified')
    collection=repo.save_attack_mappings(incident_id)
    mapping_id=collection['mappings'][0]['mapping_id'] if collection['mappings'] else None
    target=repo.review_target(incident_id,mapping_id)
    review=repo.submit_review(incident_id,mapping_id=mapping_id,decision=decision,reviewer=reviewer,rationale=rationale,
                              expected_target_sha256=target['target_sha256'])
    repo.save_response_recommendations(incident_id,review['review_id'])
    model=repo.save_report(incident_id)
    (root/'reports').mkdir()
    (root/'reports'/'incident-report.json').write_text(json.dumps(model,indent=2,allow_nan=False)+'\n')
    (root/'reports'/'incident-report.md').write_text(IncidentReporter(repo).markdown(model))
    summary=audit_chain(root,incident_id,model['report_id'],review['review_id'])
    require(file_sha256(pcap)==config['capture_sha256'],'source capture changed during integration')
    record=dict(schema_version=SCHEMA,config=config,summary=summary,files=inventory(root),source_sha256=file_sha256(Path(__file__)))
    publish(root,manifest_path,record)
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--pcap',type=Path,default=ROOT/'data/pcap/bruteforce.pcap')
    parser.add_argument('--reviewer',required=True)
    parser.add_argument('--decision',choices=('approved','rejected','needs_more_evidence'),required=True)
    parser.add_argument('--rationale',required=True)
    parser.add_argument('--ai-mode',choices=('mock','unavailable','missing'),default='mock')
    args=parser.parse_args()
    try:
        result=run(args.output,pcap=args.pcap,reviewer=args.reviewer,decision=args.decision,rationale=args.rationale,ai_mode=args.ai_mode)
    except (ValueError,OSError,KeyError,TypeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result,indent=2,allow_nan=False))


if __name__=='__main__':main()
