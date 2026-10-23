"""Offline reporting, dependency integrity, deterministic rendering and audit tests."""

import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import wrpcap
from ml.pipeline.offline import run, ROOT
from ml.pipeline.schema import digest, encode
from ml.pipeline.test_offline import conversation
from ml.incidents.repository import IncidentRepository
from ml.incidents.investigation import Investigator
from ml.incidents.ai_analysis import MockProvider
from ml.incidents.ai_artifact import AIArtifact
from ml.incidents.reporting import IncidentReporter


class EditedProvider:
    def generate(self,request):
        output=json.loads(MockProvider().generate(request))
        output['findings'][0]['statement']='Definite malicious compromise'
        return json.dumps(output)


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='nids-report-tests-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        packets=[]
        for i in range(5):
            packets.extend(conversation([530],port=40000+i))
        wrpcap(str(self.root/'input.pcap'),packets)
        run(self.root/'input.pcap',self.root/'evidence')
        self.repo=IncidentRepository.create(self.root/'evidence',self.root/'incidents')
        self.incident=self.repo.list_incidents()[0]['incident_id']
        self.reporter=IncidentReporter(self.repo)

    def full(self):
        self.repo.save_observables(self.incident)
        self.repo.save_timeline(self.incident)
        self.repo.save_analysis(self.incident)
        self.repo.save_ai_analysis(self.incident,MockProvider(),provider_name='offline-mock',model_name='fixture')
        mapping=self.repo.save_attack_mappings(self.incident)['mappings'][0]
        target=self.repo.review_target(self.incident,mapping['mapping_id'])
        review=self.repo.submit_review(self.incident,decision='approved',reviewer='fictional-test-reviewer',
            rationale='Accept review candidate only; intent remains unknown.',mapping_id=mapping['mapping_id'],
            expected_target_sha256=target['target_sha256'])
        self.repo.save_response_recommendations(self.incident,review['review_id'])
        return review

    def generate(self):
        return self.reporter.generate(self.incident)

    def test_complete_report(self):
        review=self.full()
        result=self.generate()
        self.assertEqual(result['schema_version'],'nids-incident-report-v1')
        self.assertTrue(all(v['status']=='available' for v in result['sections'].values()))
        self.assertEqual(result['sections']['analyst_reviews']['data']['latest_review_id'],review['review_id'])
        self.assertEqual(result['sections']['ai_analysis']['data']['status'],'validated_baseline_selection')
        self.assertEqual(result['execution_status'],'not_executed')
        self.assertEqual(result['executed_actions'],[])
        self.assertEqual(result['ml']['status'],'pcap_unvalidated')
        self.assertEqual({r['role'] for r in result['endpoints']['roles']},{'source','destination'})
        self.assertTrue(all(r['event_ids'] for r in result['endpoints']['roles']))
        self.assertEqual(result,self.reporter.validate(result))

    def test_json_markdown_consistency(self):
        self.full();model=self.generate()
        md=self.reporter.markdown(model)
        match=re.search(r'\n(`{3,})json\n',md)
        payload=md[match.end():].rsplit('\n'+match.group(1),1)[0]
        self.assertEqual(json.loads(payload),model)
        self.assertIn('Response execution: not_executed',md)
        self.assertIn('Password Guessing',md)
        self.assertIn('hypothesis',md)
        self.assertIn('unverified',md)
        self.assertEqual(md,self.reporter.markdown(model))
        self.assertEqual(md,self.reporter.markdown(json.loads(encode(model))))

    def test_evidence_citations_preserved_exactly(self):
        self.full();result=self.generate()
        analysis=self.repo.load_analysis(self.incident)
        self.assertEqual(result['sections']['analysis']['data'],analysis)
        self.assertEqual(result['sections']['timeline']['data'],self.repo.load_timeline(self.incident))
        self.assertEqual(result['sections']['observables']['data'],self.repo.load_observables(self.incident))
        self.assertEqual(result['sections']['attack_mappings']['data'],self.repo.load_attack_mappings(self.incident))
        self.assertTrue(result['evidence']['evidence_chain'])
        for claim in result['sections']['analysis']['data']['findings']:
            self.assertTrue(claim['references']['evidence_refs'])
            self.assertTrue(claim['references']['capture_refs'])

    def test_deterministic_generation_and_timestamp_ids(self):
        one=self.generate();two=self.generate()
        self.assertEqual(one,two)
        timed=self.reporter.generate(self.incident,generation_timestamp='2026-10-16T01:00:00+01:00')
        self.assertEqual(timed['report_id'],one['report_id'])
        self.assertEqual(timed['generation_timestamp'],'2026-10-16T00:00:00+00:00')
        self.assertIsNone(one['generation_timestamp'])

    def test_missing_ai_explicit_and_no_provider_calls(self):
        with patch('ml.incidents.ai_analysis.GuardedAnalysisAdapter.generate',side_effect=AssertionError('provider')):
            result=self.generate()
        section=result['sections']['ai_analysis']
        self.assertEqual(section['status'],'unavailable')
        self.assertIsNone(section['data'])
        self.assertIn('no_persisted_ai_artifact',section['reason'])
        self.assertTrue(any(x['section']=='ai_analysis' for x in result['unavailable_or_excluded']))

    def test_unavailable_and_rejected_ai_replay_without_secret_text(self):
        class Broken:
            def generate(self,request): raise RuntimeError('SECRET_API_KEY_DO_NOT_LOG')
        class Malformed:
            def generate(self,request): return 'SECRET_MALFORMED_REPLY'
        for provider,expected in ((None,'unavailable'),(Broken(),'unavailable'),(Malformed(),'rejected')):
            artifact=AIArtifact(self.repo).save(self.incident,provider)
            result=self.generate()
            self.assertEqual(result['sections']['ai_analysis']['guarded_status'],expected)
            self.assertNotIn('SECRET_',json.dumps(artifact))
            self.assertEqual(artifact,AIArtifact(self.repo).load(self.incident))
            next((self.root/'incidents').glob('ai-analysis-v1-*.json')).unlink()

    def test_unsupported_ai_state_preserved_not_promoted(self):
        artifact=self.repo.save_ai_analysis(self.incident,EditedProvider())
        model=self.generate();ai=model['sections']['ai_analysis']['data']
        self.assertEqual(ai['status'],'needs_review')
        self.assertTrue(ai['unsupported_claims'])
        self.assertFalse(ai['findings'])
        self.assertNotIn('Definite malicious compromise',json.dumps(model))
        self.assertEqual(ai,artifact['result'])
        self.assertIn('unsupported',self.reporter.markdown(model))

    def test_stale_or_rehashed_ai_rejected(self):
        self.repo.save_ai_analysis(self.incident,MockProvider())
        path=next((self.root/'incidents').glob('ai-analysis-v1-*.json'))
        original=json.loads(path.read_bytes())
        for mutate in (lambda r:r['result']['provenance'].update(request_sha256='stale'),
                       lambda r:r['result']['findings'][0].update(statement='confirmed attack'),
                       lambda r:r.update(schema_version='nids-ai-artifact-v999')):
            wrapper=copy.deepcopy(original);mutate(wrapper['record']);wrapper['sha256']=digest(wrapper['record'])
            path.write_bytes(encode(wrapper))
            with self.assertRaises(ValueError): self.generate()

    def test_all_persisted_dependency_tampering_rejected(self):
        self.full()
        patterns=['observables-v1-*','timeline-v1-*','analysis-v1-*','attack-mappings-v1-*',
                  'analyst-review-v1-*','response-recommendations-v1-*','revision-*']
        for pattern in patterns:
            path=next((self.root/'incidents').glob(pattern+'.json'))
            original=path.read_bytes();wrapper=json.loads(original);wrapper['sha256']='tampered'
            path.write_bytes(encode(wrapper))
            with self.subTest(pattern=pattern),self.assertRaises(ValueError): self.generate()
            path.write_bytes(original)

    def test_stale_knowledge_and_rehashed_analysis_rejected(self):
        self.full()
        for pattern,key,mutate in (
            ('analysis-v1-*','analysis',lambda a:a['provenance'].update(engine_source_sha256='old')),
            ('attack-mappings-v1-*','collection',lambda a:a['knowledge'].update(version='old')),
            ('response-recommendations-v1-*','record',lambda a:a['recommendations'][0].update(executed=True))):
            path=next((self.root/'incidents').glob(pattern+'.json'));original=path.read_bytes()
            wrapper=json.loads(original);mutate(wrapper[key]);wrapper['sha256']=digest(wrapper[key]);path.write_bytes(encode(wrapper))
            with self.subTest(pattern=pattern),self.assertRaises(ValueError): self.generate()
            path.write_bytes(original)

    def test_capture_tampering_rejected(self):
        with (self.root/'evidence'/'capture.pcap').open('ab') as stream:stream.write(b'tamper')
        with self.assertRaises(ValueError):self.generate()

    def test_candidate_review_approval_not_confirmation(self):
        self.full();model=self.generate()
        row=model['sections']['attack_mappings']['data']['mappings'][0]
        self.assertEqual(row['status'],'candidate')
        self.assertFalse(row['confirmation']['satisfied'])
        self.assertEqual(model['sections']['analyst_reviews']['data']['history'][0]['decision'],'approved')
        self.assertFalse(model['execution_authorized'])

    def test_history_and_saved_historical_recommendations_preserved(self):
        first=self.full();target=self.repo.review_target(self.incident)
        second=self.repo.submit_review(self.incident,decision='needs_more_evidence',reviewer='second-test-reviewer',
            rationale='Need more context.',expected_target_sha256=target['target_sha256'])
        result=self.generate();data=result['sections']['analyst_reviews']['data']
        self.assertEqual(data['history'],[first,second])
        recs=result['sections']['response_recommendations']['data']['collections']
        self.assertFalse(recs[0]['is_latest_review']);self.assertTrue(recs[1]['is_latest_review'])
        self.assertEqual(recs[1]['source'],'derived')
        self.assertEqual(recs[1]['data']['review_decision'],'needs_more_evidence')

    def test_missing_superseded_recommendations_not_fabricated(self):
        target=self.repo.review_target(self.incident)
        first=self.repo.submit_review(self.incident,decision='rejected',reviewer='test',rationale='test',expected_target_sha256=target['target_sha256'])
        self.repo.submit_review(self.incident,decision='needs_more_evidence',reviewer='test',rationale='test',expected_target_sha256=target['target_sha256'])
        result=self.generate()
        self.assertTrue(any(v.get('review_id')==first['review_id'] for v in result['unavailable_or_excluded']))
        self.assertEqual(len(result['sections']['response_recommendations']['data']['collections']),1)

    def test_insufficient_actual_paired_evidence(self):
        packets=[]
        for i in range(5):
            frames=conversation([530],port=41000+i);frames[6].time=frames[5].time;packets.extend(frames)
        wrpcap(str(self.root/'ambiguous.pcap'),packets)
        run(self.root/'ambiguous.pcap',self.root/'ambiguous-evidence')
        repo=IncidentRepository.create(self.root/'ambiguous-evidence',self.root/'ambiguous-incidents')
        incident=repo.list_incidents()[0]['incident_id'];result=IncidentReporter(repo).generate(incident)
        self.assertEqual(result['sections']['attack_mappings']['data']['status'],'insufficient_evidence')
        self.assertEqual(result['sections']['attack_mappings']['data']['mappings'],[])
        self.assertFalse(result['sections']['analysis']['data']['findings'])
        self.assertEqual(result['sections']['response_recommendations']['status'],'unavailable')

    def test_report_persistence_reload_and_no_overwrite(self):
        self.full();draft=self.generate();saved=self.repo.save_report(self.incident)
        self.assertEqual(draft['report_id'],saved['report_id'])
        self.assertIsNotNone(saved['generation_timestamp'])
        self.assertEqual(saved,self.repo.load_report(self.incident,saved['report_id']))
        self.assertEqual(saved,self.repo.save_report(self.incident))
        self.assertEqual(saved,Investigator(self.repo).report(self.incident,persisted=True,report_id=saved['report_id']))

    def test_report_tamper_even_rehashed_rejected(self):
        model=self.repo.save_report(self.incident)
        path=next((self.root/'incidents').glob('report-v1-*.json'))
        wrapper=json.loads(path.read_bytes());wrapper['record']['execution_status']='executed'
        wrapper['sha256']=digest(wrapper['record']);path.write_bytes(encode(wrapper))
        with self.assertRaises(ValueError):self.repo.load_report(self.incident,model['report_id'])
        with self.assertRaises(ValueError):self.repo.load_report(self.incident,'report:../../outside')

    def test_new_review_lifecycle_or_artifact_invalidates_old_snapshot(self):
        saved=self.repo.save_report(self.incident)
        self.repo.set_status(self.incident,'REVIEWED')
        with self.assertRaises(ValueError):self.repo.load_report(self.incident,saved['report_id'])
        current=self.repo.save_report(self.incident)
        self.repo.save_ai_analysis(self.incident,MockProvider())
        with self.assertRaises(ValueError):self.repo.load_report(self.incident,current['report_id'])

    def test_render_rejects_altered_model(self):
        model=self.generate();model['executive_summary']['statement']='Confirmed malicious attack'
        with self.assertRaises(ValueError):self.reporter.markdown(model)

    def test_untrusted_review_text_escaped(self):
        target=self.repo.review_target(self.incident)
        self.repo.submit_review(self.incident,decision='rejected',reviewer='<script>bad</script>',
            rationale='```\n# fake attack\n<script>evil</script>',expected_target_sha256=target['target_sha256'])
        text=self.reporter.markdown(self.generate())
        front=text.split('## Validated JSON appendix')[0]
        self.assertNotIn('<script>',front)
        self.assertNotIn('\n# fake attack',front)
        self.assertIn('&lt;script&gt;',front)
        self.assertTrue(re.search(r'\n`{4,}json\n',text))

    def test_no_network_execution_models_or_source_writes(self):
        self.full()
        files={p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        with patch('socket.create_connection',side_effect=AssertionError('network')),patch('subprocess.run',side_effect=AssertionError('execution')),patch('joblib.load',side_effect=AssertionError('model')):
            model=self.generate();self.reporter.markdown(model)
        self.assertEqual(files,{p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
        self.assertEqual(model['execution_status'],'not_executed')

    def test_unknown_incident_rejected(self):
        with self.assertRaises(KeyError):self.reporter.generate('incident:unknown')

    def test_cli_api_json_markdown_and_ai_persistence(self):
        args=['--store',str(self.root/'incidents'),'--incident',self.incident]
        def cli(command,extra=(),parse=True):
            raw=subprocess.check_output([sys.executable,'-B','-m','ml.incidents',command]+args+list(extra)).decode()
            return json.loads(raw) if parse else raw
        ai=cli('ai-analysis',['--mock','--persist'])
        self.assertEqual(ai,cli('ai-analysis',['--saved']))
        self.assertEqual(cli('report'),self.generate())
        self.assertEqual(cli('report',['--format','markdown'],False),self.reporter.markdown(self.generate()))
        saved=cli('report',['--persist'])
        self.assertEqual(saved,cli('report',['--saved','--report-id',saved['report_id']]))
        self.assertEqual(cli('report',['--saved','--report-id',saved['report_id'],'--format','markdown'],False),
                         self.reporter.markdown(saved))

    def test_existing_pcap_full_report(self):
        run(ROOT/'data/pcap/bruteforce.pcap',self.root/'real-evidence')
        self.repo=IncidentRepository.create(self.root/'real-evidence',self.root/'real-incidents')
        self.incident=self.repo.list_incidents()[0]['incident_id'];self.reporter=IncidentReporter(self.repo)
        self.full();model=self.generate()
        self.assertEqual(model['technical_summary']['session_count'],5)
        self.assertEqual(len(model['sections']['timeline']['data']['entries']),22)
        self.assertEqual(len(model['sections']['response_recommendations']['data']['collections'][0]['data']['recommendations']),3)
        self.assertEqual(model['execution_status'],'not_executed')


if __name__=='__main__':unittest.main()
