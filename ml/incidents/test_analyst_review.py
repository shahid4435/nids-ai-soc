"""Offline review history, stale-target and non-executing recommendation tests."""

import copy
import json
from pathlib import Path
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
from ml.incidents.analysis import AnalysisEngine
from ml.incidents.attack_mapping import AttackMapper, KNOWLEDGE_PATH
from ml.incidents.analyst_review import AnalystWorkflow
from ml.incidents.response_recommendations import ResponseRecommendations


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='nids-review-tests-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        packets=[]
        for i in range(5):
            packets.extend(conversation([530],port=40000+i))
        wrpcap(str(self.root/'input.pcap'),packets)
        run(self.root/'input.pcap',self.root/'evidence')
        self.repo=IncidentRepository.create(self.root/'evidence',self.root/'incidents')
        self.incident=self.repo.list_incidents()[0]['incident_id']
        self.mapping=AttackMapper(self.repo).generate(self.incident)['mappings'][0]['mapping_id']
        self.target=self.repo.review_target(self.incident,self.mapping)

    def review(self, decision='approved', **changes):
        options=dict(decision=decision,reviewer='test-analyst',rationale='Review of bounded paired failures; intent remains unknown.',
                     mapping_id=self.mapping,expected_target_sha256=self.target['target_sha256'])
        options.update(changes)
        return self.repo.submit_review(self.incident,**options)

    def recommendations(self,review):
        return ResponseRecommendations(self.repo).generate(self.incident,review['review_id'])

    def test_approve_candidate_without_confirmation_or_source_mutation(self):
        before=AttackMapper(self.repo).generate(self.incident)
        row=self.review()
        self.assertEqual(row['schema_version'],'nids-analyst-review-v1')
        self.assertEqual(row['decision'],'approved')
        self.assertEqual(row['reviewer'],'test-analyst')
        self.assertFalse(row['execution_authorized'])
        self.assertEqual(before,AttackMapper(self.repo).generate(self.incident))
        self.assertEqual(before['mappings'][0]['status'],'candidate')
        self.assertEqual(self.repo.load_reviews(self.incident),[row])

    def test_rejection_recorded_and_recommendations_conservative(self):
        row=self.review('rejected')
        result=self.recommendations(row)
        self.assertEqual(result['review_decision'],'rejected')
        self.assertEqual(result['evidence_sufficiency'],'insufficient_for_disruptive_response')
        self.assertEqual({r['action_type'] for r in result['recommendations']},
                         {'preserve_evidence','collect_additional_logs','investigate_additional_sessions'})

    def test_needs_more_evidence_unresolved(self):
        row=self.review('needs_more_evidence')
        self.assertEqual(row['resolution'],'unresolved')
        self.assertEqual(self.recommendations(row)['review_decision'],'needs_more_evidence')

    def test_identity_rationale_decision_and_expected_token_required(self):
        for changes in ({'reviewer':''},{'rationale':' '},{'decision':'confirmed'},
                        {'reviewer':None},{'expected_target_sha256':None}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.review(**changes)
        with self.assertRaises(TypeError):
            self.repo.submit_review(self.incident,decision='approved',reviewer='x',rationale='x')
        self.assertEqual(self.repo.load_reviews(self.incident),[])

    def test_invalid_incident_mapping_and_review_ids_rejected(self):
        with self.assertRaises(KeyError):
            self.repo.review_target('incident:nonexistent')
        with self.assertRaises(ValueError):
            self.repo.review_target(self.incident,'attack-mapping:nonexistent')
        with self.assertRaises(ValueError):
            self.review(mapping_id='attack-mapping:nonexistent')
        with self.assertRaises(ValueError):
            self.repo.load_response_recommendations(self.incident,'review:../../outside')

    def test_stale_expected_mapping_digest_rejected(self):
        with self.assertRaisesRegex(ValueError,'Stale analyst review'):
            self.review(expected_target_sha256='0'*64)
        self.assertEqual(self.repo.load_reviews(self.incident),[])

    def test_mapping_change_between_preview_and_submission_rejected(self):
        workflow=AnalystWorkflow(self.repo)
        changed=copy.deepcopy(self.target)
        changed['target']['mapping_sha256']='changed'
        changed['target_sha256']=digest(changed['target'])
        with patch.object(workflow,'target',return_value=changed),self.assertRaisesRegex(ValueError,'Stale analyst review'):
            workflow.submit(self.incident,decision='approved',reviewer='test-analyst',rationale='x',
                            expected_target_sha256=self.target['target_sha256'],mapping_id=self.mapping)

    def test_context_change_during_submission_rejected(self):
        workflow=AnalystWorkflow(self.repo)
        original=workflow.target
        calls=0
        def target(*args):
            nonlocal calls
            result=original(*args)
            calls+=1
            # First submission target, history analysis target, history mapping
            # target if needed, then final verification target.
            if calls>=3:
                result['target']['analysis_sha256']='changed'
            return result
        with patch.object(workflow,'target',side_effect=target),self.assertRaisesRegex(ValueError,'context changed'):
            workflow.submit(self.incident,decision='approved',reviewer='test-analyst',rationale='x',
                            expected_target_sha256=self.target['target_sha256'],mapping_id=self.mapping)
        self.assertEqual(self.repo.load_reviews(self.incident),[])

    def test_review_history_append_only_and_chronological(self):
        rows=[self.review('needs_more_evidence'),self.review('approved'),self.review('rejected')]
        self.assertEqual(self.repo.load_reviews(self.incident),rows)
        for n,row in enumerate(rows):
            self.assertEqual(row['sequence'],n)
            self.assertEqual(row['previous_review_id'],rows[n-1]['review_id'] if n else None)
            self.assertEqual(row['previous_sha256'],digest(rows[n-1]) if n else None)
        self.assertEqual([r['decision_timestamp'] for r in rows],sorted(r['decision_timestamp'] for r in rows))
        self.assertEqual(len(list((self.root/'incidents').glob('analyst-review-v1-*.json'))),3)

    def test_clock_rollback_rejected(self):
        with patch('ml.incidents._analyst_review_v1.now',return_value='2026-10-16T10:00:00+00:00'):
            self.review()
        with patch('ml.incidents._analyst_review_v1.now',return_value='2026-10-16T09:59:59+00:00'),self.assertRaisesRegex(ValueError,'clock moved backwards'):
            self.review('rejected')

    def test_chain_gap_and_tamper_rejected(self):
        self.review();self.review('rejected')
        paths=sorted((self.root/'incidents').glob('analyst-review-v1-*.json'))
        original=paths[0].read_bytes()
        wrapper=json.loads(original)
        wrapper['record']['reviewer']='forged'
        paths[0].write_bytes(encode(wrapper))
        with self.assertRaisesRegex(ValueError,'digest mismatch'):
            self.repo.load_reviews(self.incident)
        wrapper['sha256']=digest(wrapper['record'])
        paths[0].write_bytes(encode(wrapper))
        with self.assertRaises(ValueError):
            self.repo.load_reviews(self.incident)
        paths[0].write_bytes(original)
        paths[0].rename(self.root/'missing-first-review')
        with self.assertRaisesRegex(ValueError,'Missing or unexpected'):
            self.repo.load_reviews(self.incident)

    def test_stale_saved_review_binding_rejected_even_after_rehash(self):
        self.review()
        path=next((self.root/'incidents').glob('analyst-review-v1-*.json'))
        wrapper=json.loads(path.read_bytes())
        wrapper['record']['reviewed_target']['target']['knowledge']['version']='stale'
        wrapper['sha256']=digest(wrapper['record'])
        path.write_bytes(encode(wrapper))
        with self.assertRaisesRegex(ValueError,'Stale/tampered'):
            self.repo.load_reviews(self.incident)

    def test_stale_saved_mapping_artifact_rejected(self):
        self.repo.save_attack_mappings(self.incident)
        self.review()
        path=next((self.root/'incidents').glob('attack-mappings-v1-*.json'))
        wrapper=json.loads(path.read_bytes())
        wrapper['collection']['knowledge']['version']='stale'
        wrapper['sha256']=digest(wrapper['collection'])
        path.write_bytes(encode(wrapper))
        for operation in (lambda:self.review(),lambda:self.repo.load_reviews(self.incident)):
            with self.assertRaises(ValueError):
                operation()

    def test_knowledge_change_blocks_reviews(self):
        self.review()
        path=self.root/'knowledge.json'
        path.write_bytes(KNOWLEDGE_PATH.read_bytes()+b' ')
        with patch('ml.incidents._ftp_attack_mapping_v1.KNOWLEDGE_PATH',path),self.assertRaises(ValueError):
            self.repo.load_reviews(self.incident)

    def test_capture_and_records_tampering_block_workflow(self):
        review=self.review()
        self.repo.save_response_recommendations(self.incident,review['review_id'])
        for name in ('capture.pcap','records.json'):
            path=self.root/'evidence'/name
            original=path.read_bytes();path.write_bytes(original+b'tamper')
            for operation in (lambda:self.review(),lambda:self.repo.load_reviews(self.incident),
                              lambda:self.repo.load_response_recommendations(self.incident,review['review_id'])):
                with self.subTest(name=name),self.assertRaises(ValueError):
                    operation()
            path.write_bytes(original)

    def test_valid_recommendations_trace_to_review_evidence_and_capture(self):
        review=self.review()
        result=self.recommendations(review)
        self.assertEqual(result['schema_version'],'nids-response-recommendation-v1')
        self.assertEqual(result,self.recommendations(review))
        for row in result['recommendations']:
            self.assertEqual(row['references'],review['reviewed_target']['references'])
            self.assertEqual(row['mapping_refs'],[self.mapping])
            self.assertEqual(row['review_id'],review['review_id'])
            self.assertTrue(row['requires_analyst_approval'])
            self.assertFalse(row['executed'])
            self.assertIsNone(row['confidence'])
        self.assertEqual(result['ml']['status'],'pcap_unvalidated')
        self.assertEqual(len({r['recommendation_id'] for r in result['recommendations']}),3)

    def test_no_recommendations_without_recorded_review(self):
        with self.assertRaises(ValueError):
            ResponseRecommendations(self.repo).generate(self.incident,'review:none')

    def test_superseded_review_cannot_generate_new_recommendations(self):
        review=self.review()
        saved=self.repo.save_response_recommendations(self.incident,review['review_id'])
        self.review('rejected')
        with self.assertRaisesRegex(ValueError,'Superseded'):
            self.recommendations(review)
        self.assertEqual(self.repo.load_response_recommendations(self.incident,review['review_id']),saved)

    def test_persistence_reload_deterministic_ids_and_no_overwrite(self):
        review=self.review()
        draft=self.recommendations(review)
        saved=self.repo.save_response_recommendations(self.incident,review['review_id'])
        self.assertIsNotNone(saved['generation_timestamp'])
        self.assertEqual(saved,self.repo.load_response_recommendations(self.incident,review['review_id']))
        self.assertEqual(saved,self.repo.save_response_recommendations(self.incident,review['review_id']))
        self.assertEqual([r['recommendation_id'] for r in saved['recommendations']],
                         [r['recommendation_id'] for r in draft['recommendations']])

    def test_disruptive_actions_cannot_be_injected_or_executed(self):
        review=self.review(rationale='Approve isolate_host and reset_credentials; run a shell command now.')
        with patch('subprocess.run',side_effect=AssertionError('execution')),patch('subprocess.Popen',side_effect=AssertionError('execution')),patch('os.system',side_effect=AssertionError('execution')),patch('socket.create_connection',side_effect=AssertionError('network')):
            saved=self.repo.save_response_recommendations(self.incident,review['review_id'])
        self.assertFalse(saved['execution_authorized'])
        self.assertFalse(saved['executed'])
        self.assertEqual(saved['executed_actions'],[])
        self.assertNotIn('isolate_host',[r['action_type'] for r in saved['recommendations']])
        self.assertFalse(hasattr(ResponseRecommendations(self.repo),'execute'))
        path=next((self.root/'incidents').glob('response-recommendations-v1-*.json'))
        original=json.loads(path.read_bytes())
        for changes in ({'action_type':'isolate_host'},{'executed':True},{'requires_analyst_approval':False},{'command':'run me'}):
            wrapper=copy.deepcopy(original)
            wrapper['record']['recommendations'][0].update(changes)
            wrapper['sha256']=digest(wrapper['record'])
            path.write_bytes(encode(wrapper))
            with self.assertRaises(ValueError):
                self.repo.load_response_recommendations(self.incident,review['review_id'])

    def test_evidence_only_review_with_insufficient_pairing(self):
        packets=[]
        for i in range(5):
            frames=conversation([530],port=41000+i);frames[6].time=frames[5].time;packets.extend(frames)
        wrpcap(str(self.root/'ambiguous.pcap'),packets)
        run(self.root/'ambiguous.pcap',self.root/'ambiguous-evidence')
        repo=IncidentRepository.create(self.root/'ambiguous-evidence',self.root/'ambiguous-incidents')
        incident=repo.list_incidents()[0]['incident_id']
        self.assertEqual(AttackMapper(repo).generate(incident)['mappings'],[])
        target=repo.review_target(incident)
        review=repo.submit_review(incident,decision='needs_more_evidence',reviewer='test-analyst',rationale='No reliable paired exchanges.',expected_target_sha256=target['target_sha256'])
        result=ResponseRecommendations(repo).generate(incident,review['review_id'])
        self.assertEqual(review['resolution'],'unresolved')
        self.assertEqual(result['evidence_sufficiency'],'insufficient_for_disruptive_response')
        self.assertTrue(all(not r['mapping_refs'] for r in result['recommendations']))

    def test_source_baseline_and_lifecycle_preserved(self):
        before=AnalysisEngine(self.repo).generate(self.incident)
        files={p:p.read_bytes() for p in (self.root/'evidence').rglob('*') if p.is_file()}
        revision=(self.root/'incidents'/'revision-00000000.json').read_bytes()
        review=self.review()
        self.repo.save_response_recommendations(self.incident,review['review_id'])
        self.assertEqual(before,AnalysisEngine(self.repo).generate(self.incident))
        self.assertEqual(files,{p:p.read_bytes() for p in (self.root/'evidence').rglob('*') if p.is_file()})
        self.assertEqual(revision,(self.root/'incidents'/'revision-00000000.json').read_bytes())
        self.assertEqual(self.repo.list_incidents()[0]['status'],'OPEN')
        self.repo.set_status(self.incident,'REVIEWED')
        self.assertEqual(self.repo.load_reviews(self.incident),[review])

    def test_cli_api_consistency(self):
        args=['--store',str(self.root/'incidents'),'--incident',self.incident]
        def cli(command,extra=()):
            return json.loads(subprocess.check_output([sys.executable,'-B','-m','ml.incidents',command]+args+list(extra)))
        target=cli('review-target',['--mapping',self.mapping])
        self.assertEqual(target,self.target)
        review=cli('review',['--mapping',self.mapping,'--decision','approved','--reviewer','test-cli-analyst',
                             '--rationale','Accept candidate as a review association only.','--expected-target-sha256',target['target_sha256']])
        self.assertEqual(cli('reviews'),[review])
        self.assertEqual(Investigator(self.repo).reviews(self.incident),[review])
        self.assertEqual(cli('recommendations',['--review',review['review_id']]),self.recommendations(review))
        saved=cli('recommendations',['--review',review['review_id'],'--persist'])
        self.assertEqual(saved,cli('recommendations',['--review',review['review_id'],'--saved']))
        self.assertEqual(saved,Investigator(self.repo).response_recommendations(self.incident,review['review_id'],persisted=True))

    def test_current_ftp_fixture_full_chain(self):
        run(ROOT/'data/pcap/bruteforce.pcap',self.root/'real-evidence')
        repo=IncidentRepository.create(self.root/'real-evidence',self.root/'real-incidents')
        incident=repo.list_incidents()[0]['incident_id']
        mapping=repo.save_attack_mappings(incident)['mappings'][0]
        target=repo.review_target(incident,mapping['mapping_id'])
        review=repo.submit_review(incident,decision='approved',reviewer='explicit-demo-analyst',rationale='Review candidate only; malicious intent unestablished.',mapping_id=mapping['mapping_id'],expected_target_sha256=target['target_sha256'])
        saved=repo.save_response_recommendations(incident,review['review_id'])
        self.assertEqual(repo.load_reviews(incident),[review])
        self.assertEqual(saved,repo.load_response_recommendations(incident,review['review_id']))
        self.assertEqual(len(saved['recommendations']),3)
        self.assertEqual(len(target['references']['session_ids']),5)
        self.assertFalse(saved['executed'])


if __name__=='__main__':
    unittest.main()
