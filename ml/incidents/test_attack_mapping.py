"""Offline candidate mapping, evidence closure and persistence validation."""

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
from ml.pipeline.test_offline import conversation
from ml.pipeline.schema import digest, encode
from ml.incidents.analysis import AnalysisEngine
from ml.incidents.attack_mapping import AttackMapper, KNOWLEDGE_PATH, load_knowledge
from ml.incidents.investigation import Investigator
from ml.incidents.repository import IncidentRepository


class AttackMappingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='nids-attack-tests-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        packets = []
        for i in range(5):
            packets.extend(conversation([530], port=40000+i))
        wrpcap(str(self.root/'input.pcap'), packets)
        run(self.root/'input.pcap', self.root/'evidence')
        self.repo = IncidentRepository.create(self.root/'evidence', self.root/'incidents')
        self.incident = self.repo.list_incidents()[0]['incident_id']
        self.mapper = AttackMapper(self.repo)

    def generate(self):
        return self.mapper.generate(self.incident)

    def test_valid_candidate_and_confirmation_disabled(self):
        result = self.generate()
        self.assertEqual(result['schema_version'], 'nids-attack-mapping-v1')
        row = result['mappings'][0]
        self.assertEqual(row['technique_id'], 'T1110.001')
        self.assertEqual(row['technique_name'], 'Password Guessing')
        self.assertEqual(row['status'], 'candidate')
        self.assertTrue(row['review_required'])
        self.assertFalse(row['confirmation']['satisfied'])
        self.assertEqual(row['supporting_pattern']['values']['rejections'], 5)
        self.assertEqual(self.mapper.validate(result), result)

    def test_deterministic_ids_and_timestamp_precision(self):
        one = self.generate()
        self.assertEqual(one, self.generate())
        self.assertIsNone(one['generation_timestamp'])
        timed = self.mapper.generate(self.incident, generation_timestamp='2026-10-16T01:00:00+01:00')
        self.assertEqual(timed['generation_timestamp'], '2026-10-16T00:00:00+00:00')
        self.assertEqual(one['mappings'][0]['mapping_id'], timed['mappings'][0]['mapping_id'])
        with self.assertRaises(ValueError):
            self.mapper.generate(self.incident, generation_timestamp='2026-10-16T00:00:00')

    def test_evidence_chain_and_timing_preserved(self):
        result = self.generate()
        context = self.mapper.engine.context(self.incident)
        row = result['mappings'][0]
        refs = row['references']
        events = {e['event_id']:e for e in context['events']}
        self.assertTrue(all(events[i]['event_type']=='ftp_authentication_attempt' for i in refs['event_ids']))
        self.assertTrue(set(refs['session_ids']) <= events.keys())
        self.assertTrue(set(refs['evidence_refs']) & {p['packet_ref'] for p in context['packets']})
        self.assertEqual(refs['capture_refs'], [context['capture']['capture_id']])
        self.assertEqual(len(refs['observable_ids']), 16)
        self.assertTrue(refs['timeline_entry_ids'])
        baseline = self.mapper.engine.generate(self.incident)
        self.assertEqual(result['timing_assessment'], baseline['timing_assessment'])
        self.assertEqual(result['source_unknowns'], baseline['unknowns'])
        self.assertIn(row['analysis_claim_ids'][0], {c['claim_id'] for c in baseline['findings'] if c['category']=='finding'})

    def test_invalid_technique_id_rejected(self):
        result = self.generate()
        result['mappings'][0]['technique_id'] = 'T9999.999'
        with self.assertRaisesRegex(ValueError,'Unknown ATT&CK technique'):
            self.mapper.validate(result)

    def test_nonexistent_evidence_rejected(self):
        for kind, fake in [('event_ids','event:fake'), ('session_ids','event:fake'),
                           ('observable_ids','observable:fake'), ('timeline_entry_ids','timeline:fake'),
                           ('evidence_refs','capture:fake#packet=1'), ('capture_refs','capture:fake')]:
            result = self.generate()
            result['mappings'][0]['references'][kind].append(fake)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.mapper.validate(result)

    def test_missing_provenance_rejected(self):
        for field in ('provenance','analysis_claim_ids','references','knowledge_sha256'):
            result = self.generate()
            result['mappings'][0].pop(field)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.mapper.validate(result)

    def test_hypothesis_only_cannot_generate_candidate(self):
        baseline = self.mapper.engine.generate(self.incident)
        baseline['findings'] = [r for r in baseline['findings'] if r['category']=='hypothesis']
        with patch.object(self.mapper.engine,'generate',return_value=baseline):
            result = self.generate()
        self.assertEqual(result['status'],'insufficient_evidence')
        self.assertEqual(result['mappings'],[])

    def test_hypothesis_and_ai_only_citations_rejected(self):
        result = self.generate()
        baseline = self.mapper.engine.generate(self.incident)
        hypothesis = next(r for r in baseline['findings'] if r['category']=='hypothesis')
        for ids in ([hypothesis['claim_id']], ['ai-claim:confirmed-by-model']):
            invalid = copy.deepcopy(result)
            invalid['mappings'][0]['analysis_claim_ids'] = ids
            with self.assertRaises(ValueError):
                self.mapper.validate(invalid)

    def test_unjustified_confirmation_rejected(self):
        result = self.generate()
        result['mappings'][0]['status']='confirmed'
        result['mappings'][0]['confirmation']['satisfied']=True
        with self.assertRaisesRegex(ValueError,'confirmation rule not satisfied'):
            self.mapper.validate(result)

    def test_insufficient_actual_session_rule_only_evidence(self):
        packets=[]
        for i in range(5):
            frames=conversation([530],port=41000+i)
            frames[6].time=frames[5].time
            packets.extend(frames)
        wrpcap(str(self.root/'ambiguous.pcap'),packets)
        bundle=run(self.root/'ambiguous.pcap',self.root/'ambiguous-evidence')
        self.assertEqual(bundle['summary']['rule_alerts'],1)
        self.assertEqual(bundle['summary']['attempts'],0)
        repo=IncidentRepository.create(self.root/'ambiguous-evidence',self.root/'ambiguous-incidents')
        incident=repo.list_incidents()[0]['incident_id']
        result=AttackMapper(repo).generate(incident)
        self.assertEqual(result['status'],'insufficient_evidence')
        self.assertEqual(result['mappings'],[])
        self.assertEqual(AttackMapper(repo).validate(result),result)

    def test_original_observations_independently_required(self):
        baseline = self.mapper.engine.generate(self.incident)
        context = self.mapper.engine.context(self.incident)
        event = next(e for e in context['events'] if e['event_type']=='ftp_authentication_attempt')
        event['details']['reply_code']=230
        baseline['provenance']['context_sha256']=digest(context)
        with patch.object(self.mapper.engine,'generate',return_value=baseline), patch.object(self.mapper.engine,'context',return_value=context):
            self.assertEqual(self.generate()['mappings'],[])

    def test_persistence_reload_lifecycle_and_no_overwrite(self):
        saved=self.repo.save_attack_mappings(self.incident)
        self.assertIsNotNone(saved['generation_timestamp'])
        self.assertEqual(self.repo.load_attack_mappings(self.incident),saved)
        self.assertEqual(Investigator(self.repo).attack_mappings(self.incident,persisted=True),saved)
        self.assertEqual(self.repo.save_attack_mappings(self.incident),saved)
        self.repo.set_status(self.incident,'REVIEWED')
        self.assertEqual(self.repo.load_attack_mappings(self.incident),saved)

    def test_knowledge_version_mismatch_rejected(self):
        result=self.generate()
        result['knowledge']['version']='nids-attack-ftp-demo-v999'
        with self.assertRaisesRegex(ValueError,'knowledge version mismatch'):
            self.mapper.validate(result)

    def test_local_knowledge_tampering_fails_closed(self):
        path=self.root/'altered-knowledge.json'
        knowledge=load_knowledge()
        knowledge['techniques'][0]['minimum_paired_rejections']=1
        path.write_bytes(encode(knowledge))
        with patch('ml.incidents._ftp_attack_mapping_v1.KNOWLEDGE_PATH',path), self.assertRaisesRegex(ValueError,'knowledge digest'):
            self.generate()

    def test_persisted_tampering_even_with_rehashed_wrapper(self):
        self.repo.save_attack_mappings(self.incident)
        path=next((self.root/'incidents').glob('attack-mappings-v1-*.json'))
        original=json.loads(path.read_bytes())
        for field,value in [('status','confirmed'),('rationale','LLM says definite attack')]:
            wrapper=copy.deepcopy(original)
            wrapper['collection']['mappings'][0][field]=value
            wrapper['sha256']=digest(wrapper['collection'])
            path.write_bytes(encode(wrapper))
            with self.assertRaises(ValueError):
                self.repo.load_attack_mappings(self.incident)
        path.write_bytes(encode(dict(original,sha256='bad')))
        with self.assertRaisesRegex(ValueError,'digest mismatch'):
            self.repo.load_attack_mappings(self.incident)

    def test_tampered_capture_blocks_fresh_and_saved_mapping(self):
        self.repo.save_attack_mappings(self.incident)
        with (self.root/'evidence'/'capture.pcap').open('ab') as stream:
            stream.write(b'tamper')
        for operation in (self.generate,lambda:self.repo.load_attack_mappings(self.incident)):
            with self.assertRaises(ValueError):
                operation()

    def test_cli_api_consistency(self):
        cmd=[sys.executable,'-B','-m','ml.incidents','attack-mappings','--store',str(self.root/'incidents'),'--incident',self.incident]
        self.assertEqual(json.loads(subprocess.check_output(cmd)),Investigator(self.repo).attack_mappings(self.incident))
        saved=json.loads(subprocess.check_output(cmd+['--persist']))
        self.assertEqual(saved,self.repo.load_attack_mappings(self.incident))
        self.assertEqual(saved,json.loads(subprocess.check_output(cmd+['--saved'])))

    def test_no_network_models_ai_or_source_changes(self):
        before=AnalysisEngine(self.repo).generate(self.incident)
        files={p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        with patch('socket.create_connection',side_effect=AssertionError('network')), patch('joblib.load',side_effect=AssertionError('model')), patch('ml.incidents.ai_analysis.GuardedAnalysisAdapter.generate',side_effect=AssertionError('AI authority')):
            result=self.generate()
        self.assertEqual(result['ml']['status'],'pcap_unvalidated')
        self.assertFalse(result['provenance']['ai_authority_used'])
        self.assertEqual(before,AnalysisEngine(self.repo).generate(self.incident))
        self.assertEqual(files,{p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()})

    def test_unknown_incident_rejected(self):
        with self.assertRaises(KeyError):
            self.mapper.generate('incident:unknown')

    def test_current_ftp_fixture(self):
        run(ROOT/'data/pcap/bruteforce.pcap',self.root/'real-evidence')
        repo=IncidentRepository.create(self.root/'real-evidence',self.root/'real-incidents')
        incident=repo.list_incidents()[0]['incident_id']
        result=AttackMapper(repo).generate(incident)
        self.assertEqual(len(result['mappings']),1)
        row=result['mappings'][0]
        self.assertEqual(row['status'],'candidate')
        self.assertEqual(len(row['references']['event_ids']),5)
        self.assertEqual(len(row['references']['session_ids']),5)
        self.assertEqual(row['supporting_pattern']['values']['rejections'],5)
        self.assertEqual(len(result['timing_assessment']['entries']),22)


if __name__=='__main__':
    unittest.main()
