"""Cross-stage integration and realistic failure paths, fully offline."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import wrpcap
from ml.pipeline.offline import ROOT
from ml.pipeline.schema import digest,encode
from ml.pipeline.test_offline import conversation
from ml.pipeline.store import DirectoryStore
from ml.incidents.repository import IncidentRepository
from ml.incidents.reporting import IncidentReporter
from ml.integration.offline_soc import run,audit_chain,inventory


CONFIG=dict(reviewer='fictional-integration-reviewer',decision='needs_more_evidence',
            rationale='Offline demonstration only; intent and compromise unestablished.')


class OfflineIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='nids-integration-tests-')
        cls.root=Path(cls.temp.name)/'workflow'
        cls.summary=run(cls.root,**CONFIG)
        cls.original={str(p.relative_to(cls.root)):p.read_bytes() for p in cls.root.rglob('*') if p.is_file()}

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def setUp(self):
        self.repo=IncidentRepository(self.root/'incidents')
        self.incident=self.summary['incident_id']
        self.scratch=tempfile.TemporaryDirectory(prefix='nids-integration-extra-')
        self.addCleanup(self.scratch.cleanup)

    def tearDown(self):
        # Restore only our isolated test workspace, preserving original file paths
        # so the repository's absolute evidence binding remains meaningful.
        for p in self.root.rglob('*'):
            if p.is_file() and str(p.relative_to(self.root)) not in self.original:p.unlink()
        for relative,content in self.original.items():
            path=self.root/relative
            if not path.exists() or path.read_bytes()!=content:
                path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(content)

    def audit(self):
        return audit_chain(self.root,self.incident,self.summary['report_id'],self.summary['review_id'])

    def mutate(self,pattern,field,operation):
        path=next((self.root/'incidents').glob(pattern))
        wrapper=json.loads(path.read_bytes());operation(wrapper[field]);wrapper['sha256']=digest(wrapper[field])
        path.write_bytes(encode(wrapper))

    def test_full_fixture_chain_and_evidence_counts(self):
        summary=self.audit()
        self.assertEqual(summary,self.summary)
        self.assertEqual(summary['counts'],dict(capture_packets=606,capture_events=63,capture_sessions=30,
            capture_alerts=2,incident_events=12,incident_sessions=5,incident_alerts=2,observables=16,
            timeline_entries=22,analyst_reviews=1,recommendations=3))
        self.assertEqual(summary['execution_status'],'not_executed')
        self.assertEqual(summary['ml_status'],'pcap_unvalidated')
        self.assertEqual(summary['ml_compatibility']['reason'],'compatibility_unvalidated')
        self.assertFalse(summary['ml_compatibility']['pcap_inference_allowed'])
        self.assertEqual(summary['ml_compatibility']['unresolved_features'],78)
        self.assertEqual(summary['attack_candidates'][0]['status'],'candidate')

    def test_identical_rerun_preserves_every_file_and_review(self):
        before=inventory(self.root)
        self.assertEqual(run(self.root,**CONFIG),self.summary)
        self.assertEqual(before,inventory(self.root))
        self.assertEqual(len(self.repo.load_reviews(self.incident)),1)

    def test_fresh_runs_have_stable_core_ids_and_substantive_output(self):
        second=run(Path(self.scratch.name)/'fresh',**CONFIG)
        self.assertEqual(second['stable_ids'],self.summary['stable_ids'])
        self.assertEqual(second['substantive_sha256'],self.summary['substantive_sha256'])
        self.assertNotEqual(second['review_id'],self.summary['review_id'])
        self.assertNotEqual(second['report_id'],self.summary['report_id'])

    def test_missing_required_artifact_fails_without_new_report(self):
        before=list((self.root/'incidents').glob('report-v1-*.json'))
        (self.root/'evidence'/'manifest.json').unlink()
        with self.assertRaises(OSError):self.audit()
        with self.assertRaisesRegex(ValueError,'inventory mismatch'):run(self.root,**CONFIG)
        self.assertEqual(before,list((self.root/'incidents').glob('report-v1-*.json')))

    def test_stale_analysis_fails_downstream_even_with_rehashed_wrapper(self):
        self.mutate('analysis-v1-*.json','analysis',lambda a:a['provenance'].update(engine_source_sha256='stale'))
        with self.assertRaises(ValueError):self.audit()
        with self.assertRaises(ValueError):IncidentReporter(self.repo).generate(self.incident)

    def test_tampered_raw_evidence_fails_all_later_stages(self):
        with (self.root/'evidence'/'capture.pcap').open('ab') as stream:stream.write(b'tamper')
        for operation in (self.audit,lambda:self.repo.load_reviews(self.incident),
                          lambda:self.repo.load_response_recommendations(self.incident,self.summary['review_id'])):
            with self.assertRaises(ValueError):operation()

    def test_invalid_cross_stage_recommendation_reference_fails(self):
        self.mutate('response-recommendations-v1-*.json','record',
                    lambda a:a['recommendations'][0]['references']['event_ids'].append('event:invented'))
        with self.assertRaises(ValueError):self.audit()

    def test_schema_mismatch_is_rejected(self):
        self.mutate('timeline-v1-*.json','timeline',lambda a:a.update(schema_version='nids-timeline-v999'))
        with self.assertRaises(ValueError):self.audit()

    def test_invalid_ai_claim_cannot_replace_baseline(self):
        self.mutate('ai-analysis-v1-*.json','record',lambda a:a['result']['findings'][0].update(statement='confirmed compromise'))
        with self.assertRaises(ValueError):self.audit()

    def test_unavailable_ai_is_explicit_and_still_auditable(self):
        summary=run(Path(self.scratch.name)/'unavailable',ai_mode='unavailable',**CONFIG)
        self.assertEqual(summary['ai_analysis_status'],'unavailable')
        model=json.loads(Path(summary['report_paths']['json']).read_bytes())
        self.assertEqual(model['sections']['ai_analysis']['data']['error_code'],'provider_not_configured')
        self.assertEqual(model['execution_status'],'not_executed')

    def test_missing_optional_ai_is_not_fabricated(self):
        summary=run(Path(self.scratch.name)/'missing',ai_mode='missing',**CONFIG)
        self.assertEqual(summary['ai_analysis_status'],'unavailable_missing')
        model=json.loads(Path(summary['report_paths']['json']).read_bytes())
        self.assertEqual(model['sections']['ai_analysis']['status'],'unavailable')
        self.assertIsNone(model['sections']['ai_analysis']['data'])

    def test_rejected_and_unresolved_reviews_keep_safe_recommendations(self):
        summary=run(Path(self.scratch.name)/'rejected',**dict(CONFIG,decision='rejected'))
        self.assertEqual(summary['review_decision'],'rejected')
        self.assertEqual(self.summary['review_decision'],'needs_more_evidence')
        for s in (summary,self.summary):
            model=json.loads(Path(s['report_paths']['json']).read_bytes())
            recs=model['sections']['response_recommendations']['data']['collections'][0]['data']
            self.assertEqual(recs['evidence_sufficiency'],'insufficient_for_disruptive_response')
            self.assertEqual({r['action_type'] for r in recs['recommendations']},
                             {'preserve_evidence','collect_additional_logs','investigate_additional_sessions'})
            self.assertFalse(recs['executed'])

    def test_insufficient_pairing_does_not_force_attack_mapping(self):
        packets=[]
        for i in range(5):
            rows=conversation([530],port=41000+i);rows[6].time=rows[5].time;packets.extend(rows)
        path=Path(self.scratch.name)/'ambiguous.pcap';wrpcap(str(path),packets)
        summary=run(Path(self.scratch.name)/'insufficient',pcap=path,**CONFIG)
        self.assertEqual(summary['attack_status'],'insufficient_evidence')
        self.assertEqual(summary['attack_candidates'],[])
        self.assertEqual(summary['counts']['recommendations'],3)
        self.assertEqual(summary['execution_status'],'not_executed')

    def test_changed_rerun_configuration_is_not_an_implicit_new_review(self):
        before=inventory(self.root)
        with self.assertRaisesRegex(ValueError,'configuration/version mismatch'):
            run(self.root,**dict(CONFIG,decision='approved'))
        self.assertEqual(before,inventory(self.root))

    def test_new_review_invalidates_completed_workspace_and_old_report(self):
        target=self.repo.review_target(self.incident)
        self.repo.submit_review(self.incident,decision='rejected',reviewer='explicit-second-test-reviewer',
            rationale='New judgment requires a new audit snapshot.',expected_target_sha256=target['target_sha256'])
        with self.assertRaises(ValueError):self.audit()
        with self.assertRaises(ValueError):run(self.root,**CONFIG)
        self.assertEqual(len(self.repo.load_reviews(self.incident)),2)

    def test_tampered_export_is_detected(self):
        path=self.root/'reports'/'incident-report.json';model=json.loads(path.read_bytes())
        model['execution_status']='executed';path.write_bytes(encode(model))
        with self.assertRaisesRegex(ValueError,'exported JSON differs'):self.audit()

    def test_incomplete_output_is_not_overwritten(self):
        root=Path(self.scratch.name)/'partial';root.mkdir();(root/'sentinel').write_text('keep')
        with self.assertRaisesRegex(ValueError,'Incomplete/existing'):run(root,**CONFIG)
        self.assertEqual((root/'sentinel').read_text(),'keep')

    def test_no_network_model_loading_or_execution(self):
        with patch('socket.create_connection',side_effect=AssertionError('network')),patch('joblib.load',side_effect=AssertionError('ML')),patch('os.system',side_effect=AssertionError('execution')):
            summary=run(self.root,**CONFIG)
        self.assertEqual(summary['execution_status'],'not_executed')
        self.assertEqual(summary['ml_status'],'pcap_unvalidated')

    def test_cli_api_consistency_and_failure_exit(self):
        base=[sys.executable,'-B','-m','ml.integration.offline_soc','--output',str(self.root),
              '--reviewer',CONFIG['reviewer'],'--decision',CONFIG['decision'],'--rationale',CONFIG['rationale']]
        self.assertEqual(json.loads(subprocess.check_output(base)),self.summary)
        bad=subprocess.run(base+['--ai-mode','missing'],capture_output=True,text=True)
        self.assertNotEqual(bad.returncode,0)
        self.assertIn('configuration/version mismatch',bad.stderr)


if __name__=='__main__':unittest.main()
