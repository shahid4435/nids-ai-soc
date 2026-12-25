"""Synthetic pre-retirement workspace, without an HTTP listener."""

import tempfile
import unittest
from unittest.mock import patch

from ml.peelsight.access import Principal

from ml.demo.service import DemoService, SCHEMA, STAGES
from ml.demo.test_demo import completed, review_inputs
from ml.incidents.ai_analysis import MockProvider
from ml.incidents import _analyst_review_v1 as v1
from ml.incidents.correlation import POLICY, SCHEMA as INCIDENT_SCHEMA
from ml.incidents.repository import IncidentRepository, now
from ml.peelsight import web_auth_evidence as legacy
from ml.pipeline.persistence import atomic_write
from ml.pipeline.store import file_sha256


# Simulate the former writer only while serializing the disposable fixture.
# All integrity validators remain active. The guard is restored before restart and assertions.
@patch.object(IncidentRepository, 'require_writable', lambda self: None)
def seed_history(service):
    journal = legacy.AuthenticationCapture(service.directory, 'c' * 32)
    for i in range(6):
        journal.observe('operator', i == 5, ('127.0.0.1', 41000 + i), 8766)
    journal.seal('operator')
    capture = 'auth:' + journal.directory.name
    source, provenance = service._source(capture)
    root = service.directory / ('d' * 32)
    root.mkdir(mode=0o700)
    atomic_write(root / 'source-manifest.json', (source.parent / 'manifest.json').read_bytes(),
                 replace=False, mode=0o444)
    evidence = root / 'evidence'
    bundle = legacy.run(source, evidence)

    # Build revision zero directly because repository creation rejects auth evidence.
    incident, = legacy.correlate_web(bundle)
    stamp = now()
    incident.update(created_at=stamp, updated_at=stamp,
                    lifecycle_history=[dict(previous_status=None, status='OPEN', at=stamp)])
    repo = IncidentRepository(root / 'incidents')
    repo.directory.mkdir(mode=0o700)
    repo._write(dict(schema_version=INCIDENT_SCHEMA, policy=POLICY, revision=0,
                     previous_sha256=None, evidence_directory=str(evidence),
                     evidence_records_sha256=file_sha256(evidence / 'records.json'),
                     capture_sha256=bundle['capture']['sha256'], incidents=[incident]))
    identity = incident['incident_id']
    repo.set_status(identity, 'REVIEWED')
    repo.save_observables(identity)
    repo.save_timeline(identity)
    repo.save_analysis(identity)
    repo.save_ai_analysis(identity, MockProvider(), provider_name='offline-mock',
                          model_name='deterministic-fixture-v1')
    repo.save_attack_mappings(identity)
    service._write(dict(schema_version=SCHEMA, run_id=root.name, owner='operator',
                        created_at=stamp, status='ready', capture=capture, ai_mode='mock',
                        stages=list(STAGES), incident_ids=[identity], source_provenance=provenance,
                        capture_summary=bundle['summary'], ml=bundle['ml'], reports={},
                        report_id=None, audit=None, error=None))
    job = service.status(root.name)
    target = repo.review_target(identity)
    service._review_commit(job, repo, identity, decision='needs_more_evidence',
                           reviewer='operator', rationale='Synthetic historical review.',
                           expected_target_sha256=target['target_sha256'],
                           mapping_id=target['target']['mapping_id'])
    return service._report_commit(job, repo, [incident], identity, repo.load_reviews(identity))


def snapshot(root):
    return {p.relative_to(root): (file_sha256(p), p.stat().st_mtime_ns)
            for p in root.rglob('*') if p.is_file()}


class HistoricalAuthRecoveryTests(unittest.TestCase):
    def test_legacy_writers_refuse_before_publication_and_restart(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        seed = DemoService(temp.name)
        self.addCleanup(seed.close)
        # Reproduce the source identity of the original serializer only while
        # writing this fixture. Recovery must recognize it without any patch.
        original_digest = 'a3645a6044452161f7173efd31c74f624fe5469a4de62f9a91c13fe1c1fa6a4c'
        with patch.object(v1, 'file_sha256', return_value=original_digest):
            job = seed_history(seed)
        seed.close()
        root = seed.directory
        run = job['run_id']
        identity, = job['incident_ids']
        owner = Principal('operator', 'analyst')
        service = DemoService(root)
        self.addCleanup(service.close)
        repo = IncidentRepository(root / run / 'incidents')
        workflow = v1.AnalystWorkflow(repo)
        target = workflow.target(identity)
        reviews = workflow.history(identity)
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]['provenance']['source_sha256'], original_digest)
        exports = {fmt: service.export(run, fmt, principal=owner) for fmt in ('json', 'markdown')}
        before = snapshot(root)
        destination = repo.directory / 'synthetic-publication.json'
        with self.subTest(operation='submit'), self.assertRaisesRegex(PermissionError, 'read-only'):
            workflow.submit(identity, decision='needs_more_evidence', reviewer='operator',
                            rationale='Synthetic legacy review', mapping_id=target['target']['mapping_id'],
                            expected_target_sha256=target['target_sha256'])
        with self.subTest(operation='publish'), self.assertRaisesRegex(PermissionError, 'read-only'):
            v1.publish(repo.directory, destination, reviews[0])
        with self.subTest(operation='alternate staging directory'), self.assertRaisesRegex(PermissionError, 'read-only'):
            v1.publish(root, destination, reviews[0])
        self.assertEqual(snapshot(root), before)
        self.assertEqual(repo.load_reviews(identity), reviews)
        service.close()
        recovered = DemoService(root)
        self.addCleanup(recovered.close)
        self.assertEqual(recovered.view(run, principal=owner)['reviews'], reviews)
        for fmt, saved in exports.items():
            self.assertEqual(recovered.export(run, fmt, principal=owner), saved)
        self.assertEqual(snapshot(root), before)

    def test_historical_auth_workspace_recovers_unchanged_and_ftp_still_runs(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        original = DemoService(temp.name)
        self.addCleanup(original.close)
        job = seed_history(original)
        run = job['run_id']
        root = original.directory
        self.assertEqual(job['audit']['cross_stage_validation'], 'passed')
        self.assertTrue(job['report_id'])
        exports = {fmt: original.export(run, fmt) for fmt in ('json', 'markdown')}
        original.close()
        before = snapshot(root)
        service = DemoService(root)
        self.addCleanup(service.close)
        self.assertEqual(service.list_runs(), [job])
        view = service.view(run)
        self.assertEqual(view['selected_incident_id'], job['incident_ids'][0])
        self.assertEqual(view['label'], 'Historical Platform Authentication Audit')
        self.assertIsNone(view['review_target'])
        self.assertEqual(len(view['sidecars']), 5)
        self.assertFalse(any(c['id'].startswith('auth:') for c in service.catalog()))
        analyst = Principal('operator', 'analyst')
        repo = IncidentRepository(root / run / 'incidents')
        identity = view['selected_incident_id']
        inputs = review_inputs(dict(review_target=repo.review_target(identity),
                                    latest_review_id=view['reviews'][-1]['review_id']), reviewer='operator')
        with self.assertRaises(KeyError):
            service.report(run, principal=Principal('other', 'analyst'))
        with self.assertRaisesRegex(PermissionError, 'read-only'):
            service.review(run, principal=analyst, **inputs)
        with self.assertRaisesRegex(PermissionError, 'read-only'):
            service.report(run, principal=analyst)
        with self.assertRaisesRegex(PermissionError, 'read-only'):
            service._process(run)
        from ml.incidents.analyst_review import AnalystWorkflow
        with self.assertRaisesRegex(PermissionError, 'read-only'):
            AnalystWorkflow(repo).submit(identity, **{k: v for k, v in inputs.items()
                                                       if k != 'expected_latest_review_id'})
        with self.assertRaisesRegex(PermissionError, 'read-only'):
            service._completed(run, 'capture')
        for method, args in ((repo.save_report, ()), (repo.submit_review, ()),
                             (repo.set_status, ('CLOSED',)), (repo.save_ai_analysis, ()),
                             (repo.save_observables, ()), (repo.save_analysis, ()),
                             (repo.save_attack_mappings, ()), (repo.save_timeline, ()),
                             (repo.save_response_recommendations, (view['reviews'][-1]['review_id'],))):
            with self.subTest(method=method.__name__), self.assertRaisesRegex(PermissionError, 'read-only'):
                method(identity, *args)
        investigation = view['investigation']
        self.assertTrue(investigation['integrity']['verified'])
        self.assertEqual(investigation['integrity']['revision'], 1)
        self.assertEqual(investigation['packets'], [])
        self.assertEqual(len(investigation['observations']), 6)
        self.assertEqual([a['detection_name'] for a in investigation['alerts']], [legacy.RULE])
        for fmt, saved in exports.items():
            self.assertEqual(service.export(run, fmt, principal=analyst), saved)
        with self.assertRaisesRegex(ValueError, 'cannot start NIDS'):
            service.start(job['capture'])
        with self.assertRaisesRegex(ValueError, 'cannot create NIDS incidents'):
            IncidentRepository.create(root / run / 'evidence', root / 'forbidden')
        self.assertIsNone(service.active)
        self.assertEqual(snapshot(root), before)

        ftp = completed(service, capture_id='ftp-validation')
        summary = ftp['capture_summary']
        self.assertEqual((summary['sessions'], summary['attempts'], summary['rule_alerts']),
                         (30, 30, 2))
        alerts = service.view(ftp['run_id'])['investigation']['alerts']
        self.assertCountEqual([row['detection_name'] for row in alerts],
                              ['FTP_LOGIN_SESSION_BURST_V1', 'FTP_PASS_FAILURE_BURST_V1'])
        self.assertCountEqual(service.list_runs(), [job, ftp])
        network = ftp['run_id']
        service.review(network, **review_inputs(service.view(network)))
        self.assertEqual(service.report(network)['audit']['cross_stage_validation'], 'passed')
        self.assertEqual(snapshot(root / run), {p.relative_to(run): v for p, v in before.items()
                                                if p.parts[0] == run})
