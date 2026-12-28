"""CLI/HTTP boundary tests; no capture privileges or model fitting required."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ml.peelsight import capture_intake as cli


class CaptureIntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-capture-cli-')
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name).resolve()
        self.source = 'a' * 32
        self.manifest = dict(source_id=self.source, capture_id='capture:sha256:' + 'b'*64, sha256='b'*64)
        directory = self.workspace / 'captures' / self.source
        directory.mkdir(parents=True)
        (directory/'manifest.json').write_text(json.dumps(self.manifest))
        self.bootstrap = dict(token='test-token', runs=[], user=dict(username='operator', role='admin'),
            workspace_reference=hashlib.sha256(str(self.workspace).encode()).hexdigest())
        self.job = dict(run_id='c'*32, status='running', capture='capture:'+self.source, ai_mode='mock',
                        source_provenance=dict(manifest=self.manifest,
                            manifest_sha256=cli.file_sha256(directory/'manifest.json')))

    def test_monitoring_bootstrap_requires_authenticated_matching_writer(self):
        credentials = dict(username='operator', password='test-password')
        with patch.object(cli, '_request', return_value=self.bootstrap):
            self.assertIs(cli.monitoring_bootstrap(self.workspace, 'http://127.0.0.1:8766',
                                                   credentials=credentials), self.bootstrap)
            for account in (dict(username='operator', role='viewer'),
                            dict(username='foreign', role='admin')):
                self.bootstrap['user'] = account
                with self.assertRaisesRegex(cli.IntakeError, 'write-capable'):
                    cli.monitoring_bootstrap(self.workspace, 'http://127.0.0.1:8766',
                                             credentials=credentials)

    def test_monitoring_status_uses_authenticated_read_only_route(self):
        credentials = dict(username='operator', password='test-password')
        with patch.object(cli, '_request', return_value=self.job) as request:
            self.assertIs(cli.monitoring_run_status('http://127.0.0.1:8766', 'c' * 32,
                                                    credentials=credentials), self.job)
            request.assert_called_once_with('http://127.0.0.1:8766/api/runs/' + 'c' * 32 + '/status',
                                            credentials=credentials)
        with self.assertRaisesRegex(cli.IntakeError, 'Invalid monitoring run'):
            cli.monitoring_run_status('http://127.0.0.1:8766', 'invalid', credentials=credentials)

    def test_loopback_url_only(self):
        self.assertEqual(cli._base_url('http://localhost:8766/'), 'http://localhost:8766')
        for url in ('https://127.0.0.1:8766', 'http://remote.example:8766',
                    'http://127.0.0.1:8766/api', 'http://user@localhost:8766',
                    'http://localhost:0', 'http://localhost:bad', 'http://localhost:8766?key=x'):
            with self.subTest(url=url), self.assertRaises(cli.IntakeError):
                cli._base_url(url)

    def test_preflight_rejects_wrong_workspace(self):
        with patch.object(cli, '_request', return_value=dict(self.bootstrap, workspace_reference='other')):
            with self.assertRaisesRegex(cli.IntakeError, 'different workspace'):
                cli.check_service(self.workspace, 'http://localhost:8766')

    def test_preflight_requires_session_token(self):
        with patch.object(cli, '_request', return_value=dict(self.bootstrap, token=None)):
            with self.assertRaisesRegex(cli.IntakeError, 'token'):
                cli.check_service(self.workspace, 'http://localhost:8766')

    def test_completed_source_submits_to_existing_service_only(self):
        with patch.object(cli, 'validate_source', return_value=self.manifest) as validation, \
             patch.object(cli, '_request', side_effect=[self.bootstrap, self.job]) as request:
            result = cli.submit_source(self.workspace, self.source)
        validation.assert_called_once_with(self.workspace/'captures'/self.source)
        self.assertEqual(request.call_args.kwargs['body'], dict(capture_id='capture:'+self.source, ai_mode='mock'))
        self.assertEqual(request.call_args.kwargs['token'], 'test-token')
        self.assertEqual(result['run_id'], self.job['run_id'])
        self.assertEqual(result['ml_status'], 'pcap_unvalidated')
        self.assertFalse(result['inference_attempted'])
        self.assertFalse(result['reused_existing_run'])

    def test_uncertain_post_can_be_resubmitted_without_duplicate_run(self):
        for status in ('running', 'ready'):
            bootstrap = dict(self.bootstrap, runs=[dict(self.job, status=status)])
            with self.subTest(status=status), patch.object(cli, 'validate_source', return_value=self.manifest), \
                 patch.object(cli, '_request', return_value=bootstrap) as request:
                result = cli.submit_source(self.workspace, self.source)
                self.assertTrue(result['reused_existing_run'])
                request.assert_called_once()

    def test_failed_run_can_be_explicitly_resubmitted(self):
        bootstrap = dict(self.bootstrap, runs=[dict(self.job, status='failed')])
        with patch.object(cli, 'validate_source', return_value=self.manifest), \
             patch.object(cli, '_request', side_effect=[bootstrap, self.job]) as request:
            result = cli.submit_source(self.workspace, self.source, ai_mode='unavailable')
        self.assertFalse(result['reused_existing_run'])
        self.assertEqual(request.call_args.kwargs['body']['ai_mode'], 'unavailable')

    def test_existing_source_identity_with_changed_manifest_cannot_be_reused(self):
        prior = dict(self.job, source_provenance=dict(manifest=self.manifest, manifest_sha256='wrong'))
        with patch.object(cli, 'validate_source', return_value=self.manifest), \
             patch.object(cli, '_request', return_value=dict(self.bootstrap, runs=[prior])) as request:
            with self.assertRaisesRegex(cli.IntakeError, 'identity has changed'):
                cli.submit_source(self.workspace, self.source)
        request.assert_called_once()

    def test_existing_different_analysis_mode_is_not_silently_reused(self):
        bootstrap = dict(self.bootstrap, runs=[dict(self.job, status='ready')])
        with patch.object(cli, 'validate_source', return_value=self.manifest), \
             patch.object(cli, '_request', side_effect=[bootstrap, dict(self.job, ai_mode='unavailable')]) as request:
            result = cli.submit_source(self.workspace, self.source, ai_mode='unavailable')
        self.assertFalse(result['reused_existing_run'])
        self.assertEqual(request.call_args.kwargs['body']['ai_mode'], 'unavailable')

    def test_bad_source_never_submits(self):
        with patch.object(cli, '_request') as request, self.assertRaises(cli.IntakeError):
            cli.submit_source(self.workspace, '../elsewhere')
        request.assert_not_called()
        with patch.object(cli, 'validate_source', side_effect=ValueError('Digest mismatch')), \
             patch.object(cli, '_request') as request, self.assertRaisesRegex(ValueError, 'Digest'):
            cli.submit_source(self.workspace, self.source)
        request.assert_not_called()

    def test_capture_then_automatic_intake(self):
        output = io.StringIO()
        with patch.object(cli, 'check_service', return_value=('http://127.0.0.1:8766', self.bootstrap)), \
             patch.object(cli, 'run_capture', return_value=(self.workspace/'captures'/self.source, self.manifest)) as capture, \
             patch.object(cli, 'submit_source', return_value=dict(self.job, source_id=self.source)) as submit, \
             redirect_stdout(output):
            result = cli.main(['--workspace', str(self.workspace), '--interface', 'test0', '--duration', '2',
                               '--packet-limit', '100', '--byte-limit', '4096', '--filter', 'tcp port 21'])
        self.assertEqual(result, 0)
        self.assertEqual(capture.call_args.kwargs['interface'], 'test0')
        self.assertEqual(capture.call_args.kwargs['duration'], 2)
        self.assertEqual(capture.call_args.kwargs['packet_limit'], 100)
        submit.assert_called_once()
        self.assertEqual(json.loads(output.getvalue())['source_id'], self.source)

    def test_unavailable_receiver_prevents_capture(self):
        with patch.object(cli, 'check_service', side_effect=cli.IntakeError('Local service absent')), \
             patch.object(cli, 'run_capture') as capture, redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['--interface', 'test0']), 2)
        capture.assert_not_called()

    def test_submit_does_not_recapture(self):
        with patch.object(cli, 'check_service', return_value=('http://127.0.0.1:8766', self.bootstrap)), patch.object(cli, 'run_capture') as capture, \
             patch.object(cli, 'submit_source', return_value=self.job), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(['--submit', self.source]), 0)
        capture.assert_not_called()

    def test_failed_submission_preserves_retry_identity(self):
        error = io.StringIO()
        with patch.object(cli, 'check_service', return_value=('http://127.0.0.1:8766', self.bootstrap)), \
             patch.object(cli, 'run_capture', return_value=(self.workspace/'captures'/self.source, self.manifest)), \
             patch.object(cli, 'submit_source', side_effect=cli.IntakeError('Not confirmed')), redirect_stderr(error):
            self.assertEqual(cli.main(['--interface', 'test0']), 2)
        result = json.loads(error.getvalue())
        self.assertEqual(result['source_id'], self.source)
        self.assertIn('--submit '+self.source, result['retry'])

    def test_capture_failure_never_submits(self):
        with patch.object(cli, 'check_service', return_value=('http://127.0.0.1:8766', self.bootstrap)), patch.object(cli, 'run_capture', side_effect=ValueError('Permission denied')), \
             patch.object(cli, 'submit_source') as submit, redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['--interface', 'test0']), 2)
        submit.assert_not_called()


if __name__ == '__main__':
    unittest.main()
