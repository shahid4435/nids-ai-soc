"""Operator setup/preflight failures never provision secrets or serve traffic."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import deployment
from .access import Accounts, private_json, save_json
from .operator_log import event
from ml.demo import server


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'workspace'

    def invoke(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = deployment.main([*args, '--workspace', str(self.root)])
        return status, output.getvalue(), errors.getvalue()

    def statuses(self, **kwargs):
        return {r['check']: r['status'] for r in deployment.checks(self.root, **kwargs)}

    def test_fresh_setup_and_idempotent_repeat(self):
        self.assertEqual(self.invoke('setup')[0], 0)
        before = {p.name:p.read_bytes() for p in self.root.glob('*.json')}
        # Dot-prefixed account/policy records must stay byte-identical too.
        before.update({p.name:p.read_bytes() for p in self.root.glob('.*.json')})
        self.assertEqual(self.invoke('setup')[0], 0)
        for name, data in before.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        for name in ('.peelsight-users.json', '.peelsight-local-credentials.json', '.peelsight-storage.json'):
            self.assertEqual((self.root / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)

    def test_readonly_preflight_reports_missing_setup_and_no_secrets(self):
        code, text, errors = self.invoke('preflight', '--json')
        self.assertEqual(code, 2)
        self.assertFalse(self.root.exists())
        self.assertTrue(any(r['status'] == 'FAIL' for r in json.loads(text)['checks']))
        self.invoke('setup')
        credentials = private_json(self.root / '.peelsight-local-credentials.json')
        before = {str(p):p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        code, text, errors = self.invoke('preflight', '--json')
        self.assertEqual(code, 0)
        self.assertNotIn(credentials['password'], text + errors)
        self.assertEqual(before, {str(p):p.read_bytes() for p in self.root.rglob('*') if p.is_file()})

    def test_dependency_missing_or_wrong_and_capture_optional(self):
        with patch.object(deployment, 'version', return_value='1.0'), patch.object(deployment.shutil, 'which', return_value=None):
            rows = self.statuses(initializing=True)
            self.assertEqual(rows['dependency'], 'FAIL')
            self.assertEqual(rows['capture'], 'WARN')
            self.assertEqual(self.statuses(initializing=True, require_capture=True)['capture'], 'FAIL')
        with patch.object(deployment, 'version', side_effect=deployment.PackageNotFoundError):
            self.assertEqual(self.statuses(initializing=True)['dependency'], 'FAIL')

    def test_unsafe_paths_and_ports_fail(self):
        for port in (0, 65536, True, float('nan'), '8766'):
            self.assertEqual(self.statuses(port=port, initializing=True)['port'], 'FAIL')
        relative = deployment.checks(Path('relative'), initializing=True)
        self.assertEqual(next(r['status'] for r in relative if r['check'] == 'workspace'), 'FAIL')
        self.root.mkdir(mode=0o755)
        self.assertEqual(self.statuses(initializing=True)['workspace'], 'FAIL')
        self.root.rmdir()
        self.root.symlink_to(self.temp.name, target_is_directory=True)
        self.assertEqual(self.statuses(initializing=True)['workspace'], 'FAIL')

    def test_invalid_or_missing_external_accounts_fail_before_setup(self):
        self.assertEqual(self.invoke('setup', '--users-file', str(self.root / 'missing.json'))[0], 2)
        self.assertFalse(self.root.exists())
        self.invoke('setup')
        path = self.root / '.peelsight-users.json'
        original = path.read_bytes()
        path.write_text('{')
        self.assertEqual(self.invoke('serve')[0], 2)
        self.assertEqual(path.read_text(), '{')
        path.write_bytes(original)
        data = private_json(path)
        data['users']['operator']['enabled'] = False
        save_json(path, data)
        self.assertEqual(self.statuses()['accounts'], 'FAIL')

    def test_storage_invalid_combination_and_corrupt_records_not_repaired(self):
        self.invoke('setup')
        path = self.root / '.peelsight-storage.json'
        data = private_json(path)
        data['limits']['max_bytes'] = 4096
        save_json(path, data)
        self.assertEqual(self.statuses()['storage'], 'FAIL')
        data['limits']['max_bytes'] = 2 * 1024**3
        save_json(path, data)
        run = self.root / ('a' * 32)
        run.mkdir(mode=0o700)
        (run / 'job.json').write_text('{')
        status, out, err = self.invoke('setup')
        self.assertEqual(status, 2)
        self.assertIn('Workspace recovery refused run', err)
        self.assertEqual((run / 'job.json').read_text(), '{')

    def test_serve_failure_never_constructs_listener(self):
        with patch.object(server, 'DemoHTTPServer') as listener:
            self.assertEqual(self.invoke('serve')[0], 2)
            listener.assert_not_called()

    def test_bound_port_error_is_clean_and_releases_service(self):
        self.invoke('setup')
        errors = io.StringIO()
        with patch.object(server, 'DemoHTTPServer', side_effect=OSError('Address already in use')):
            with redirect_stderr(errors), self.assertRaises(SystemExit) as result:
                server.main(['--workspace', str(self.root), '--port', '8766'])
        self.assertEqual(result.exception.code, 2)
        self.assertNotIn('Traceback', errors.getvalue())
        self.assertIn('Address already in use', errors.getvalue())
        self.assertEqual(self.invoke('setup')[0], 0)  # Writer lock released.

    def test_http_logging_does_not_include_request_target_or_header(self):
        handler = object.__new__(server.Handler)
        handler.command = 'GET'
        handler.path = '/?password=do-not-log'
        handler.headers = {'Authorization': 'Basic do-not-log'}
        out = io.StringIO()
        with redirect_stderr(out):
            handler.log_request(401)
            handler.log_error('unsafe %s', handler.path)
            event('capture_intake_failed', error_type='CaptureError', status='failed')
        self.assertNotIn('do-not-log', out.getvalue())
        self.assertEqual([json.loads(s)['event'] for s in out.getvalue().splitlines()],
                         ['http_response', 'http_protocol_error', 'capture_intake_failed'])
        with self.assertRaises(ValueError):
            event('bad', password='not allowed')


if __name__ == '__main__':
    unittest.main()
