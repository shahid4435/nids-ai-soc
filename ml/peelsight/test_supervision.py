"""LaunchAgent generation/status and signal boundaries; no host jobs installed."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import plistlib
import signal
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from ml.demo import server
from ml.demo.service import DemoService
from .access import Accounts, load_credentials
from . import deployment, supervision


class SupervisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-service-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.workspace = self.root / 'workspace'
        self.control = self.root / 'service'
        service = DemoService(self.workspace)
        Accounts(self.workspace)
        service.close()
        self.executable = self.root / 'peelsight'
        self.executable.write_text('#!/bin/sh\nexit 0\n')
        self.executable.chmod(0o755)
        self.platform = patch.object(supervision.sys, 'platform', 'darwin')
        self.platform.start();self.addCleanup(self.platform.stop)

    def configure(self, **options):
        return supervision.create_config(self.workspace, self.control, executable=self.executable, **options)

    def test_agent_reuses_existing_serve_command_with_private_logs(self):
        before = {str(p):p.read_bytes() for p in self.workspace.rglob('*') if p.is_file()}
        result = self.configure()
        config = plistlib.loads(Path(result['plist']).read_bytes())
        self.assertEqual(config['ProgramArguments'],[str(self.executable),'serve','--workspace',str(self.workspace),'--port','8766'])
        self.assertEqual(config['KeepAlive'],{'SuccessfulExit':False})
        self.assertTrue(config['RunAtLoad'])
        self.assertEqual(config['ExitTimeOut'],120)
        self.assertEqual(config['ThrottleInterval'],10)
        self.assertEqual(config['Umask'],0o077)
        self.assertNotIn('UserName',config)
        self.assertEqual(config['WorkingDirectory'],str(self.control))
        for name in ('plist','stdout','stderr'):
            self.assertEqual(Path(result[name]).stat().st_mode & 0o777,0o600)
        self.assertEqual(before,{str(p):p.read_bytes() for p in self.workspace.rglob('*') if p.is_file()})
        secret = load_credentials(self.workspace/'.peelsight-local-credentials.json')['password']
        self.assertNotIn(secret,Path(result['plist']).read_text()+json.dumps(result))

    def test_config_and_existing_logs_never_silently_overwritten(self):
        self.control.mkdir(mode=0o700)
        log=self.control/(supervision.DEFAULT_LABEL+'.stdout.log');log.write_text('retained');log.chmod(0o600)
        self.configure();self.assertEqual(log.read_text(),'retained')
        before={p.name:p.read_bytes() for p in self.control.iterdir()}
        with self.assertRaisesRegex(ValueError,'already exists'):self.configure()
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.control.iterdir()})

    def test_missing_executable_or_untrusted_permissions_fail(self):
        self.executable.chmod(0o777)
        with self.assertRaisesRegex(ValueError,'trusted ownership'):self.configure()
        self.executable.unlink()
        with self.assertRaises(OSError):self.configure()
        self.assertFalse(self.control.exists())

    def test_unsafe_paths_ports_labels_and_nested_control_refused(self):
        for port in (0,80,65536,True):
            with self.assertRaises(ValueError):self.configure(port=port)
        for name in ('../other','com.other.job','org.peelsight.a;kill','org.peelsight.'+'a'*81):
            with self.assertRaises(ValueError):self.configure(service_label=name)
        with self.assertRaisesRegex(ValueError,'separate'):
            supervision.create_config(self.workspace,self.workspace/'control',executable=self.executable)
        with self.assertRaises(ValueError):
            supervision.create_config(self.workspace,Path('relative'),executable=self.executable)

    def test_log_symlink_refused_and_target_untouched(self):
        self.control.mkdir(mode=0o700)
        target=self.root/'keep';target.write_text('original')
        (self.control/(supervision.DEFAULT_LABEL+'.stdout.log')).symlink_to(target)
        with self.assertRaisesRegex(ValueError,'never symlinks'):self.configure()
        self.assertEqual(target.read_text(),'original')

    def test_preflight_failure_prevents_config_publication(self):
        (self.workspace/'.peelsight-users.json').write_text('{')
        with self.assertRaisesRegex(ValueError,'Preflight failed: accounts'):self.configure()
        self.assertFalse(self.control.exists())

    def test_user_domain_platform_and_root_guard(self):
        with patch.object(supervision.os,'geteuid',return_value=0):
            with self.assertRaisesRegex(ValueError,'unprivileged'):self.configure()
        with patch.object(supervision.sys,'platform','linux'):
            with self.assertRaisesRegex(ValueError,'macOS'):self.configure()

    def test_status_only_exposes_allowlisted_summary_not_launchctl_environment(self):
        calls=[]
        def runner(args,**kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=0,stdout='state = running\n pid = 123\n last exit code = 9\n environment = {PASSWORD=do-not-log}\n')
        result=supervision.service_status(runner=runner)
        self.assertEqual(result['pid'],123);self.assertEqual(result['last_exit_code'],9)
        self.assertEqual(result['status'],'running')
        self.assertNotIn('do-not-log',json.dumps(result))
        self.assertEqual(calls,[['/bin/launchctl','print','gui/'+str(os.getuid())+'/'+supervision.DEFAULT_LABEL]])
        unavailable=supervision.service_status(runner=lambda *a,**k:SimpleNamespace(returncode=113,stdout='secret',stderr='secret'))
        self.assertIsNone(unavailable['loaded']);self.assertNotIn('secret',json.dumps(unavailable))

    def test_cli_dispatch_uses_existing_deployment_entry(self):
        output=io.StringIO()
        with redirect_stdout(output):
            code=deployment.main(['service-config','--workspace',str(self.workspace),'--directory',str(self.control),'--executable',str(self.executable)])
        self.assertEqual(code,0)
        self.assertEqual(json.loads(output.getvalue())['status'],'configured')

    def test_foreground_and_launchd_explicitly_handle_sigint_and_sigterm(self):
        changes=[]
        def disposition(number,handler):
            changes.append((number,handler))
            return signal.SIG_IGN
        with tempfile.TemporaryDirectory() as name:
            with (patch.object(server,'DemoService') as service,patch.object(server,'DemoHTTPServer') as http,
                  patch.object(server.signal,'signal',side_effect=disposition),redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO())):
                service.return_value.directory=Path(name)
                http.return_value.server_port=8766
                http.return_value.serve_forever.side_effect=KeyboardInterrupt
                server.main(['--workspace',name,'--port','8766'])
                service.return_value.close.assert_called_once()
        self.assertEqual([n for n,h in changes],[signal.SIGTERM,signal.SIGINT,signal.SIGTERM,signal.SIGINT])
        self.assertTrue(all(callable(h) for n,h in changes[:2]))
        self.assertEqual([h for n,h in changes[2:]],[signal.SIG_IGN,signal.SIG_IGN])


if __name__ == '__main__':
    unittest.main()
