"""Teacher launcher, loopback sign-in and owned-process cleanup."""

from contextlib import redirect_stdout, redirect_stderr
from ftplib import error_perm
import io
import json
import re
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
import warnings
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from ml.demo.server import DemoHTTPServer
from ml.demo.service import DemoService
from ml.peelsight import teacher_demo as demo


class InteractiveTests(unittest.TestCase):
    def clients(self, outcomes):
        created = []
        outcomes = iter(outcomes)

        def factory():
            client = Mock()
            client.__enter__ = Mock(return_value=client)
            client.__exit__ = Mock(return_value=False)
            outcome = next(outcomes)
            if outcome == 530:
                client.login.side_effect = error_perm('530 Authentication failed')
            else:
                client.login.return_value = '230 Login successful'
            created.append(client)
            return client
        return created, factory

    def test_six_manual_passwords_use_six_distinct_sessions_without_printing_them(self):
        clients, factory = self.clients([530] * 6)
        read = Mock(return_value='peelsight_lab')
        password = Mock(side_effect=[f'private-wrong-test-{i}' for i in range(6)])
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(demo.interactive_logins(lambda: True, read=read,
                             password=password, connect=factory), 6)
        self.assertEqual(len(clients), 6)
        self.assertEqual(read.call_count, 6)
        self.assertEqual(password.call_count, 6)
        for i, client in enumerate(clients):
            client.connect.assert_called_once_with('127.0.0.1', 21, timeout=5)
            client.login.assert_called_once_with('peelsight_lab', f'private-wrong-test-{i}')
        self.assertNotIn('private-wrong-test', output.getvalue())
        self.assertIn('6/6', output.getvalue())

    def test_no_prompt_or_connection_before_capture_readiness(self):
        read, factory = Mock(), Mock()
        with self.assertRaises(demo.DemoError):
            demo.interactive_logins(lambda: False, read=read, connect=factory)
        read.assert_not_called()
        factory.assert_not_called()

    def test_capture_expiring_during_password_input_sends_no_login(self):
        active = Mock(side_effect=[True, False])
        factory = Mock()
        with self.assertRaisesRegex(demo.DemoError, 'no login was sent'):
            demo.interactive_logins(active, read=lambda _: 'peelsight_lab',
                                    password=lambda _: 'private-test', connect=factory)
        factory.assert_not_called()

    def test_successful_login_does_not_count_as_a_failure(self):
        clients, factory = self.clients([230] + [530] * 6)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(demo.interactive_logins(lambda: True, read=lambda _: '',
                             password=lambda _: 'private-test', connect=factory), 6)
        self.assertEqual(len(clients), 7)

    def test_eof_and_interrupt_before_password_send_no_traffic(self):
        for error in (EOFError, KeyboardInterrupt):
            with self.subTest(error=error):
                factory = Mock()
                with self.assertRaises(error):
                    demo.interactive_logins(lambda: True, read=Mock(side_effect=error), connect=factory)
                factory.assert_not_called()

    def test_password_echo_fallback_is_rejected_without_a_connection(self):
        def unsafe_password(_):
            warnings.warn('Cannot hide password', demo.getpass.GetPassWarning)
        factory = Mock()
        with self.assertRaisesRegex(demo.DemoError, 'cannot hide passwords'):
            demo.interactive_logins(lambda: True, read=lambda _: '',
                                    password=unsafe_password, connect=factory)
        factory.assert_not_called()


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-teacher-unit-')
        self.addCleanup(self.temp.cleanup)
        self.subject = demo.TeacherDemo.__new__(demo.TeacherDemo)
        self.subject.logs = Path(self.temp.name)
        self.subject.capture = self.subject.server = None
        self.subject.handles = []
        self.subject.privileged = True

    def device(self):
        return patch.object(Path, 'stat', return_value=SimpleNamespace(
            st_uid=0, st_mode=stat.S_IFCHR | 0o600))

    def test_capture_stops_before_privileged_restore_and_web_shutdown(self):
        events = []
        self.subject.capture = Mock()
        self.subject.capture.poll.return_value = None
        self.subject.capture.wait.side_effect = lambda **_: events.append('capture stopped')
        self.subject.stop_privileged = Mock(side_effect=lambda: events.append('BPF restored'))
        self.subject.server = Mock()
        self.subject.server.poll.return_value = None
        self.subject.server.terminate.side_effect = lambda: events.append('web stopped')
        self.subject.close()
        self.subject.capture.send_signal.assert_called_once_with(signal.SIGINT)
        self.assertEqual(events, ['capture stopped', 'BPF restored', 'web stopped'])

    def test_capture_shutdown_error_still_restores_bpf_and_stops_web(self):
        self.subject.capture = Mock()
        self.subject.capture.poll.return_value = None
        self.subject.capture.wait.side_effect = subprocess.TimeoutExpired('capture', 12)
        self.subject.stop_privileged = Mock()
        self.subject.server = Mock()
        self.subject.server.poll.return_value = None
        with self.assertRaises(demo.DemoError):
            self.subject.close()
        self.subject.stop_privileged.assert_called_once()
        self.subject.server.terminate.assert_called_once()

    def test_changed_ftp_identity_is_not_killed_but_bpf_is_restored(self):
        (self.subject.logs / 'ftp.pid').write_text('1234')
        self.subject.admin = Mock()
        with patch.object(demo.subprocess, 'run', return_value=SimpleNamespace(
                returncode=0, stdout='unrelated process')), self.device():
            with self.assertRaisesRegex(demo.DemoError, 'BPF permissions were restored'):
                self.subject.stop_privileged()
        command = self.subject.admin.call_args.args[0]
        self.assertIn('chown root:wheel /dev/bpf0', command)
        self.assertIn('chmod 600 /dev/bpf0', command)
        self.assertNotIn('/bin/kill', command)

    def test_owned_root_ftp_uses_sigterm_and_restores_bpf(self):
        (self.subject.logs / 'ftp.pid').write_text('1234')
        self.subject.admin = Mock()
        self.subject.wait_for = Mock()
        command = f'Python -B -m pyftpdlib --interface 127.0.0.1 --port 21 --directory {self.subject.logs}/ftp-home --username peelsight_lab'
        with patch.object(demo.subprocess, 'run', return_value=SimpleNamespace(
                returncode=0, stdout=command)), self.device(), redirect_stdout(io.StringIO()):
            self.subject.stop_privileged()
        action = self.subject.admin.call_args.args[0]
        self.assertIn('/bin/kill -TERM 1234', action)
        self.assertIn('\n', action)
        self.assertFalse(self.subject.privileged)

    def test_failed_root_cleanup_still_stops_web_and_closes_logs(self):
        self.subject.stop_privileged = Mock(side_effect=demo.DemoError('authorization cancelled'))
        self.subject.server = Mock()
        self.subject.server.poll.return_value = None
        handle = Mock()
        self.subject.handles = [handle]
        with self.assertRaises(demo.DemoError):
            self.subject.close()
        self.subject.server.terminate.assert_called_once()
        handle.close.assert_called_once()

    def test_startup_failure_gets_cleanup_without_prompting_for_ftp_password(self):
        instance = Mock()
        instance.start.side_effect = demo.DemoError('startup failed')
        with patch.object(demo, 'TeacherDemo', return_value=instance), \
             patch.object(demo.sys.stdin, 'isatty', return_value=True), \
             patch.object(demo.os, 'geteuid', return_value=501), \
             patch.object(demo.getpass, 'getpass') as password, redirect_stderr(io.StringIO()):
            self.assertEqual(demo.main(['--ftp']), 2)
        instance.close.assert_called_once()
        password.assert_not_called()

    def test_ftp_child_resets_inherited_ignored_and_blocked_sigterm(self):
        parent = ('import os,signal,sys; signal.signal(signal.SIGTERM,signal.SIG_IGN); '
                  'signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGTERM}); '
                  'os.execv(sys.executable,[sys.executable,"-c",sys.argv[1],"-c",sys.argv[2]])')
        probe = ('import signal; print(signal.getsignal(signal.SIGTERM)==signal.SIG_DFL '
                 'and signal.SIGTERM not in signal.pthread_sigmask(signal.SIG_BLOCK,set()))')
        result = subprocess.run([sys.executable, '-B', '-c', parent, demo.FTP_EXEC, probe],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'True')

    def launch_address(self):
        instance=Mock()
        instance.workspace=Path('/tmp/isolated-teacher-web-test')
        process=Mock()
        with patch.object(demo,'TeacherDemo',return_value=instance), \
             patch.object(demo.os,'geteuid',return_value=501), \
             patch.object(demo,'port_open',return_value=False), \
             patch.object(demo.subprocess,'Popen',return_value=process) as start, \
             patch.object(demo.subprocess,'run') as open_browser, \
             patch.object(demo.time,'sleep',side_effect=KeyboardInterrupt), \
             patch.object(demo,'interactive_logins') as ftp_prompts, redirect_stdout(io.StringIO()):
            self.assertEqual(demo.main([]),0)
        self.assertNotIn('--web-auth-session',start.call_args.args[0])
        address=open_browser.call_args.args[0][-1]
        instance.start.assert_not_called()
        instance.begin_capture.assert_not_called()
        instance.close.assert_called_once()
        ftp_prompts.assert_not_called()
        return address

    def test_default_launcher_opens_fresh_web_signin_without_ftp_or_password_prompts(self):
        self.assertEqual(self.launch_address(), 'http://127.0.0.1:8766/signin')

    def test_launcher_url_signs_in_without_journal_or_detection(self):
        root = Path(self.temp.name)
        service = DemoService(root)
        self.addCleanup(service.close)
        server = DemoHTTPServer(0, service)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        origin = f'http://127.0.0.1:{server.server_port}'
        with patch.object(demo, 'URL', origin):
            address = self.launch_address()

        browser = build_opener(ProxyHandler({}), HTTPCookieProcessor())
        with browser.open(address, timeout=10) as page:
            html = page.read().decode()
        token = re.search(r'name="peelsight-login" content="([^"]+)"', html)
        self.assertIsNotNone(token)
        with self.assertRaises(HTTPError) as stale:
            browser.open(origin + '/signin?session=' + 'b' * 32, timeout=10)
        self.assertEqual(stale.exception.code, 409)
        stale.exception.close()

        credentials = demo.load_credentials(server.auth.local_credentials)
        def login(password):
            body = json.dumps(dict(credentials, password=password)).encode()
            return browser.open(Request(origin + '/api/auth/login', data=body, headers={
                'Content-Type': 'application/json', 'X-PeelSight-Login': token[1],
            }), timeout=10)

        for _ in range(6):
            with self.assertRaises(HTTPError) as failed:
                login('incorrect-demo-input')
            self.assertEqual(failed.exception.code, 401)
            failed.exception.close()
        with login(credentials['password']) as response:
            self.assertEqual(json.load(response)['redirect'], '/#page=overview')
        with browser.open(origin + '/api/bootstrap', timeout=10) as response:
            state = json.load(response)
        self.assertEqual(state['user']['username'], credentials['username'])
        self.assertEqual(state['runs'], [])
        self.assertIsNone(server.browser_auth.capture)
        self.assertFalse((root / 'auth-captures').exists())
        self.assertFalse(list(root.glob('*/job.json')))


if __name__ == '__main__':
    unittest.main()
