"""One-terminal macOS teacher demo; existing services, capture and SOC pipeline.

Run as your normal user: venv/bin/python -B -m ml.peelsight.teacher_demo
Passwords entered at the FTP prompts are never printed or saved by this helper.
"""

import argparse
from ftplib import FTP, error_perm
import getpass
import json
import os
from pathlib import Path
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import warnings

from .access import CREDENTIALS_FILE, load_credentials
from .capture_intake import IntakeError, _request, check_service

ROOT = Path(__file__).resolve().parents[2]
URL = 'http://127.0.0.1:8766'
LAB_USER = 'peelsight_lab'
# Existing disposable, local-only FTP fixture credential; never an operator secret.
LAB_PASSWORD = 'disposable_lab_only'
FTP_EXEC = ('import os,signal,sys; '
            'signal.signal(signal.SIGTERM,signal.SIG_DFL); '
            'signal.signal(signal.SIGINT,signal.SIG_DFL); '
            'signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGTERM,signal.SIGINT}); '
            'os.execv(sys.executable,[sys.executable,*sys.argv[1:]])')


class DemoError(ValueError):
    pass


def interactive_logins(capturing, *, read=None, password=None, connect=None, output=print):
    """Six human-entered rejections, each in a fresh FTP session after readiness."""
    read, password, connect = read or input, password or getpass.getpass, connect or FTP
    failures = 0
    while failures < 6:
        if not capturing():
            raise DemoError('Capture ended before six failed logins; start a fresh demo.')
        name = read('Username [peelsight_lab]: ').strip() or LAB_USER
        if name != LAB_USER:
            output('Use peelsight_lab for this local demo.')
            continue
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            try:
                secret = password('Wrong FTP password (hidden): ')
            except getpass.GetPassWarning:
                raise DemoError('The terminal cannot hide passwords; no login was sent.') from None
        if not capturing():
            raise DemoError('Capture ended while waiting for input; no login was sent.')
        with connect() as client:
            client.connect('127.0.0.1', 21, timeout=5)
            try:
                client.login(name, secret)
            except error_perm as exc:
                if not str(exc).startswith('530'):
                    raise DemoError('FTP rejected the exchange without a 530 authentication failure.') from None
                failures += 1
                output(f'Login failed (530): {failures}/6.', flush=True)
            else:
                output('Login succeeded; it does not count. Enter a wrong password next time.')
        del secret
    return failures


def port_open(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.3):
            return True
    except ConnectionRefusedError:
        return False


class TeacherDemo:
    def __init__(self, workspace, duration=120):
        self.workspace, self.duration = Path(workspace).resolve(), duration
        self.logs = Path(tempfile.mkdtemp(prefix='peelsight-teacher-'))
        self.server = self.capture = None
        self.privileged = False
        self.handles = []
        self.credentials = load_credentials(self.workspace / CREDENTIALS_FILE)

    def log(self, name):
        handle = (self.logs / name).open('xb')
        os.chmod(handle.name, 0o600)
        self.handles.append(handle)
        return handle

    @staticmethod
    def admin(command):
        # The native macOS prompt keeps administrator passwords out of Python,
        # command arguments, logs and the FTP prompts. No detached sudo/nohup.
        literal = json.dumps(command)
        result = subprocess.run(['/usr/bin/osascript', '-e',
                                 f'do shell script {literal} with administrator privileges'],
                                capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise DemoError('macOS administrator action failed or was cancelled.')

    def wait_for(self, ready, process=None, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process is not None and process.poll() is not None:
                raise DemoError(f'Demo subprocess exited; inspect {self.logs}.')
            if ready():
                return
            time.sleep(.1)
        raise DemoError(f'Demo startup timed out; inspect {self.logs}.')

    def start(self):
        for port in (8766, 21):
            if port_open(port):
                raise DemoError(f'Port {port} is already in use. Stop the previous demo first.')
        info = Path('/dev/bpf0').stat()
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise DemoError('/dev/bpf0 must start as root-owned mode 0600; finish any earlier capture first.')
        print('Starting PeelSight and validating saved evidence. Approve the macOS administrator dialog for local FTP/BPF access.', flush=True)
        self.server = subprocess.Popen([sys.executable, '-B', '-m', 'ml.peelsight.server',
                                        '--workspace', str(self.workspace), '--port', '8766'],
                                       cwd=ROOT, stdout=self.log('server.log'), stderr=subprocess.STDOUT,
                                       start_new_session=True)

        def server_ready():
            try:
                check_service(self.workspace, URL, credentials=self.credentials)
                return True
            except IntakeError as exc:
                if 'HTTP 401' in str(exc):
                    raise DemoError('Saved operator login failed; credentials were not changed.') from None
                return False

        self.wait_for(server_ready, self.server, timeout=120)
        home = self.logs / 'ftp-home'
        home.mkdir(mode=0o700)
        # macOS administrator-shell children can inherit ignored/blocked stop
        # signals. Reset only our owned FTP child before execing the existing CLI.
        ftp = shlex.join([sys.executable, '-B', '-c', FTP_EXEC, '-B', '-m', 'pyftpdlib', '--interface', '127.0.0.1',
                          '--port', '21', '--directory', str(home), '--username', LAB_USER,
                          '--password', LAB_PASSWORD])
        command = '\n'.join(['set -e', '/bin/chmod 600 /dev/bpf0',
                             f'/usr/sbin/chown {os.getuid()} /dev/bpf0',
                             f'{ftp} > {shlex.quote(str(self.logs / "ftp.log"))} 2>&1 < /dev/null &',
                             f'echo $! > {shlex.quote(str(self.logs / "ftp.pid"))}'])
        self.privileged = True  # Also restore BPF after a partially failed setup.
        self.admin(command)

        def ftp_ready():
            try:
                with FTP() as client:
                    client.connect('127.0.0.1', 21, timeout=1)
                    return client.getwelcome().startswith('220')
            except (OSError, EOFError):
                return False

        self.wait_for(ftp_ready)

    def begin_capture(self):
        command = [sys.executable, '-B', '-m', 'ml.peelsight.capture_intake',
                   '--workspace', str(self.workspace), '--server', URL,
                   '--interface', 'lo0', '--duration', str(self.duration),
                   '--packet-limit', '10000', '--byte-limit', '8388608',
                   '--filter', 'tcp and host 127.0.0.1 and port 21']
        self.capture = subprocess.Popen(command, cwd=ROOT, stdout=self.log('capture.json'),
                                        stderr=self.log('capture.log'), start_new_session=True)
        self.wait_for(lambda: 'Capture ready on lo0;' in (self.logs / 'capture.log').read_text(),
                      self.capture, timeout=10)
        print(f'Capture ready. Enter six wrong FTP logins promptly: five failures must occur within 60 seconds.\n'
              f'Capture finishes automatically after {self.duration:g} seconds. No passwords are displayed.', flush=True)

    def finish_capture(self):
        print('Six manual failures entered. Waiting for the bounded capture to finish…', flush=True)
        self.capture.wait(timeout=self.duration + 15)
        if self.capture.returncode:
            raise DemoError(f'Capture/intake failed; preserved diagnostics: {self.logs}.')
        receipt = json.loads((self.logs / 'capture.json').read_text())
        self.stop_privileged()
        base = URL + '/api/runs/' + receipt['run_id']
        self.wait_for(lambda: _request(base + '/status', credentials=self.credentials)['status'] != 'running',
                      self.server, timeout=30)
        view = _request(base, credentials=self.credentials)
        counts = view['capture_evidence']['summary']
        print(f"Result: {counts['rule_alerts']} alerts; {len(view['incidents'])} incident(s).", flush=True)
        if counts['rule_alerts'] != 2 or len(view['incidents']) != 1:
            print('The expected threshold was not met. Inspect the actual evidence; slower manual entry can miss the 60-second window.', flush=True)
        print('Open this NEW run:\n' + receipt['dashboard_url'], flush=True)
        return receipt

    def stop_privileged(self):
        if not self.privileged:
            return
        commands, identity_error = [], None
        pidfile = self.logs / 'ftp.pid'
        if pidfile.exists():
            try:
                pid = int(pidfile.read_text().strip())
                if pid <= 1:
                    raise ValueError('Invalid FTP PID')
                process = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'command='],
                                         capture_output=True, text=True)
                expected = f'-m pyftpdlib --interface 127.0.0.1 --port 21 --directory {self.logs}/ftp-home '
                if process.returncode == 0:
                    if expected not in process.stdout:
                        raise ValueError('FTP identity mismatch')
                    commands.append(f'/bin/kill -TERM {pid} 2>/dev/null || true')
            except (OSError, ValueError):
                identity_error = 'FTP process identity changed; no unrelated process was stopped.'
        commands.extend(['/usr/sbin/chown root:wheel /dev/bpf0', '/bin/chmod 600 /dev/bpf0'])
        self.admin('\n'.join(commands))
        info = Path('/dev/bpf0').stat()
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise DemoError('BPF restoration failed; restore root:wheel/mode 0600 before leaving the demo.')
        if identity_error:
            self.privileged = False
            raise DemoError(identity_error + ' BPF permissions were restored.')
        self.wait_for(lambda: not port_open(21), timeout=5)
        self.privileged = False
        print('FTP stopped; BPF permissions restored.', flush=True)

    def close(self):
        errors = []
        try:
            if self.capture is not None and self.capture.poll() is None:
                self.capture.send_signal(signal.SIGINT)
                self.capture.wait(timeout=12)
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
        try:
            self.stop_privileged()
        except (DemoError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
        finally:
            try:
                if self.server is not None and self.server.poll() is None:
                    self.server.terminate()
                    self.server.wait(timeout=30)
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
            finally:
                for handle in self.handles:
                    handle.close()
        if errors:
            raise DemoError('Cleanup needs attention: ' + '; '.join(errors))


def interrupted(*_):
    raise KeyboardInterrupt


def input_expired(*_):
    raise DemoError('Input time expired; start a fresh demo and enter the six logins promptly.')


def ftp_main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=ROOT / '.peelsight-runtime/workspace')
    parser.add_argument('--duration', type=float, default=120, help='Bounded capture seconds, 30–300 (default 120)')
    parser.add_argument('--no-browser', action='store_true', help='Print the exact run URL without opening Chrome')
    args = parser.parse_args(argv)
    if sys.platform != 'darwin' or os.geteuid() == 0:
        parser.error('Run as your normal macOS user, without sudo.')
    if not 30 <= args.duration <= 300:
        parser.error('--duration must be between 30 and 300 seconds')
    if not sys.stdin.isatty():
        parser.error('Use an interactive Terminal; FTP passwords are entered manually.')
    demo, result = None, 0
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        demo = TeacherDemo(args.workspace, args.duration)
        demo.start()
        demo.begin_capture()
        previous_alarm = signal.signal(signal.SIGALRM, input_expired)
        try:
            signal.setitimer(signal.ITIMER_REAL, max(1, args.duration - 1))
            interactive_logins(lambda: demo.capture.poll() is None)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_alarm)
        receipt = demo.finish_capture()
        if not args.no_browser:
            subprocess.run(['/usr/bin/open', '-a', 'Google Chrome', receipt['dashboard_url']], check=True)
        input('Keep this terminal open for the dashboard. Press Enter or Ctrl+C to stop PeelSight: ')
    except (KeyboardInterrupt, EOFError):
        print('\nStopping the demo…', flush=True)
    except (DemoError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'Demo stopped: {exc}', file=sys.stderr, flush=True)
        result = 2
    finally:
        signal.signal(signal.SIGTERM, previous)
        if demo is not None:
            try:
                demo.close()
            except (DemoError, OSError, subprocess.SubprocessError) as exc:
                print(f'Cleanup incomplete: {exc}', file=sys.stderr, flush=True)
                result = 2
    return result


def web_main(argv=None):
    import uuid
    parser=argparse.ArgumentParser(description='Start PeelSight; perform sign-in activity in Chrome. Ctrl+C stops the server.')
    parser.add_argument('--workspace',type=Path,default=ROOT/'.peelsight-runtime/workspace')
    parser.add_argument('--no-browser',action='store_true')
    args=parser.parse_args(argv)
    if os.geteuid()==0:
        parser.error('Run as your normal user, without sudo.')
    demo=None
    result=0
    previous=signal.signal(signal.SIGTERM,interrupted)
    try:
        if port_open(8766):
            raise DemoError('PeelSight is already running on port 8766. Stop that process before starting a fresh session.')
        demo=TeacherDemo(args.workspace)
        session=uuid.uuid4().hex
        demo.server=subprocess.Popen([sys.executable,'-B','-m','ml.peelsight.server',
            '--workspace',str(demo.workspace),'--port','8766'],
            cwd=ROOT,stdout=demo.log('server.log'),stderr=subprocess.STDOUT,start_new_session=True)
        print('Starting PeelSight and validating saved evidence…',flush=True)
        def ready():
            try:
                check_service(demo.workspace,URL,credentials=demo.credentials)
                return True
            except IntakeError:
                return False
        demo.wait_for(ready,demo.server,timeout=180)
        address=URL+'/signin?session='+session
        print('PeelSight ready. Sign in through Chrome. Ctrl+C stops the project.\n'+address,flush=True)
        if not args.no_browser:
            subprocess.run(['/usr/bin/open','-a','Google Chrome',address],check=True)
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print('\nStopping PeelSight…',flush=True)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print(f'Demo stopped: {exc}',file=sys.stderr,flush=True)
        result=2
    finally:
        signal.signal(signal.SIGTERM,previous)
        if demo:
            try:
                demo.close()
            except (OSError,ValueError,subprocess.SubprocessError) as exc:
                print(f'Cleanup incomplete: {exc}',file=sys.stderr,flush=True)
                result=2
    return result


def main(argv=None):
    arguments=list(sys.argv[1:] if argv is None else argv)
    if '--ftp' in arguments:
        arguments.remove('--ftp')
        return ftp_main(arguments)
    return web_main(arguments)


if __name__ == '__main__':
    raise SystemExit(main())
