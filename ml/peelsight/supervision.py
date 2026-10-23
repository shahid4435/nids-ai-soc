"""Private macOS LaunchAgent configuration, never a second server/supervisor.

Loading/unloading is an explicit operator launchctl action. No system services,
home files, SSH settings, passwords or privilege escalation are installed here.
"""

import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys

from ml.pipeline.persistence import private_directory, atomic_write
from .operator_log import event

DEFAULT_LABEL = 'org.peelsight.server'


def label(value):
    if not isinstance(value, str) or re.fullmatch(r'org\.peelsight\.[A-Za-z0-9][A-Za-z0-9.-]{0,79}', value) is None:
        raise ValueError('Use an org.peelsight.* label with letters, digits, dots or hyphens (at most 94 characters)')
    return value


def domain():
    if sys.platform != 'darwin' or os.geteuid() == 0:
        raise ValueError('Supported supervision is a macOS GUI user LaunchAgent, running unprivileged')
    return 'gui/' + str(os.getuid())


def create_config(workspace, directory, *, executable=None, port=8766, users_file=None,
                  service_label=DEFAULT_LABEL):
    from .deployment import checks
    domain()
    service_label = label(service_label)
    workspace, directory = Path(workspace).expanduser(), Path(directory).expanduser()
    executable = Path(executable or Path(sys.executable).parent / 'peelsight').expanduser()
    if (any(not p.is_absolute() or p.is_symlink() for p in (workspace, directory, executable))
            or type(port) is not int or not 1024 <= port <= 65535):
        raise ValueError('Use absolute non-symlink paths and an unprivileged port from 1024 to 65535')
    workspace, directory = workspace.resolve(), directory.resolve()
    if workspace == directory or workspace in directory.parents or directory in workspace.parents:
        raise ValueError('Keep service configuration/logs and evidence workspace in separate directory trees')
    info = executable.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o022 or not os.access(executable, os.X_OK)):
        raise ValueError('Use the installed, executable PeelSight console command with trusted ownership and no group/world write permission')
    failures = [r['check'] for r in checks(workspace, port, users_file) if r['status'] == 'FAIL']
    if failures:
        raise ValueError('Preflight failed: ' + ', '.join(failures) + '; run setup/preflight before configuring supervision')
    private_directory(directory)
    destination = directory / (service_label + '.plist')
    if destination.exists() or destination.is_symlink():
        raise ValueError('Service configuration already exists; stop/unload and inspect it explicitly, or choose a new control directory')
    outputs = [directory / (service_label + suffix) for suffix in ('.stdout.log', '.stderr.log')]
    for path in outputs:
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise ValueError('Service logs must be private, service-owned regular files; never symlinks')
        else:
            atomic_write(path, b'', replace=False)
    arguments = [str(executable), 'serve', '--workspace', str(workspace), '--port', str(port)]
    if users_file is not None:
        arguments.extend(['--users-file', str(Path(users_file).expanduser())])
    configuration = dict(Label=service_label, ProgramArguments=arguments, WorkingDirectory=str(directory),
                         RunAtLoad=True, KeepAlive=dict(SuccessfulExit=False), ThrottleInterval=10,
                         ExitTimeOut=120, ProcessType='Background', Umask=0o077,
                         EnvironmentVariables=dict(PATH='/usr/bin:/bin:/usr/sbin:/sbin', PYTHONUNBUFFERED='1'),
                         StandardOutPath=str(outputs[0]), StandardErrorPath=str(outputs[1]))
    atomic_write(destination, plistlib.dumps(configuration, sort_keys=True), replace=False)
    return dict(status='configured', label=service_label, domain=domain(), plist=str(destination),
                stdout=str(outputs[0]), stderr=str(outputs[1]))


def service_status(service_label=DEFAULT_LABEL, *, runner=subprocess.run):
    service_label = label(service_label)
    target = domain() + '/' + service_label
    result = runner(['/bin/launchctl', 'print', target], capture_output=True, text=True, timeout=10)
    if result.returncode:
        return dict(label=service_label, domain=domain(), loaded=None, status='unavailable',
                    detail='No readable loaded job; check the label and logged-in GUI user domain')
    # launchctl output can contain environment/arguments. Never relay it verbatim.
    def number(key):
        match = re.search(r'^\s*' + re.escape(key) + r' = (-?\d+)\s*$', result.stdout, re.M)
        return int(match[1]) if match else None
    match = re.search(r'^\s*state = ([a-z ]+)\s*$', result.stdout, re.M)
    state = match[1].strip() if match else 'unknown'
    if state not in ('running', 'not running', 'spawn scheduled', 'waiting', 'exited'):
        state = 'unknown'
    return dict(label=service_label, domain=domain(), loaded=True, status=state,
                pid=number('pid'), last_exit_code=number('last exit code'),
                health='Supervisor status only; verify authenticated HTTP/bootstrap separately')


def main(argv=None):
    parser = argparse.ArgumentParser(prog='peelsight', description=__doc__)
    parser.add_argument('command', choices=('service-config', 'service-status'))
    parser.add_argument('--label', default=DEFAULT_LABEL)
    parser.add_argument('--workspace', type=Path)
    parser.add_argument('--directory', type=Path, help='Absolute private service/log directory outside the workspace')
    parser.add_argument('--executable', type=Path, help='Installed absolute peelsight command; defaults to this Python environment')
    parser.add_argument('--port', type=int, default=8766)
    parser.add_argument('--users-file', type=Path)
    args = parser.parse_args(argv)
    if args.command == 'service-config' and (not args.workspace or not args.directory):
        parser.error('service-config requires --workspace and --directory')
    if args.command == 'service-status' and any((args.workspace, args.directory, args.executable, args.users_file)):
        parser.error('service-status takes only --label')
    try:
        if args.command == 'service-config':
            result = create_config(args.workspace, args.directory, executable=args.executable, port=args.port,
                                   users_file=args.users_file, service_label=args.label)
        else:
            result = service_status(args.label)
        print(json.dumps(result, sort_keys=True))
        return 1 if result.get('loaded') is None and args.command == 'service-status' else 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        event('service_configuration_or_status_failed', status='failed', error_type=type(exc).__name__)
        detail = str(exc) if isinstance(exc, ValueError) else 'Check installed paths, private permissions, launchctl availability and the GUI user session'
        print('FAIL: ' + detail, file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
