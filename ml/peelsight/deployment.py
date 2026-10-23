"""Installed operator entry point. Preflight reads metadata, never evidence bodies."""

import argparse
import importlib
from importlib.metadata import version, PackageNotFoundError
import json
import os
from pathlib import Path
import shutil
import stat
import sys

from .operator_log import event


def checks(workspace, port=8766, users_file=None, *, initializing=False, require_capture=False):
    rows = []

    def add(name, status, detail):
        rows.append(dict(check=name, status=status, detail=detail))

    add('python', 'PASS' if (3, 10) <= sys.version_info[:2] < (3, 15) else 'FAIL',
        'Python 3.10–3.14 required; this build was validated on Python 3.14/macOS.')
    add('platform', 'PASS' if os.name == 'posix' else 'FAIL',
        'POSIX filesystem locks, private modes and directory fsync required; Windows is unsupported.')
    try:
        found = version('scapy')
        if found != '2.7.0':
            raise ValueError('version')
        importlib.import_module('scapy.utils')
        add('dependency', 'PASS', 'Scapy 2.7.0 available; RF/LLM SDKs are not runtime dependencies.')
    except (ImportError, PackageNotFoundError, ValueError):
        add('dependency', 'FAIL', 'Install this release into its virtual environment; Scapy 2.7.0 is required.')
    add('port', 'PASS' if type(port) is int and 1 <= port <= 65535 else 'FAIL',
        'Use an integer port from 1 to 65535; the server binds only 127.0.0.1. Bind availability is checked at startup.')
    path = Path(workspace).expanduser()
    valid_path = path.is_absolute() and not path.is_symlink()
    try:
        if not valid_path:
            raise ValueError('path')
        if path.exists():
            info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or not os.access(path, os.W_OK | os.X_OK)):
                raise ValueError('permissions')
        else:
            if not initializing:
                raise ValueError('missing')
            parent = path.parent
            while not parent.exists():
                parent = parent.parent
            if not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK):
                raise ValueError('parent')
        add('workspace', 'PASS', 'Absolute private workspace owned by the service user; setup can create missing directories.')
    except (OSError, ValueError):
        add('workspace', 'FAIL', 'Choose an absolute writable workspace. Existing roots must be owned by this user, mode 0700, and not symlinks; run setup for a new workspace.')
    # Do not provision accounts or rewrite policy as a side effect of diagnostics.
    if os.name == 'posix':
        from .access import Accounts, USERS_FILE, private_json
        from .storage import WorkspaceBudget, DEFAULTS
        account_path = Path(users_file).expanduser() if users_file is not None else path / USERS_FILE
        try:
            if not account_path.is_absolute():
                raise ValueError('relative account path')
            if users_file is None and initializing and not account_path.exists() and not account_path.is_symlink():
                if (path / '.peelsight-local-credentials.json').exists():
                    raise ValueError('orphan credentials')
                add('accounts', 'WARN', 'Setup will provision private local operator credentials; no password is logged.')
            else:
                accounts = Accounts(path, account_path)._read()
                if not any(row['enabled'] and row['role'] == 'admin' for row in accounts.values()):
                    raise ValueError('no enabled administrator')
                add('accounts', 'PASS', 'Private account schema valid with an enabled administrator; passwords are not tested or displayed.')
        except (OSError, ValueError, KeyError, TypeError):
            add('accounts', 'FAIL', 'Provide an absolute existing private account file (0600), valid hashes/roles and an enabled administrator; inspect locally without sharing secrets.')
        try:
            policy_path = path / '.peelsight-storage.json'
            if not policy_path.exists() and not policy_path.is_symlink():
                if not initializing:
                    raise ValueError('missing policy')
                limits = DEFAULTS
            else:
                record = private_json(policy_path)
                if record.get('schema_version') != 'peelsight-storage-v1':
                    raise ValueError('schema')
                limits = record['limits']
            WorkspaceBudget._validate(limits)
            if limits['run_reserve_bytes'] + 65536 > limits['max_bytes']:
                raise ValueError('run cannot fit')
            base = path
            while not base.exists():
                base = base.parent
            used = 0
            if path.is_dir() and not path.is_symlink():
                for item in path.rglob('*'):
                    mode = item.lstat().st_mode
                    if stat.S_ISREG(mode):
                        used += item.stat().st_size
                    elif not stat.S_ISDIR(mode):
                        raise ValueError('unsafe entry')
            if used > limits['max_bytes'] or shutil.disk_usage(base).free < limits['min_free_bytes']:
                raise ValueError('capacity')
            add('storage', 'PASS', 'Finite private policy and current byte/free-space limits valid. Admission reservations and counts are checked again per operation; no evidence is deleted.')
        except (OSError, ValueError, KeyError, TypeError):
            add('storage', 'FAIL', 'Inspect private storage policy, unsafe entries, capacity and free space. Run setup if missing; stop writers before adjusting policy. Run reservation must fit max_bytes.')
    try:
        root = Path(__file__).parents[1]
        for name in ('index.html', 'app.js', 'style.css', 'theme.js'):
            if not (root / 'demo' / 'static' / name).is_file():
                raise ValueError('assets')
        from ml.incidents.attack_mapping import load_knowledge
        load_knowledge()
        add('assets', 'PASS', 'Dashboard assets and pinned ATT&CK knowledge are present and valid.')
    except (ImportError, OSError, ValueError):
        add('assets', 'FAIL', 'Reinstall the release: dashboard assets or pinned knowledge are missing/invalid.')
    tcpdump = shutil.which('tcpdump')
    add('capture', 'PASS' if tcpdump else ('FAIL' if require_capture else 'WARN'),
        'tcpdump found; OS interface permission and real capture remain a separate authorized test.' if tcpdump
        else 'tcpdump missing. Install/grant capture access separately for live acquisition; saved-source investigation remains available.')
    add('recovery', 'WARN', 'Preflight does not validate committed evidence or own the writer lock. Serve/setup performs full existing recovery validation before traffic; do not delete lock files.')
    add('transport', 'WARN', 'Loopback HTTP Basic only. Remote users require an encrypted SSH tunnel or approved TLS gateway; never expose plaintext credentials.')
    add('ml', 'WARN', 'PCAP RF inference remains pcap_unvalidated/withheld; no model is loaded.')
    return rows


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] in ('service-config', 'service-status'):
        from .supervision import main as service_command
        return service_command(arguments)
    if arguments and arguments[0] in ('backup', 'verify-backup', 'restore'):
        from .backup import main as backup_command
        return backup_command(arguments)
    parser = argparse.ArgumentParser(prog='peelsight', description='PeelSight single-instance operator tools')
    parser.add_argument('command', choices=('setup', 'preflight', 'serve', 'backup', 'verify-backup', 'restore',
                                           'service-config', 'service-status'),
                        help='Use backup/verify-backup/restore --help for snapshot options')
    parser.add_argument('--workspace', type=Path, required=True, help='Absolute durable private workspace')
    parser.add_argument('--port', type=int, default=8766)
    parser.add_argument('--users-file', type=Path, help='Absolute private hashed account file')
    parser.add_argument('--require-capture', action='store_true', help='Fail if tcpdump is absent (does not prove capture permission)')
    parser.add_argument('--json', action='store_true', help='JSON preflight results (preflight only)')
    args = parser.parse_args(arguments)
    if args.json and args.command != 'preflight':
        parser.error('--json applies only to preflight')
    rows = checks(args.workspace, args.port, args.users_file, initializing=args.command == 'setup',
                  require_capture=args.require_capture)
    if args.json:
        print(json.dumps(dict(schema_version='peelsight-preflight-v1', checks=rows), indent=2))
    else:
        for row in rows:
            print('{status} {check}: {detail}'.format(**row), flush=True)
    if any(row['status'] == 'FAIL' for row in rows):
        event('configuration_rejected', status='failed')
        return 2
    if args.command == 'preflight':
        return 0
    if args.command == 'serve':
        from ml.demo.server import main as serve
        return serve(['--workspace', str(args.workspace.expanduser()), '--port', str(args.port)]
                     + (['--users-file', str(args.users_file.expanduser())] if args.users_file else []))
    from ml.demo.service import DemoService
    from .access import Accounts
    try:
        service = DemoService(args.workspace.expanduser())
        try:
            Accounts(service.directory, args.users_file.expanduser() if args.users_file else None)
            service.budget.check()
        finally:
            service.close()
    except (OSError, ValueError) as exc:
        event('setup_failed', status='failed', error_type=type(exc).__name__)
        print('FAIL setup: ' + str(exc), file=sys.stderr)
        return 2
    event('setup_complete', status='complete')
    print('PASS setup: workspace initialized and recovery validated. Credentials remain private; no listener was started.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
