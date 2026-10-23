"""Cold workspace snapshots. Private staging, complete hashes, no-clobber publish.

No archive extraction, online snapshots, evidence repair, credential rotation or
automatic cleanup. Keep the matching release and an out-of-band manifest digest.
"""

import argparse
from contextlib import contextmanager, ExitStack
import ctypes
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import sys
import tempfile

from ml.pipeline.persistence import atomic_write, sync_directory
from ml.pipeline.store import file_sha256
from .access import Accounts, USERS_FILE, private_json, source_owner
from .operator_log import event

SCHEMA = 'peelsight-workspace-backup-v1'
MAX_ENTRIES = 100_000
MAX_MANIFEST = 32 * 1024**2


class BackupError(ValueError):
    """Fixed operator messages, never arbitrary record/exception contents."""


def _path(value):
    path = Path(value).expanduser()
    if not path.is_absolute() or path.is_symlink():
        raise BackupError('Use absolute paths without a symlink at the selected root')
    return path.resolve()


def _private(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise BackupError('Existing source/backup/parent directories must be service-owned and mode 0700')


def _destination(value, source):
    target = _path(value)
    if target.exists():
        raise BackupError('Destination must not exist, even as an empty directory; nothing was overwritten')
    _private(target.parent)
    if target == source or source in target.parents or target in source.parents:
        raise BackupError('Source and destination trees must be separate')
    return target


@contextmanager
def maintenance(directory):
    """Exclude current writers, and detect older/inherited named writer locks."""
    _private(directory)
    descriptors = []
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for path in sorted(directory.glob('.peelsight-*.lock')):
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise BackupError('Unsafe writer lock file; inspect the stopped workspace')
                fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
                descriptors.append(fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise BackupError('Workspace/account writer or maintenance active; stop server, capture and account writers before backup') from exc
        yield
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def _inventory(root):
    rows = []
    for path in sorted(root.rglob('*'), key=lambda p:p.relative_to(root).as_posix()):
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if (info.st_uid != os.geteuid() or mode & 0o7022
                or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)
                or not os.access(path, os.R_OK | (os.X_OK if path.is_dir() else 0))):
            raise BackupError('Unsafe, unreadable, linked or special workspace/backup entry; nothing was repaired')
        row = dict(path=path.relative_to(root).as_posix(), kind='directory' if path.is_dir() else 'file', mode=mode)
        if row['kind'] == 'file':
            row.update(bytes=info.st_size, sha256=file_sha256(path), mtime_ns=info.st_mtime_ns)
        rows.append(row)
        if len(rows) > MAX_ENTRIES:
            raise BackupError('Snapshot exceeds the supported 100,000-entry bound')
    return rows


def runtime():
    """Code/asset identity works identically from the checkout or installed wheel."""
    root = Path(__file__).resolve().parents[1]
    paths = []
    for name in ('demo', 'peelsight', 'pipeline', 'incidents', 'integration'):
        paths.extend(p for p in (root / name).rglob('*.py') if not p.name.startswith('test_'))
    paths.extend(root / 'detection' / name for name in ('ftp_attempt_rule.py', 'ftp_login_rule.py', 'inspect_ftp_pcap.py'))
    paths.append(root / 'inference/compatibility.py')
    paths.extend((root / 'demo/static').glob('*'))
    paths.extend((root / 'incidents/knowledge').glob('*.json'))
    return dict(python=platform.python_version(), scapy=version('scapy'),
                files={p.relative_to(root).as_posix():file_sha256(p) for p in sorted(paths) if p.is_file()})


def _copy_file(source, destination, row, *, snapshot=False):
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as output, source.open('rb') as original:
        shutil.copyfileobj(original, output, length=1024 * 1024)
        output.flush()
        os.fchmod(output.fileno(), 0o400 if snapshot else row['mode'])
        os.fsync(output.fileno())
    os.utime(destination, ns=(row['mtime_ns'], row['mtime_ns']), follow_symlinks=False)
    with destination.open('rb') as stream:
        os.fsync(stream.fileno())
    if file_sha256(destination) != row['sha256']:
        raise BackupError('Copy integrity check failed; unpublished staging is retained')


def _copy_tree(source, target, entries, *, snapshot=False):
    target.mkdir(mode=0o700)
    for row in entries:
        output = target / row['path']
        if row['kind'] == 'directory':
            output.mkdir(mode=0o700)
        else:
            _copy_file(source / row['path'], output, row, snapshot=snapshot)
    for row in reversed(entries):
        if row['kind'] == 'directory':
            directory = target / row['path']
            os.chmod(directory, 0o700 if snapshot else row['mode'])
            sync_directory(directory)
    sync_directory(target)


def _health(workspace, users_file=None):
    """Operate only on a disposable staged copy, never the original or backup."""
    from .deployment import checks
    from .capture import validate_source
    from ml.demo.service import DemoService
    if any(r['status'] == 'FAIL' for r in checks(workspace, users_file=users_file)):
        raise BackupError('Staged workspace preflight failed; inspect private configuration, capacity and matching runtime')
    unpublished = ('.atomic-', '.revision-', '.observables-', '.timeline-',
                   '.analysis-', '.attack-mappings-', '.review-response-')
    if any(p.name.startswith(unpublished) for p in workspace.rglob('*')):
        raise BackupError('Unpublished atomic-write artifacts found; resolve interrupted state offline before backup')
    if any((workspace / '.peelsight-reservations').glob('*.json')):
        raise BackupError('Pending storage reservations found; recover and stop writers before backup')
    for directory in (workspace / 'captures').glob('*'):
        if not directory.is_dir() or re.fullmatch('[0-9a-f]{32}', directory.name) is None:
            raise BackupError('Unrecognized capture entry; inspect offline')
        validate_source(directory)
        source_owner(directory)
    service = DemoService(workspace)
    try:
        jobs = service.list_runs()
        if any(job['status'] != 'ready' for job in jobs):
            raise BackupError('Non-ready runs found; resolve interrupted/failed state offline before a healthy backup')
        # __init__ verifies evidence, all incident stages, reviews, recommendations,
        # saved exports and report audit chains using existing recovery validators.
        service.budget.check()
        return dict(runs=len(jobs), incidents=sum(len(j['incident_ids']) for j in jobs))
    finally:
        service.close()


def _publish(stage, target):
    """Atomic directory rename which cannot replace even an empty destination."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == 'darwin' and hasattr(libc, 'renamex_np'):
        # RENAME_EXCL from the macOS SDK sys/stdio.h; no unsafe rename fallback.
        call = libc.renamex_np
        call.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        arguments = (os.fsencode(stage), os.fsencode(target), 0x00000004)
    elif sys.platform.startswith('linux') and hasattr(libc, 'renameat2'):
        call = libc.renameat2
        call.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        arguments = (-100, os.fsencode(stage), -100, os.fsencode(target), 1)
    else:
        raise BackupError('Atomic no-replace directory publication is unavailable on this platform')
    call.restype = ctypes.c_int
    if call(*arguments) != 0:
        code = ctypes.get_errno()
        if code in (errno.EEXIST, errno.ENOTEMPTY):
            raise BackupError('Destination appeared during publication; it was not overwritten')
        raise OSError(code, os.strerror(code))
    sync_directory(target.parent)


def _space(parent, entries):
    size = sum(row.get('bytes', 0) for row in entries)
    if shutil.disk_usage(parent).free < size + 64 * 1024**2:
        raise BackupError('Insufficient destination free space for a complete copy plus 64 MiB headroom')


def create_backup(workspace, output, *, users_file=None):
    source = _path(workspace)
    target = _destination(output, source)
    external = _path(users_file) if users_file is not None else None
    if external and target.parent == external.parent:
        raise BackupError('Keep external account configuration separate from the backup destination parent')
    with ExitStack() as locks:
        for directory in sorted({source} | ({external.parent} if external and external.parent != source else set())):
            locks.enter_context(maintenance(directory))
        entries = _inventory(source)
        accounts = Accounts(source, external or source / USERS_FILE)
        if not any(r['enabled'] and r['role'] == 'admin' for r in accounts._read().values()):
            raise BackupError('An enabled administrator is required')
        external_row = None
        if external:
            private_json(external)
            local = source / USERS_FILE
            if local.exists() and file_sha256(local) != file_sha256(external):
                raise BackupError('External accounts shadow different workspace accounts; resolve configuration explicitly before backup')
            info = external.stat()
            external_row = dict(path='users.json', kind='file', mode=stat.S_IMODE(info.st_mode), bytes=info.st_size,
                                mtime_ns=info.st_mtime_ns, sha256=file_sha256(external))
        _space(target.parent, entries + ([external_row] if external_row else []))
        stage = Path(tempfile.mkdtemp(prefix='.peelsight-backup-', dir=target.parent))
        _copy_tree(source, stage / 'workspace', entries)
        external_copy = None
        if external_row:
            external_copy = stage / 'users.json'
            _copy_file(external, external_copy, external_row)
        health = _health(stage / 'workspace', external_copy)
        if _inventory(stage / 'workspace') != entries or _inventory(source) != entries:
            raise BackupError('Workspace changed during copy/validation; staging retained, no backup published')
        if external_row and file_sha256(external) != external_row['sha256']:
            raise BackupError('External accounts changed during backup; no backup published')
        # Keep all snapshot payload private, regardless of original evidence mode.
        for row in entries:
            item = stage / 'workspace' / row['path']
            os.chmod(item, 0o700 if row['kind'] == 'directory' else 0o400)
            if row['kind'] == 'file':
                with item.open('rb') as stream:
                    os.fsync(stream.fileno())
            else:
                sync_directory(item)
        if external_copy:
            external_copy.chmod(0o400)
            with external_copy.open('rb') as stream:
                os.fsync(stream.fileno())
        manifest = dict(schema_version=SCHEMA, created_at=datetime.now(timezone.utc).isoformat(),
                        runtime=runtime(), entries=entries, external_users=external_row, validation=health)
        encoded = (json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
        if len(encoded) > MAX_MANIFEST:
            raise BackupError('Manifest exceeds supported size; no backup published')
        atomic_write(stage / 'manifest.json', encoded, replace=False)
        checksum = hashlib.sha256(encoded).hexdigest()
        atomic_write(stage / 'manifest.sha256', (checksum + '\n').encode(), replace=False)
        verify_backup(stage)
        _publish(stage, target)
    return dict(status='complete', manifest_sha256=checksum, **health)


def verify_backup(backup):
    root = _path(backup)
    _private(root)
    path = root / 'manifest.json'
    for metadata, maximum in ((path, MAX_MANIFEST), (root / 'manifest.sha256', 65)):
        info = metadata.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_size > maximum or info.st_mode & 0o077):
            raise BackupError('Missing/unsafe/oversized backup manifest or checksum')
    data = path.read_bytes()
    checksum = hashlib.sha256(data).hexdigest()
    if (root / 'manifest.sha256').read_bytes() != (checksum + '\n').encode():
        raise BackupError('Backup manifest digest mismatch')
    try:
        manifest = json.loads(data)
        if (set(manifest) != {'schema_version','created_at','runtime','entries','external_users','validation'}
                or manifest['schema_version'] != SCHEMA or manifest['runtime'] != runtime()
                or datetime.fromisoformat(manifest['created_at']).tzinfo is None):
            raise ValueError
        entries = manifest['entries']
        if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            raise ValueError
        if (set(manifest['validation']) != {'runs','incidents'}
                or any(type(v) is not int or v < 0 for v in manifest['validation'].values())):
            raise ValueError
        seen = set()
        tagged = [(row, 'workspace') for row in entries]
        if manifest['external_users']:
            tagged.append((manifest['external_users'], 'external'))
        for row, namespace in tagged:
            name = row['path']
            relative = PurePosixPath(name)
            if (not isinstance(name, str) or relative.is_absolute() or name != relative.as_posix()
                    or '..' in relative.parts or name in ('', '.') or '\\' in name
                    or (namespace, name) in seen or row['kind'] not in ('file','directory')
                    or type(row['mode']) is not int or not 0 <= row['mode'] <= 0o777 or row['mode'] & 0o022):
                raise ValueError
            seen.add((namespace, name))
            if row['kind'] == 'file' and (type(row['bytes']) is not int or row['bytes'] < 0
                    or type(row['mtime_ns']) is not int or re.fullmatch('[0-9a-f]{64}', row['sha256']) is None):
                raise ValueError
        if manifest['external_users'] and (manifest['external_users']['path'] != 'users.json'
                                         or manifest['external_users']['kind'] != 'file'):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise BackupError('Backup schema, paths or pinned runtime mismatch; use the matching release/Python/Scapy') from None
    expected = {'workspace', 'manifest.json', 'manifest.sha256'} | ({'users.json'} if manifest['external_users'] else set())
    if {p.name for p in root.iterdir()} != expected:
        raise BackupError('Backup root is incomplete or contains unexpected files')
    _private(root / 'workspace')
    actual = _inventory(root / 'workspace')
    def content(rows):
        return [{k:v for k,v in row.items() if k != 'mode'} for row in rows]
    if content(actual) != content(entries):
        raise BackupError('Backup file inventory/hash/size/timestamp mismatch')
    if manifest['external_users']:
        row = manifest['external_users']
        private_json(root / 'users.json')
        info = (root / 'users.json').stat()
        if info.st_size != row['bytes'] or file_sha256(root / 'users.json') != row['sha256'] or info.st_mtime_ns != row['mtime_ns']:
            raise BackupError('External account copy integrity mismatch')
    if path.read_bytes() != data:
        raise BackupError('Manifest changed during verification')
    return manifest


def restore_backup(backup, workspace):
    source = _path(backup)
    target = _destination(workspace, source)
    manifest = verify_backup(source)
    entries = manifest['entries']
    _space(target.parent, entries + ([manifest['external_users']] if manifest['external_users'] else []))
    stage = Path(tempfile.mkdtemp(prefix='.peelsight-restore-', dir=target.parent))
    restored = stage / 'workspace'
    _copy_tree(source / 'workspace', restored, entries)
    external = manifest['external_users']
    if external and not (restored / USERS_FILE).exists():
        _copy_file(source / 'users.json', restored / USERS_FILE, external)
    health = _health(restored)
    actual = _inventory(restored)
    expected = entries
    if external and not any(row['path'] == USERS_FILE for row in entries):
        expected = sorted(entries + [dict(external, path=USERS_FILE)], key=lambda row:row['path'])
    if actual != expected or health != manifest['validation']:
        raise BackupError('Restored bytes/modes/state differ after validation; destination not published')
    verify_backup(source)
    _publish(restored, target)
    # Remove only our now-empty temporary container, never evidence or partial state.
    stage.rmdir()
    sync_directory(target.parent)
    return dict(status='complete', **health)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='peelsight', description=__doc__)
    parser.add_argument('command', choices=('backup', 'verify-backup', 'restore'))
    parser.add_argument('--workspace', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--backup', type=Path)
    parser.add_argument('--users-file', type=Path)
    args = parser.parse_args(argv)
    if ((args.command == 'backup' and (not args.workspace or not args.output or args.backup))
            or (args.command == 'verify-backup' and (not args.backup or args.workspace or args.output or args.users_file))
            or (args.command == 'restore' and (not args.backup or not args.workspace or args.output or args.users_file))):
        parser.error('backup needs --workspace/--output [--users-file]; verify-backup needs --backup; restore needs --backup/--workspace')
    try:
        if args.command == 'backup':
            result = create_backup(args.workspace, args.output, users_file=args.users_file)
        elif args.command == 'restore':
            result = restore_backup(args.backup, args.workspace)
        else:
            manifest = verify_backup(args.backup)
            result = dict(status='verified', **manifest['validation'])
        event('workspace_' + args.command, status=result['status'])
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        event('workspace_' + args.command, status='failed', error_type=type(exc).__name__)
        detail = str(exc) if isinstance(exc, BackupError) else 'Filesystem or staged-record validation failed; inspect permissions, complete state and matching release locally'
        print('FAIL: ' + detail + '. Original evidence was not repaired; unpublished hidden staging is retained.', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('Interrupted: inspect retained hidden staging; no partial destination is published.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
