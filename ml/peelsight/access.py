"""Small local account boundary. Remote transport must be SSH or a TLS gateway."""

import argparse
import base64
from dataclasses import dataclass
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time

from ml.pipeline.persistence import WorkspaceLock, atomic_write

USERS_FILE = '.peelsight-users.json'
CREDENTIALS_FILE = '.peelsight-local-credentials.json'
ITERATIONS = 600_000
ROLES = {'admin', 'analyst', 'viewer'}


def username(value):
    if not isinstance(value, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', value) is None:
        raise ValueError('Invalid account name')
    return value


def private_json(path, maximum=65536):
    path = Path(path)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_size > maximum):
        raise ValueError('Account/ownership files must be private regular files owned by the service user')
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError('Private metadata must be a JSON object')
    return value


def password_record(password, role='analyst'):
    if not isinstance(password, str) or not 12 <= len(password) <= 1024 or role not in ROLES:
        raise ValueError('Use a password of 12–1024 characters and a supported role')
    salt = secrets.token_hex(16)
    return dict(role=role, enabled=True, algorithm='pbkdf2-sha256', iterations=ITERATIONS,
                salt=salt, hash=hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), ITERATIONS).hex())


def save_json(path, value, *, replace=True):
    atomic_write(Path(path), (json.dumps(value, sort_keys=True, indent=2) + '\n').encode(), replace=replace)


def credentials_header(credentials):
    if credentials is None:
        return None
    name = username(credentials['username'])
    password = credentials['password']
    if not isinstance(password, str) or not 0 < len(password) <= 1024:
        raise ValueError('Invalid credentials file')
    return 'Basic ' + base64.b64encode((name + ':' + password).encode()).decode('ascii')


def load_credentials(path):
    result = private_json(path, 8192)
    credentials_header(result)
    return result


def source_owner(directory):
    path = Path(directory) / 'owner.json'
    if not path.exists() and not path.is_symlink():
        return None  # Legacy/unassigned sources are administrator-only.
    record = private_json(path, 4096)
    if record.get('schema_version') != 'peelsight-source-owner-v1':
        raise ValueError('Invalid source ownership record')
    return username(record['owner'])


def assign_source(directory, owner):
    owner = username(owner)
    existing = source_owner(directory)
    if existing is not None:
        if existing != owner:
            raise PermissionError('Source is already assigned to another account')
        return
    save_json(Path(directory) / 'owner.json',
              dict(schema_version='peelsight-source-owner-v1', owner=owner), replace=False)


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    fingerprint: str = ''

    def owns(self, owner):
        return self.role == 'admin' or owner == self.username

    def require_write(self):
        if self.role not in ('admin', 'analyst'):
            raise PermissionError('This account is read-only')


class Accounts:
    def __init__(self, workspace, users_file=None):
        self.path = Path(users_file) if users_file is not None else Path(workspace) / USERS_FILE
        self.local_credentials = Path(workspace) / CREDENTIALS_FILE
        self.secret = secrets.token_bytes(32)
        self.lock = threading.RLock()
        self.cache = {}
        if users_file is None and not self.path.exists() and not self.path.is_symlink():
            if self.local_credentials.exists():
                raise ValueError('Account configuration missing; inspect retained local credentials before recovery')
            credentials = dict(username='operator', password=secrets.token_urlsafe(24))
            save_json(self.path, dict(schema_version='peelsight-users-v1',
                                      users={'operator': password_record(credentials['password'], 'admin')}), replace=False)
            save_json(self.local_credentials, credentials, replace=False)
        self._read()

    def _read(self):
        data = private_json(self.path)
        users = data.get('users')
        if data.get('schema_version') != 'peelsight-users-v1' or not isinstance(users, dict) or not 1 <= len(users) <= 32:
            raise ValueError('Invalid account configuration (1–32 accounts required)')
        for name, row in users.items():
            username(name)
            if (not isinstance(row, dict) or not isinstance(row.get('role'), str)
                    or row.get('role') not in ROLES or type(row.get('enabled')) is not bool
                    or row.get('algorithm') != 'pbkdf2-sha256' or type(row.get('iterations')) is not int
                    or not 100_000 <= row['iterations'] <= 1_000_000
                    or not isinstance(row.get('salt'), str) or re.fullmatch('[0-9a-f]{32}', row['salt']) is None
                    or not isinstance(row.get('hash'), str) or re.fullmatch('[0-9a-f]{64}', row['hash']) is None):
                raise ValueError('Invalid password/role configuration')
        return users

    def authenticate(self, header):
        try:
            if not isinstance(header, str) or len(header) > 8192 or not header.startswith('Basic '):
                return None
            decoded = base64.b64decode(header[6:], validate=True).decode('utf-8')
            name, password = decoded.split(':', 1)
            username(name)
            if not 0 < len(password) <= 1024:
                return None
        except (ValueError, UnicodeError):
            return None
        with self.lock:
            users = self._read()  # Atomic account-file replacement revokes credentials/roles immediately.
            row = users.get(name)
            if row is None or not row['enabled']:
                # Bound password work even for an unknown name; no account-specific HTTP error.
                hashlib.pbkdf2_hmac('sha256', password.encode(), b'peelsight-dummy!', ITERATIONS)
                return None
            fingerprint = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
            key = hmac.new(self.secret, (name + ':' + password).encode(), 'sha256').digest()
            cached = self.cache.get(name)
            if cached is None or cached[0] != fingerprint or cached[2] < time.monotonic() or not hmac.compare_digest(cached[1], key):
                actual = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(row['salt']), row['iterations']).hex()
                if not hmac.compare_digest(actual, row['hash']):
                    return None
                if len(self.cache) >= 32:
                    self.cache.clear()
                self.cache[name] = (fingerprint, key, time.monotonic() + 60)
            return Principal(name, row['role'], fingerprint)

    def csrf(self, principal):
        return hmac.new(self.secret, (principal.username + ':' + principal.fingerprint).encode(), 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description='Manage private PeelSight accounts; passwords are prompted, never command arguments.')
    parser.add_argument('--users-file', type=Path, required=True)
    parser.add_argument('--username', required=True)
    parser.add_argument('--role', choices=sorted(ROLES), default='analyst')
    parser.add_argument('--disable', action='store_true')
    args = parser.parse_args()
    name = username(args.username)
    with WorkspaceLock(args.users_file.parent, '.peelsight-accounts.lock'):
        data = private_json(args.users_file) if args.users_file.exists() else dict(schema_version='peelsight-users-v1', users={})
        if args.disable:
            data['users'][name]['enabled'] = False
        else:
            password = getpass.getpass('New password (at least 12 characters): ')
            if password != getpass.getpass('Confirm password: '):
                raise ValueError('Passwords do not match')
            data['users'][name] = password_record(password, args.role)
        if len(data['users']) > 32:
            raise ValueError('At most 32 accounts are supported')
        save_json(args.users_file, data)
    print('Account configuration updated. Password/role changes apply to the next request.')


if __name__ == '__main__':
    main()
