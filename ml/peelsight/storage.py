"""Conservative storage admission, shared by the existing server and capture CLI.

No evidence deletion. Byte/free-space checks run at admission and stage boundaries;
these software guardrails are not an OS disk quota. In-flight output is preserved
on failure. Reservation cleanup requires the existing corresponding writer lock.
"""

from contextlib import contextmanager
import json
from pathlib import Path
import re
import shutil
import stat
import time
import uuid

from ml.pipeline.persistence import WorkspaceLock, private_directory, sync_directory
from .access import private_json, save_json

DEFAULTS = dict(max_bytes=2 * 1024**3, min_free_bytes=256 * 1024**2,
                max_runs=100, max_captures=100, run_reserve_bytes=256 * 1024**2)


class StorageLimit(ValueError):
    """No new mutation admitted; existing evidence is retained."""


class WorkspaceBudget:
    def __init__(self, directory, limits=None):
        self.directory = private_directory(directory).resolve()
        self.path = self.directory / '.peelsight-storage.json'
        self.reservations = self.directory / '.peelsight-reservations'
        with self._lock():
            private_directory(self.reservations)
            if not self.path.exists():
                policy = dict(DEFAULTS, **(limits or {}))
                self._validate(policy)
                save_json(self.path, dict(schema_version='peelsight-storage-v1', limits=policy), replace=False)
            record = private_json(self.path)
            if record.get('schema_version') != 'peelsight-storage-v1':
                raise ValueError('Invalid workspace storage policy')
            self.limits = record['limits']
            self._validate(self.limits)
            if limits is not None and any(self.limits[k] != v for k, v in limits.items()):
                raise ValueError('Storage policy differs; change it explicitly while writers are stopped')

    @staticmethod
    def _validate(limits):
        if (not isinstance(limits, dict) or set(limits) != set(DEFAULTS)
                or any(type(v) is not int or v < 0 for v in limits.values())
                or not 1 <= limits['max_runs'] <= 1000 or not 1 <= limits['max_captures'] <= 1000
                or limits['max_bytes'] < 4096 or limits['run_reserve_bytes'] < 4096):
            raise ValueError('Invalid finite workspace storage limits')

    @contextmanager
    def _lock(self):
        deadline = time.monotonic() + 2
        while True:
            try:
                lock = WorkspaceLock(self.directory, '.peelsight-budget.lock')
                break
            except ValueError as exc:
                if 'writer already active' not in str(exc) or time.monotonic() >= deadline:
                    raise StorageLimit('Storage admission is busy or unavailable; retry after inspection') from exc
                time.sleep(.01)
        try:
            yield
        finally:
            lock.close()

    def _current(self):
        record = private_json(self.path)
        if record != dict(schema_version='peelsight-storage-v1', limits=self.limits):
            raise StorageLimit('Storage policy changed; restart writers after inspecting the policy')
        total = 0
        for path in self.directory.rglob('*'):
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                total += path.stat().st_size
            elif not stat.S_ISDIR(mode):
                raise StorageLimit('Unsafe non-regular workspace entry; inspect without deleting evidence')
        return total

    def _records(self):
        records = []
        for path in self.reservations.glob('*.json'):
            record = private_json(path, 4096)
            if (record.get('kind') not in ('server', 'capture') or type(record.get('bytes')) is not int
                    or record['bytes'] < 0 or record.get('id') != path.stem):
                raise StorageLimit('Invalid storage reservation; inspect retained metadata')
            records.append((path, record))
        return records

    def reset(self, kind):
        """Caller already owns the corresponding server/capture process lock."""
        with self._lock():
            for path, record in self._records():
                if record['kind'] == kind:
                    path.unlink()  # Admission metadata only; never a capture/job/evidence file.
            sync_directory(self.reservations)

    def check(self):
        with self._lock():
            if self._current() > self.limits['max_bytes']:
                raise StorageLimit('Workspace byte budget exceeded; artifacts preserved, further writes stopped')
            if shutil.disk_usage(self.directory).free < self.limits['min_free_bytes']:
                raise StorageLimit('Workspace free-space floor reached; artifacts preserved')

    def reserve(self, *, kind='server', amount=None, resource=None):
        amount = self.limits['run_reserve_bytes'] if amount is None else amount
        with self._lock():
            used = self._current()
            reserved = sum(record['bytes'] for _, record in self._records())
            if resource:
                base = self.directory if resource == 'runs' else self.directory / 'captures'
                count = sum(1 for path in base.glob('*') if re.fullmatch('[0-9a-f]{32}', path.name))
                if resource == 'captures':
                    count += sum(1 for path in (self.directory / 'auth-captures').glob('*')
                                 if re.fullmatch('[0-9a-f]{32}', path.name))
                if count >= self.limits['max_' + resource]:
                    raise StorageLimit(f'Workspace {resource} limit reached; existing records were preserved')
            if used + reserved + amount + 65536 > self.limits['max_bytes']:
                raise StorageLimit('Insufficient workspace byte budget for another operation; no evidence was deleted')
            if shutil.disk_usage(self.directory).free < self.limits['min_free_bytes'] + amount:
                raise StorageLimit('Insufficient free space to admit another operation')
            identity = uuid.uuid4().hex
            save_json(self.reservations / (identity + '.json'),
                      dict(id=identity, kind=kind, bytes=amount), replace=False)
        return Reservation(self, identity)


class Reservation:
    def __init__(self, budget, identity):
        self.budget, self.identity = budget, identity

    def close(self):
        if self.identity is not None:
            with self.budget._lock():
                path = self.budget.reservations / (self.identity + '.json')
                path.unlink()
                sync_directory(self.budget.reservations)
                self.identity = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
