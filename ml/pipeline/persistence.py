"""Local atomic publication and advisory process locks; no storage schema changes."""

import fcntl
import os
from pathlib import Path
import stat
import tempfile


def private_directory(path):
    """Create a private service directory, or reject unsafe existing ownership."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Workspace must not be a symlink')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(f'Workspace must be owned by the service user with mode 0700: {path}')
    return path


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path, data, *, replace=True, mode=0o600):
    """Publish complete, flushed bytes; interrupted unpublished files stay hidden.

    A failed write never replaces the old record. Orphan .atomic-* files are not
    completion markers and are retained for inspection rather than replayed.
    """
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.atomic-', delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    if replace:
        os.replace(temporary, path)
    else:
        os.link(temporary, path)
        temporary.unlink()
    sync_directory(path.parent)


class WorkspaceLock:
    """Nonblocking POSIX lock, released by close or process death.

    Server and acquisition use separate locks: the server writes run directories,
    while one capture process may publish a source alongside it. Never unlink a
    lock file: replacing its inode would permit competing writers.
    """

    def __init__(self, directory, name='.peelsight-server.lock'):
        directory = private_directory(directory)
        self.descriptor = None
        # A shared directory lock lets offline backup exclude every cooperating
        # writer without creating/changing a file in the source workspace.
        self._maintenance = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(self._maintenance, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as exc:
            self.close()
            raise ValueError('Workspace maintenance active; wait for backup/restore validation to finish') from exc
        try:
            self.descriptor = os.open(directory / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(self.descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise ValueError(f'Workspace writer already active ({name}); use the running process or another workspace') from exc
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.descriptor is not None:
            # Closing the last descriptor releases the lock. Do not explicitly
            # unlock an acquisition lock still inherited by a live tcpdump child.
            os.close(self.descriptor)
            self.descriptor = None
        if self._maintenance is not None:
            os.close(self._maintenance)
            self._maintenance = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
