"""Bounded tcpdump acquisition for the existing offline evidence pipeline.

Capture permission belongs to the caller/tcpdump, never the HTTP server. A source
is ready only after tcpdump stops cleanly and its complete PCAP is validated.
Read-only files and local digests prevent accidental changes, not owner tampering.
No traffic generation, labels, inference, or model imports occur here.
"""

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import time
import uuid

from ml.pipeline.store import file_sha256
from ml.pipeline.persistence import WorkspaceLock, atomic_write, sync_directory
from .access import assign_source, username
from .storage import WorkspaceBudget

SCHEMA = 'peelsight-capture-source-v1'
VERSION = 'bounded-tcpdump-v1'
MAX_BYTES = 16 * 1024 * 1024
MAX_PACKETS = 100_000
MAX_DURATION = 300
# Scapy's existing FTP reader supports these encodings, including Darwin lo0.
LINK_TYPES = {0: 'NULL', 1: 'Ethernet', 108: 'LOOP', 113: 'Linux cooked',
              276: 'Linux cooked v2'}
MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\xa1\xb2\xc3\xd4': ('>', 1000),
         b'\x4d\x3c\xb2\xa1': ('<', 1), b'\xa1\xb2\x3c\x4d': ('>', 1)}


class CaptureError(ValueError):
    """Capture/source validation failed; preserved artifacts may be inspected."""

    def __init__(self, message, directory=None, metadata=None):
        super().__init__(message)
        self.directory = Path(directory) if directory is not None else None
        self.metadata = metadata or {}


class CaptureCancelled(CaptureError):
    """A requested stop left an unpublished source, if acquisition began."""


def _check_cancelled(cancel_requested):
    if cancel_requested is not None and cancel_requested():
        raise CaptureCancelled('Capture cancelled; partial source preserved if started')


def _now():
    return datetime.now(timezone.utc).isoformat()


def _utc_ns(value):
    if value is None:
        return None
    seconds, fraction = divmod(value, 1_000_000_000)
    return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + f'.{fraction:09d}+00:00'


def _regular(path):
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise CaptureError('Required capture source file is unavailable', path.parent) from exc
    if not stat.S_ISREG(mode):
        raise CaptureError('Capture source files must be regular files, not symlinks', path.parent)


def inspect_pcap(path, *, byte_limit=MAX_BYTES, packet_limit=MAX_PACKETS):
    """Validate the whole classic container, preserving original packet times.

    PCAPNG is deliberately rejected rather than partially decoded. Capture-level
    completeness does not establish session completeness, labels, or clock accuracy.
    """
    path = Path(path)
    _regular(path)
    size = path.stat().st_size
    if size > byte_limit:
        raise CaptureError('Capture exceeds the configured byte limit', path.parent)
    with path.open('rb') as stream:
        header = stream.read(24)
        if header[:4] == b'\x0a\x0d\x0d\x0a':
            raise CaptureError('PCAPNG is not supported by this bounded capture source version', path.parent)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise CaptureError('Incomplete or unsupported classic PCAP header', path.parent)
        endian, scale = MAGIC[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + 'HHIIII', header[4:])
        if (major, minor) != (2, 4) or not 0 < snaplen <= MAX_BYTES or linktype not in LINK_TYPES:
            raise CaptureError('Unsupported PCAP version, snap length, or link type', path.parent)
        count = truncated = 0
        first = last = None
        while record := stream.read(16):
            if len(record) != 16:
                raise CaptureError('Incomplete PCAP packet header', path.parent)
            seconds, fraction, captured, wire = struct.unpack(endian + 'IIII', record)
            if fraction >= 1_000_000_000 // scale or not 0 < captured <= snaplen or captured > wire:
                raise CaptureError('Invalid PCAP packet length or timestamp', path.parent)
            if len(stream.read(captured)) != captured:
                raise CaptureError('Incomplete PCAP packet payload', path.parent)
            count += 1
            if count > packet_limit:
                raise CaptureError('Capture exceeds the configured packet limit', path.parent)
            truncated += captured < wire
            stamp = seconds * 1_000_000_000 + fraction * scale
            if last is not None and stamp < last:
                raise CaptureError('Backwards packet timestamps; no silent reordering', path.parent)
            first = stamp if first is None else first
            last = stamp
    if truncated:
        raise CaptureError(f'Capture contains {truncated} packet-truncated records; complete packets required',
                           path.parent, dict(packet_truncation_count=truncated, packet_count=count))
    return dict(format='classic_pcap', bytes=size, packet_count=count,
                linktype=linktype, linktype_name=LINK_TYPES[linktype], snaplen=snaplen,
                timestamp_resolution='nanoseconds' if scale == 1 else 'microseconds',
                first_packet_epoch_ns=str(first) if first is not None else None,
                last_packet_epoch_ns=str(last) if last is not None else None,
                first_packet_utc=_utc_ns(first), last_packet_utc=_utc_ns(last),
                packet_truncation_count=truncated, source_timezone=None,
                capture_clock_accuracy='unverified', timestamps_nondecreasing=True)


def _limits(duration, packet_limit, byte_limit):
    if (isinstance(duration, bool) or not isinstance(duration, (int, float))
            or not math.isfinite(duration) or not 0 < duration <= MAX_DURATION):
        raise CaptureError('Duration must be finite, greater than zero, and at most 300 seconds')
    for value, low, high, name in ((packet_limit, 1, MAX_PACKETS, 'packet'),
                                   (byte_limit, 25, MAX_BYTES, 'byte')):
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise CaptureError(f'Invalid {name} limit (maximum {high})')
    return dict(duration_seconds=duration, packet_limit=packet_limit, byte_limit=byte_limit)


def validate_source(directory):
    """Revalidate a ready source's identity, digest, limits, and whole container."""
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise CaptureError('Capture source must be a real directory', directory)
    if (directory / 'failure.json').exists():
        raise CaptureError('Failed captures are not ready sources', directory)
    manifest_path, pcap = directory / 'manifest.json', directory / 'capture.pcap'
    _regular(manifest_path)
    _regular(pcap)
    if any(path.stat().st_mode & 0o222 for path in (pcap, manifest_path)):
        raise CaptureError('Ready capture source files must be read-only', directory)
    try:
        manifest = json.loads(manifest_path.read_bytes())
        if (manifest['schema_version'] != SCHEMA or manifest['status'] != 'complete'
                or re.fullmatch(r'[0-9a-f]{32}', manifest['source_id']) is None
                or directory.name != manifest['source_id']
                or re.fullmatch(r'[0-9a-f]{64}', manifest['sha256']) is None
                or type(manifest['bytes']) is not int
                or manifest['capture_id'] != 'capture:sha256:' + manifest['sha256']
                or manifest['file'] != 'capture.pcap'):
            raise ValueError('Invalid source identity/schema')
        limits = manifest['limits']
        _limits(limits['duration_seconds'], limits['packet_limit'], limits['byte_limit'])
        if file_sha256(pcap) != manifest['sha256'] or pcap.stat().st_size != manifest['bytes']:
            raise ValueError('Source digest/size mismatch')
        metadata = inspect_pcap(pcap, byte_limit=limits['byte_limit'], packet_limit=limits['packet_limit'])
        canonical = lambda value: json.dumps(value, sort_keys=True, allow_nan=False)
        if canonical(manifest['capture_metadata']) != canonical(metadata) or file_sha256(pcap) != manifest['sha256']:
            raise ValueError('Source packet metadata mismatch')
        statistics = manifest.get('capture_statistics', {})
        if not isinstance(statistics, dict) or any(value is not None and (type(value) is not int or value < 0)
                                                   for value in statistics.values()):
            raise ValueError('Invalid capture statistics')
        if statistics.get('packets_captured') not in (None, metadata['packet_count']):
            raise ValueError('Capture statistics disagree with source records')
        if statistics.get('packets_dropped_by_kernel') not in (None, 0):
            raise ValueError('Capture statistics report dropped packets')
        if manifest['provenance']['adapter_version'] != VERSION:
            raise ValueError('Unsupported source adapter version')
        if manifest['end_reason'] not in ('duration_limit', 'packet_limit', 'byte_limit', 'capture_completed'):
            raise ValueError('Invalid capture completion reason')
        for field in ('started_at', 'ended_at'):
            if datetime.fromisoformat(manifest[field]).tzinfo is None:
                raise ValueError('Source timing requires an explicit offset')
        if datetime.fromisoformat(manifest['ended_at']) < datetime.fromisoformat(manifest['started_at']):
            raise ValueError('Capture end precedes capture start')
        if (not isinstance(manifest['interface'], str) or not manifest['interface']
                or not isinstance(manifest['tcpdump_version'], str) or not manifest['tcpdump_version']
                or not isinstance(manifest['command'], list) or not manifest['command']
                or any(not isinstance(arg, str) for arg in manifest['command'])):
            raise ValueError('Missing capture provenance')
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise CaptureError(f'Capture source validation failed: {exc}', directory) from exc
    return manifest


def _json_file(path, value):
    atomic_write(path, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode(),
                 replace=False, mode=0o444)


def _stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.wait(timeout=2)
        raise CaptureError('tcpdump did not stop gracefully; partial capture was preserved') from exc


def _statistics(text):
    patterns = {'packets_captured': r'(\d+) packets? captured',
                'packets_received_by_filter': r'(\d+) packets? received by filter',
                'packets_dropped_by_kernel': r'(\d+) packets? dropped by kernel'}
    return {name: int(match[1]) if (match := re.search(pattern, text)) else None
            for name, pattern in patterns.items()}


def validate_request(interface, bpf_filter):
    """Validate caller-provided interface and filter syntax before acquisition."""
    if (not isinstance(interface, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', interface) is None):
        raise CaptureError('Choose an explicit interface name from tcpdump -D')
    if not isinstance(bpf_filter, str) or not bpf_filter.strip() or len(bpf_filter) > 1024 or any(ord(c) < 32 for c in bpf_filter):
        raise CaptureError('An explicit nonempty BPF filter of at most 1024 characters is required')


def run_capture(workspace, *, interface, duration=15.0, packet_limit=MAX_PACKETS,
                byte_limit=MAX_BYTES, bpf_filter='tcp port 21', tcpdump='tcpdump',
                process_factory=None, command_runner=None, clock=None, sleep=None,
                ready_callback=None, owner=None, cancel_requested=None, stopped_callback=None):
    """Acquire one bounded source under the workspace's acquisition lock."""
    # Acquisition and the service legitimately coexist, but two capture writers
    # must not publish into the same workspace simultaneously. Kernel locks cannot
    # be left stale by SIGKILL; orphan captures remain unavailable, not resumed.
    if cancel_requested is not None and not callable(cancel_requested):
        raise CaptureError('Capture cancellation check must be callable')
    if stopped_callback is not None and not callable(stopped_callback):
        raise CaptureError('Capture stop notification must be callable')
    _check_cancelled(cancel_requested)
    if Path(workspace).is_symlink():
        raise CaptureError('Workspace must not be a symlink')
    with WorkspaceLock(workspace, '.peelsight-capture.lock') as writer:
        _limits(duration, packet_limit, byte_limit)
        if owner is not None:
            username(owner)
        budget = WorkspaceBudget(workspace)
        budget.reset('capture')
        with budget.reserve(kind='capture', amount=byte_limit + 65536, resource='captures'):
            return _run_capture(workspace, interface=interface, duration=duration,
                            packet_limit=packet_limit, byte_limit=byte_limit,
                            bpf_filter=bpf_filter, tcpdump=tcpdump,
                            process_factory=process_factory, command_runner=command_runner,
                            clock=clock, sleep=sleep, ready_callback=ready_callback,
                            lock_descriptor=writer.descriptor, budget=budget, owner=owner,
                            cancel_requested=cancel_requested, stopped_callback=stopped_callback)


def _run_capture(workspace, *, interface, duration, packet_limit,
                 byte_limit, bpf_filter, tcpdump, process_factory,
                 command_runner, clock, sleep, ready_callback, lock_descriptor, budget, owner,
                 cancel_requested, stopped_callback):
    """Acquire a new immutable source; return ``(source_directory, manifest)``.

    Injected process/clock functions exist for deterministic nonprivileged tests.
    An optional readiness callback receives the directory once, after tcpdump
    announces listening while capture is active; it is not a completion signal.
    Byte monitoring requests early graceful stop with a packet-sized margin; any
    overshoot is a failed source, never silently truncated or admitted downstream.
    """
    limits = _limits(duration, packet_limit, byte_limit)
    if ready_callback is not None and not callable(ready_callback):
        raise CaptureError('Capture readiness callback must be callable')
    validate_request(interface, bpf_filter)
    workspace = Path(workspace)
    if workspace.is_symlink():
        raise CaptureError('Workspace must not be a symlink')
    workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
    captures = workspace.resolve() / 'captures'
    if captures.is_symlink():
        raise CaptureError('Capture storage must not be a symlink')
    captures.mkdir(exist_ok=True, mode=0o700)
    directory = captures / uuid.uuid4().hex
    directory.mkdir(exist_ok=False, mode=0o700)
    sync_directory(captures.parent)
    sync_directory(captures)
    partial, log = directory / 'capture.partial.pcap', directory / 'tcpdump.stderr.log'
    process = None
    started_at = _now()
    command = None
    popen, run = process_factory or subprocess.Popen, command_runner or subprocess.run
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    environment = dict(os.environ, LC_ALL='C', TZ='UTC')
    try:
        executable = shutil.which(tcpdump)
        if executable is None:
            raise CaptureError('tcpdump is unavailable; install it separately and grant capture permission')
        def metadata(arguments):
            result = run([executable, *arguments], capture_output=True, text=True,
                         timeout=5, check=False, env=environment)
            if result.returncode:
                raise CaptureError('tcpdump metadata/interface lookup failed: ' + (result.stderr or '')[:512])
            return result.stdout + result.stderr
        version = metadata(['--version']).strip()
        _check_cancelled(cancel_requested)
        interfaces = metadata(['-D'])
        _check_cancelled(cancel_requested)
        names = re.findall(r'^\d+\.([^\s]+)', interfaces, re.MULTILINE)
        if interface not in names:
            raise CaptureError('Requested interface is unavailable in tcpdump -D')
        command = [executable, '--immediate-mode', '-n', '-s', '0', '-U', '-i', interface,
                   '-c', str(packet_limit), '-w', str(partial), bpf_filter]
        _check_cancelled(cancel_requested)
        with log.open('xb') as stderr:
            process = popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=stderr, env=environment, close_fds=True, start_new_session=True,
                            pass_fds=(lock_descriptor,))
            began = clock()
            end_reason = None
            ready = False
            margin = min(262_160, byte_limit // 4)
            while process.poll() is None:
                if cancel_requested is not None and cancel_requested():
                    break
                if partial.is_symlink():
                    raise CaptureError('Capture output unexpectedly became a symlink')
                elapsed = clock() - began
                text = log.read_text(errors='replace')
                if not ready and 'listening on' in text:
                    ready = True
                    if ready_callback is not None:
                        try:
                            ready_callback(directory)
                        except Exception as exc:
                            raise CaptureError('Capture readiness notification failed') from exc
                size = partial.stat().st_size if partial.exists() else 0
                budget.check()
                if size >= byte_limit - margin:
                    end_reason = 'byte_limit'
                    break
                if elapsed >= duration:
                    end_reason = 'duration_limit'
                    break
                if not ready and elapsed >= 5:
                    raise CaptureError('tcpdump did not become ready within five seconds')
                sleep(min(.05, max(.001, duration - elapsed)))
            _stop(process)
            if stopped_callback is not None:
                try:
                    stopped_callback()
                except Exception as exc:
                    raise CaptureError('Capture stop notification failed') from exc
        _check_cancelled(cancel_requested)
        if process.returncode != 0:
            raise CaptureError('tcpdump failed (permission, filter, interface, or capture error); inspect tcpdump.stderr.log')
        packet_metadata = inspect_pcap(partial, byte_limit=byte_limit, packet_limit=packet_limit)
        text = log.read_text(errors='replace')
        stats = _statistics(text)
        if 'listening on' not in text:
            raise CaptureError('tcpdump readiness was not established; capture source rejected')
        if stats['packets_dropped_by_kernel'] not in (None, 0):
            raise CaptureError('tcpdump reported dropped packets; complete evidence source required',
                               metadata={'packets_dropped_by_kernel': stats['packets_dropped_by_kernel']})
        if stats['packets_captured'] is not None and stats['packets_captured'] != packet_metadata['packet_count']:
            raise CaptureError('tcpdump packet count disagrees with the complete PCAP')
        if end_reason is None:
            if packet_metadata['packet_count'] != packet_limit:
                raise CaptureError('tcpdump stopped before a configured bound; partial source preserved')
            end_reason = 'packet_limit'
        _check_cancelled(cancel_requested)
        target = directory / 'capture.pcap'
        budget.check()
        partial.rename(target)
        target.chmod(0o444)
        log.chmod(0o444)
        for path in (target, log):
            with path.open('rb') as stream:
                os.fsync(stream.fileno())
        sync_directory(directory)
        checksum = file_sha256(target)
        manifest = dict(schema_version=SCHEMA, status='complete', source_id=directory.name,
                        source_type='bounded_tcpdump', file='capture.pcap',
                        capture_id='capture:sha256:' + checksum, sha256=checksum,
                        bytes=target.stat().st_size, started_at=started_at, ended_at=_now(),
                        interface=interface, bpf_filter=bpf_filter, tcpdump_version=version,
                        command=command, end_reason=end_reason, limits=limits,
                        capture_metadata=packet_metadata, capture_statistics=stats,
                        provenance=dict(adapter_version=VERSION, executable=executable,
                                        timezone='PCAP epoch; original timezone and clock accuracy unverified',
                                        interface_listing=interfaces, statistics_source='tcpdump stderr',
                                        statistics_unavailable=[key for key, value in stats.items() if value is None]))
        if owner is not None:
            assign_source(directory, owner)
        _json_file(directory / 'manifest.json', manifest)
        return directory, validate_source(directory)
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        if process is not None and process.poll() is None:
            try:
                _stop(process)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        message = 'Capture interrupted; partial source preserved' if isinstance(exc, KeyboardInterrupt) else str(exc)
        message = ''.join(c if c >= ' ' else ' ' for c in message)[:2048]
        failure = dict(schema_version=SCHEMA, status='failed', source_id=directory.name,
                       started_at=started_at, ended_at=_now(), interface=interface,
                       bpf_filter=bpf_filter, command=command, limits=limits, error=message,
                       validation_details=getattr(exc, 'metadata', {}))
        if (directory / 'manifest.json').exists():
            (directory / 'manifest.json').rename(directory / 'manifest.failed.json')
        _json_file(directory / 'failure.json', failure)
        error = CaptureCancelled if isinstance(exc, CaptureCancelled) else CaptureError
        raise error(message, directory, failure['validation_details']) from exc
