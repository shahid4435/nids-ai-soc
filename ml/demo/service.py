"""Single-writer local demo orchestration; security semantics live in ml.incidents.

Run metadata is navigation/progress only. Evidence and derived artifacts are
always loaded through their existing validators, never trusted from UI metadata.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import copy
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid
from datetime import datetime

from ml.pipeline import network_review
from ml.pipeline.offline import ROOT, run as evidence_run
from ml.pipeline.schema import digest
from ml.pipeline.store import DirectoryStore, file_sha256
from ml.pipeline.persistence import WorkspaceLock, atomic_write, sync_directory, private_directory
from ml.peelsight.access import assign_source, private_json, source_owner, username
from ml.peelsight.capture import CaptureError, MAX_BYTES, MAX_PACKETS, inspect_pcap
from ml.peelsight.monitoring import (
    LOCK as MONITORING_LOCK, METADATA as MONITORING_METADATA, SCHEMA as MONITORING_SCHEMA,
)
from ml.peelsight.storage import StorageLimit, WorkspaceBudget
from ml.peelsight.operator_log import event
from ml.incidents.repository import IncidentRepository, now
from ml.incidents.investigation import Investigator
from ml.incidents.ai_analysis import MockProvider
from ml.incidents.reporting import IncidentReporter
from ml.integration.offline_soc import audit_chain as ftp_audit_chain


def public_run(value):
    """Project run data without local paths, including nested evidence and report audits."""
    if isinstance(value, dict):
        return {key: public_run(item) for key, item in value.items()
                if key not in ('original_path', 'report_paths', 'stored_capture_path',
                               'stored_capture_reference')}
    if isinstance(value, (list, tuple)):
        return [public_run(item) for item in value]
    return value


def _network_download(repo, model, format):
    """Project a verified private snapshot without changing its source identity."""
    notice = ('Path-redacted presentation. The report ID and digests refer to the '
              'private source report and its artifacts, not this download.')
    presentation = public_run(model)
    presentation['download_notice'] = notice
    payload = json.dumps(presentation, indent=2, allow_nan=False)
    if format == 'json':
        return payload + '\n'

    # The reporter validates the full model. Keep its escaped narrative, then
    # replace the private appendix in full. Fail closed if its layout changes.
    markdown = IncidentReporter(repo).markdown(model)
    body, marker, _ = markdown.partition('\n## Validated JSON appendix\n')
    if not marker:
        raise ValueError('Missing report appendix')
    body = body.replace('validated JSON appendix', 'path-redacted JSON appendix')
    fence = '`' * max(3, 1 + max((len(r) for r in re.findall(r'`+', payload)), default=0))
    return f'{notice}\n\n{body}\n## Path-redacted JSON appendix\n\n{fence}json\n{payload}\n{fence}\n'


def audit_chain(root, *args, **kwargs):
    from ml.peelsight.web_auth_evidence import is_web_store
    if is_web_store(Path(root) / 'evidence'):
        from ml.peelsight.web_auth_adapters import audit_chain as web_audit_chain
        return web_audit_chain(root, *args, **kwargs)
    return ftp_audit_chain(root, *args, **kwargs)

SCHEMA = 'nids-demo-workspace-v1'
FIXTURE = ROOT / 'data/pcap/bruteforce.pcap'
FIXTURE_SHA256 = 'd06135c0405803a0a6fbf0b595ba6e2b9264a9cbea4f012b6fbb9b6ee596e402'
STAGES = ('capture', 'incidents', 'observables', 'timeline', 'analysis', 'ai', 'attack')

# Starting thresholds for the experimental packet rules. They were chosen to stay quiet
# on ordinary short captures and are not tuned on real traffic: every result is a
# candidate for analyst review, never an alert, an incident or a verdict.
_SECOND = 1_000_000_000
NETWORK_RULES = dict(schema_version='network-detection-config-v2', experimental=True, rules={
    'N03': dict(rule_version='1', enabled=True, min_ports=20, window_ns=10 * _SECOND),
    'N04': dict(rule_version='1', enabled=True, min_packets=1000, window_ns=_SECOND),
    'HOST_SWEEP': dict(rule_version='1', enabled=True, min_hosts=20, window_ns=10 * _SECOND),
    'CONNECTION_RATE': dict(rule_version='1', enabled=True, min_connections=20, window_ns=10 * _SECOND),
    'SYN_FLOOD': dict(rule_version='1', enabled=True, min_requests=300, window_ns=_SECOND),
    'STEALTH_SCAN': dict(rule_version='1', enabled=True, min_ports=5, window_ns=10 * _SECOND),
    'LOGIN_PORT_BURST': dict(rule_version='1', enabled=True, min_requests=10, window_ns=60 * _SECOND),
})


class Conflict(ValueError):
    """An operation needs refreshed context or a completed analysis."""


UPLOAD_SCHEMA = 'peelsight-pcap-upload-v1'
UPLOAD_MANIFEST = 'upload.json'


class UploadRequest(ValueError):
    """Safe, structured error for bounded upload intake."""

    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code = status, code


def _capture_manifest_file(provenance):
    return UPLOAD_MANIFEST if provenance['manifest']['schema_version'] == UPLOAD_SCHEMA else 'manifest.json'


def _upload_owner(directory):
    try:
        owner = source_owner(directory)
    except (OSError, ValueError, KeyError, TypeError):
        raise KeyError('Unknown upload') from None
    if owner is None:
        raise KeyError('Unknown upload')
    return owner


def _upload_metadata(path):
    if path.stat().st_size > MAX_BYTES:
        raise CaptureError('Capture exceeds the configured byte limit')
    before = file_sha256(path)
    metadata = inspect_pcap(path)
    if file_sha256(path) != before:
        raise ValueError('Uploaded capture changed during validation')
    return before, metadata


def _upload_manifest(directory, *, digest, metadata, owner, received_at):
    return dict(schema_version=UPLOAD_SCHEMA, source_id=directory.name,
                status='complete', source_kind='uploaded_pcap', owner=owner,
                received_at=received_at, file='capture.pcap',
                capture_id='capture:sha256:' + digest, sha256=digest,
                bytes=metadata['bytes'], capture_metadata=metadata)


MONITORING_ID = re.compile(r'[A-Za-z0-9_-]{1,128}')
MONITORING_SESSION = re.compile(r'[0-9a-f]{32}')
MONITORING_DIGEST = re.compile(r'[0-9a-f]{64}')
MONITORING_ACTIVE = {'starting', 'capturing', 'pending', 'submitting', 'analyzing', 'stopping'}
MONITORING_TERMINAL = {'stopped', 'failed', 'interrupted'}
MONITORING_REASON = {
    'startup': 'window_rollover', 'capture_finalization': 'window_rollover',
    'analysis_backpressure': 'backlog', 'stopped': 'operator_stop',
    'interrupted': 'server_restart', 'capture_or_intake_failed': 'capture_failed',
    'recovered': 'server_restart',
}


class MonitoringRequest(ValueError):
    """Safe, monitoring-specific HTTP error."""

    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code = status, code


def _monitoring_id(value, pattern=MONITORING_SESSION):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _monitoring_time(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.isoformat() if parsed.utcoffset() is not None else None


class MonitoringAccess:
    """Serialize HTTP decisions independently of the service's analysis lock.

    The factory is trusted host configuration, bound to the workspace and an
    owning account. It constructs fresh, inactive controllers for admission
    checks and Start. A request never supplies credentials or capture settings.
    """

    def __init__(self, directory, interfaces, factory, run_state):
        self.directory, self.factory = directory, factory
        self.run_state = run_state
        self.interfaces = dict(interfaces or {})
        if any(not _monitoring_id(key, MONITORING_ID) or not isinstance(name, str)
               or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', name)
               for key, name in self.interfaces.items()):
            raise ValueError('Invalid monitoring interface configuration')
        self.lock = threading.RLock()
        self.current = None
        self.by_request = {}
        self.ready_lock = threading.Lock()
        self.ready_runs = {}
        self.closed = False

    def _unavailable(self):
        if self.factory is None or self.closed:
            return 'containment_unverified'
        if not self.interfaces:
            return 'no_authorized_interface'
        return None

    def list_interfaces(self, *, principal):
        principal.require_write()
        with self.lock:
            reason = self._unavailable()
            return dict(schema_version='interfaces-v1', unavailable_reason=reason,
                        interfaces=[] if reason else [
                            dict(id=key, label='Authorized local interface ' + str(index))
                            for index, key in enumerate(sorted(self.interfaces), 1)
                        ])

    def _snapshot(self, entry):
        if entry is None:
            return None
        controller = entry['controller']
        if controller is None:
            return entry['snapshot']
        try:
            snapshot = controller.status()
            if (snapshot.get('session_id') != entry['session_id']
                    or snapshot.get('owner') != entry['owner']
                    or snapshot.get('state') not in MONITORING_ACTIVE | MONITORING_TERMINAL):
                raise ValueError('Monitoring identity mismatch')
        except (OSError, ValueError):
            # Preserve the current claim. An unreadable controller can still
            # own a capture, so it cannot be replaced by another Start.
            return None
        entry['snapshot'] = snapshot
        if snapshot['state'] in MONITORING_TERMINAL and entry['ended_clock'] is None:
            entry['ended_clock'] = time.monotonic()
        return snapshot

    def _blocked(self, entry, snapshot):
        return entry is not None and (
            snapshot is None or snapshot['state'] != 'stopped' or snapshot.get('outstanding', False)
        )

    def _start_candidate(self, principal, receiver_ready):
        """Check local admission without starting capture, recovery, or intake."""
        controller = self.factory(self.directory, principal.username)
        if controller.workspace != self.directory or controller.owner != principal.username:
            raise ValueError('Monitoring controller identity mismatch')
        if self.current is not None and controller is self.current['controller']:
            raise ValueError('Monitoring requires a fresh controller')
        with ExitStack() as locks:
            # Mirror WorkspaceLock's nonblocking probes without creating lock
            # files on a status read. Start acquires the actual writer locks.
            flags = os.O_NOFOLLOW | os.O_NONBLOCK
            directory = os.open(self.directory, flags | os.O_RDONLY | os.O_DIRECTORY)
            locks.callback(os.close, directory)
            fcntl.flock(directory, fcntl.LOCK_SH | fcntl.LOCK_NB)
            for name in (MONITORING_LOCK, '.peelsight-capture.lock'):
                try:
                    descriptor = os.open(name, flags | os.O_RDWR, dir_fd=directory)
                except FileNotFoundError:
                    continue
                locks.callback(os.close, descriptor)
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise ValueError('Invalid monitoring lock')
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)

            # L04 validates retained schema, owner, receiver identity and
            # admission fields. A recovered stopped record can precede a new
            # session even when this HTTP process did not create it.
            retained = controller.status()
            if retained.get('state') != 'idle' and (
                retained.get('state') != 'stopped' or retained.get('outstanding') is not False
                or retained.get('owner') != principal.username
                or not _monitoring_id(retained.get('session_id'))
            ):
                raise ValueError('Monitoring requires host reconciliation')
        if not receiver_ready(controller):
            raise ValueError('Monitoring receiver is unavailable')
        return controller

    def _candidate_available(self, principal, receiver_ready):
        try:
            self._start_candidate(principal, receiver_ready)
        except (OSError, ValueError):
            return False
        return True

    def _remember_ready(self, session_id, owner, index, run_id, source, digest):
        if not _monitoring_id(session_id) or type(index) is not int or index <= 0:
            return
        key = session_id, owner
        with self.ready_lock:
            previous = self.ready_runs.get(key)
            if previous is None and len(self.ready_runs) >= 128:
                self.ready_runs.pop(next(iter(self.ready_runs)))
            if previous is None or index >= previous[0]:
                self.ready_runs[key] = index, run_id, source, digest

    def observe_run_status(self, job, *, principal):
        """Remember L04's ready response before its controller advances the window."""
        run_id, owner = job.get('run_id'), job.get('owner')
        if (self.factory is None or job.get('status') != 'ready'
                or owner != principal.username or job.get('ai_mode') != 'mock'
                or not _monitoring_id(run_id)):
            return
        try:
            retained = private_json(self.directory / MONITORING_METADATA)
        except (OSError, ValueError):
            return
        source, digest = retained.get('source_id'), retained.get('manifest_sha256')
        provenance = job.get('source_provenance')
        if (retained.get('schema_version') == MONITORING_SCHEMA
                and retained.get('owner') == owner and retained.get('run_id') == run_id
                and retained.get('submission') == 'confirmed'
                and _monitoring_id(source) and _monitoring_id(digest, MONITORING_DIGEST)
                and job.get('capture') == 'capture:' + source
                and isinstance(provenance, dict) and provenance.get('manifest_sha256') == digest):
            self._remember_ready(retained.get('session_id'), owner, retained.get('window_index'),
                                 run_id, source, digest)

    def _session(self, entry, snapshot, principal):
        if entry is None or not principal.owns(entry['owner']):
            return None
        if snapshot is None:
            snapshot = dict(state='interrupted', failure='interrupted')
        state = snapshot['state']
        capture_start = _monitoring_time(snapshot.get('observed_ready_at'))
        capture_end = _monitoring_time(snapshot.get('capture_ended_at'))
        source_id, run_id = snapshot.get('source_id'), snapshot.get('run_id')
        source_id = source_id if _monitoring_id(source_id) else None
        run_id = run_id if _monitoring_id(run_id) else None
        index = snapshot.get('window_index', 0)
        finished = snapshot.get('manifest_sha256') is not None
        digest = snapshot.get('manifest_sha256')
        observed = (self.run_state(run_id, entry['owner'], source_id, digest)
                    if run_id and source_id and _monitoring_id(digest, MONITORING_DIGEST) else None)
        unmatched_run = run_id is not None and observed is None
        if unmatched_run:
            run_id = None
        uncertain = snapshot.get('submission') == 'uncertain'
        if uncertain or unmatched_run:
            run_id = None
            analysis = 'interrupted'
        elif observed in ('running', 'ready', 'failed', 'interrupted'):
            analysis = observed
        else:
            analysis = ('queued' if finished and snapshot.get('outstanding') is True
                        and state == 'pending' and snapshot.get('submission') is None else 'not_submitted')
        if analysis == 'ready' and run_id:
            self._remember_ready(entry['session_id'], entry['owner'], index, run_id, source_id, digest)
        with self.ready_lock:
            remembered = self.ready_runs.get((entry['session_id'], entry['owner']))
        latest = None
        if remembered is not None:
            _, previous_run, previous_source, previous_digest = remembered
            if self.run_state(previous_run, entry['owner'], previous_source, previous_digest) == 'ready':
                latest = previous_run
        current = None
        if state in ('starting', 'capturing') or state == 'stopping' and not finished:
            current = dict(index=max(1, index), state=state, started_at=capture_start,
                           packet_count=None)
        recent = []
        if index and (finished or state in MONITORING_TERMINAL):
            capture_state = ('complete' if finished else 'partial'
                             if state == 'stopped' and source_id else 'failed')
            recent.append(dict(index=index, source_id=source_id, run_id=run_id,
                               capture_state=capture_state, started_at=capture_start,
                               ended_at=capture_end, end_reason=MONITORING_REASON.get(
                                   snapshot.get('gap_reason')), packet_count=None,
                               analysis_status=analysis))
        gap = snapshot.get('last_gap')
        last_gap = None
        if snapshot.get('gap_started_at') is not None:
            last_gap = dict(seconds=None, reason=MONITORING_REASON.get(snapshot.get('gap_reason')))
        elif isinstance(gap, dict):
            seconds = gap.get('seconds')
            last_gap = dict(seconds=int(seconds) if type(seconds) in (int, float)
                            and 0 <= seconds < 2**63 else None,
                            reason=MONITORING_REASON.get(gap.get('reason')))
        phase = {'capturing': 'running', 'pending': 'paused', 'submitting': 'paused',
                 'analyzing': 'paused'}.get(state, state)
        return dict(session_id=entry['session_id'], interface_id=entry['interface_id'],
                    state=phase, state_reason=MONITORING_REASON.get(snapshot.get('gap_reason')),
                    can_stop=principal.role in ('analyst', 'admin') and state in MONITORING_ACTIVE,
                    window_seconds=120, started_at=entry['started_at'],
                    elapsed_seconds=int((entry.get('ended_clock') or time.monotonic()) - entry['clock']),
                    current_window=current, completed_window_count=max(0, index - 1 + int(finished)),
                    recent_windows=recent, queue_depth=int(analysis == 'queued'), queue_capacity=1,
                    latest_completed_run_id=latest, last_gap=last_gap,
                    collection_loss='unknown', error=(
                        dict(code='submission_unconfirmed', message='Analysis submission is unconfirmed.')
                        if uncertain else
                        dict(code='evidence_unverified', message='Analysis evidence is unavailable.')
                        if unmatched_run else
                        dict(code='capture_failed', message='Monitoring stopped; inspect local evidence.')
                        if snapshot.get('failure') else None))

    def _envelope(self, principal, entry, snapshot, receiver_ready):
        reason = self._unavailable()
        current_snapshot = snapshot if entry is self.current else self._snapshot(self.current)
        can_start = (not reason and principal.role in ('analyst', 'admin')
                     and not self._blocked(self.current, current_snapshot)
                     and len(self.by_request) < 128
                     and self._candidate_available(principal, receiver_ready))
        return dict(schema_version='monitoring-status-v1',
                    capability='unavailable' if reason else 'available',
                    unavailable_reason=reason, can_start=can_start,
                    session=self._session(entry, snapshot, principal))

    def status(self, *, principal, receiver_ready):
        with self.lock:
            visible = next((entry for entry in reversed(self.by_request.values())
                            if principal.owns(entry['owner'])), None)
            return self._envelope(principal, visible, self._snapshot(visible), receiver_ready)

    def start(self, interface_id, request_id, *, principal, receiver_ready):
        principal.require_write()
        if not _monitoring_id(interface_id, MONITORING_ID) or not _monitoring_id(request_id, MONITORING_ID):
            raise MonitoringRequest(400, 'invalid_request', 'Invalid monitoring interface or request ID.')
        with self.lock:
            key = principal.username, request_id
            existing = self.by_request.get(key)
            if existing is not None:
                if existing['interface_id'] != interface_id:
                    raise MonitoringRequest(409, 'request_id_conflict', 'Request ID already used.')
                return 200, self._envelope(principal, existing, self._snapshot(existing), receiver_ready)
            if self._unavailable():
                raise MonitoringRequest(503, 'monitoring_unavailable', 'Monitoring is unavailable.')
            if interface_id not in self.interfaces:
                raise MonitoringRequest(403, 'forbidden', 'Interface is not authorized.')
            prior = self._snapshot(self.current)
            if self._blocked(self.current, prior):
                raise MonitoringRequest(409, 'session_conflict', 'Monitoring workspace is busy.')
            if len(self.by_request) >= 128:
                raise MonitoringRequest(503, 'workspace_busy', 'Monitoring request capacity reached.')
            try:
                controller = self._start_candidate(principal, receiver_ready)
                snapshot = controller.start(interface=self.interfaces[interface_id])
                identity = snapshot.get('session_id')
                if not _monitoring_id(identity) or snapshot.get('owner') != principal.username:
                    controller.close()
                    raise ValueError('Monitoring session identity mismatch')
            except (OSError, ValueError):
                raise MonitoringRequest(503, 'monitoring_unavailable',
                                        'Monitoring could not start; inspect local evidence.') from None
            if self.current is not None and self.current['controller'] is not None:
                self.current['controller'].close()
                self.current['controller'] = None
            entry = dict(controller=controller, owner=principal.username, interface_id=interface_id,
                         session_id=identity, started_at=_monitoring_time(snapshot.get('created_at')),
                         snapshot=snapshot, clock=time.monotonic(), ended_clock=None)
            self.current = self.by_request[key] = entry
            return 202, self._envelope(principal, entry, snapshot, receiver_ready)

    def stop(self, session_id, *, principal, receiver_ready):
        principal.require_write()
        with self.lock:
            entry = next((row for row in self.by_request.values()
                          if row['session_id'] == session_id and principal.owns(row['owner'])), None)
            if entry is None:
                raise MonitoringRequest(404, 'not_found', 'Monitoring session not found.')
            snapshot = self._snapshot(entry)
            if entry['controller'] is not None and (snapshot is None or snapshot['state'] in MONITORING_ACTIVE):
                if snapshot is None or snapshot['state'] != 'stopping':
                    entry['controller'].stop()
                    snapshot = self._snapshot(entry)
                return 202, self._envelope(principal, entry, snapshot, receiver_ready)
            return 200, self._envelope(principal, entry, snapshot, receiver_ready)

    def close(self):
        with self.lock:
            self.closed = True
            if self.current is not None and self.current['controller'] is not None:
                self.current['controller'].close()


class DemoService:
    def __init__(self, directory, *, storage_limits=None, monitoring_interfaces=None,
                 monitoring_factory=None):
        self.directory = private_directory(directory).resolve()
        self.lock = threading.RLock()
        self.monitoring = MonitoringAccess(self.directory, monitoring_interfaces, monitoring_factory,
                                           self._monitoring_run_state)
        # Own the workspace before inspecting or changing recovery metadata.
        self._writer = WorkspaceLock(self.directory)
        self._closed = False
        self.active = None
        self._reservations = {}
        self._verified_reviews = {}
        try:
            self._recover()
            self.budget = WorkspaceBudget(self.directory, storage_limits)
            self.budget.reset('server')
            self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='offline-soc')
        except BaseException as exc:
            event('workspace_startup_refused', status='failed', error_type=type(exc).__name__)
            self._writer.close()
            raise

    def close(self):
        if self._closed:
            return
        self.monitoring.close()
        self.executor.shutdown(wait=True)
        with self.lock:
            self._closed = True
            self._writer.close()

    def _monitoring_run_state(self, run_id, owner, source_id, manifest_sha256):
        try:
            with self.lock:
                run = self._read(run_id)
        except (KeyError, OSError, ValueError):
            return None
        provenance = run.get('source_provenance')
        if (run.get('run_id') == run_id and run.get('owner') == owner and run.get('ai_mode') == 'mock'
                and run.get('capture') == 'capture:' + source_id and isinstance(provenance, dict)
                and provenance.get('manifest_sha256') == manifest_sha256):
            return run.get('status')
        return None

    def _ensure_writer(self):
        if self._closed:
            raise Conflict('Workspace writer is closed')

    def _recover(self):
        """Validate committed runs first; never promote partial output to ready.

        Corruption/orphan run directories stop startup with all bytes retained.
        Interrupted jobs keep evidence and become explicitly interrupted. Unfinished
        capture directories remain unavailable in the catalog; a live acquisition
        uses its own lock and is never rewritten by server recovery.
        """
        jobs = []
        for directory in sorted(self.directory.iterdir()):
            if re.fullmatch(r'[0-9a-f]{32}', directory.name) is None:
                continue
            try:
                if directory.is_symlink() or not directory.is_dir():
                    raise ValueError('Run must be a directory')
                job = self._read(directory.name)
                if job['status'] == 'ready':
                    _, repo, incidents, _ = self._context(job['run_id'])
                    for incident in incidents:
                        identity = incident['incident_id']
                        for load in (repo.load_observables, repo.load_timeline, repo.load_analysis,
                                     repo.load_ai_analysis, repo.load_attack_mappings):
                            load(identity)
                        for review in repo.load_reviews(identity):
                            repo.load_response_recommendations(identity, review['review_id'])
                        report = self._project(job, identity)
                        if report['report_id'] is not None:
                            repo.load_report(identity, report['report_id'])
                            exports = directory / 'reports'
                            if len(incidents) > 1:
                                exports /= identity.split(':')[1]
                            reviews = repo.load_reviews(identity)
                            if not reviews or not self._same_report_audit(directory, report['audit'],
                                    audit_chain(directory, identity, report['report_id'],
                                                reviews[-1]['review_id'], report_directory=exports)):
                                raise ValueError('Saved report audit/exports are inconsistent')
                jobs.append(job)
            except Exception as exc:
                raise ValueError(f'Workspace recovery refused run {directory.name}: incomplete or corrupt records; '
                                 'all artifacts preserved for inspection') from exc
        for job in jobs:
            if job['status'] == 'running' and not job['capture'].startswith('auth:'):
                job.update(status='interrupted', error='Server stopped before completion. Start a new analysis; artifacts were preserved.')
                self._write(job)
                event('run_recovered_interrupted', status='interrupted', run_id=job['run_id'])

    @staticmethod
    def _same_report_audit(directory, recorded, current):
        """Permit workspace-prefix relocation only; all audit content still matches.

        Saved paths remain immutable historical references. The current audit
        reads and validates actual run-local exports, never those old paths.
        """
        try:
            paths = recorded['report_paths']
            if set(paths) != set(current['report_paths']):
                return False
            prefixes = set()
            for kind, value in current['report_paths'].items():
                relative = Path(value).relative_to(directory.parent)
                saved = Path(paths[kind])
                if not saved.is_absolute() or '..' in saved.parts or saved.parts[-len(relative.parts):] != relative.parts:
                    return False
                prefixes.add(saved.parents[len(relative.parts)-1])
            normalized = dict(recorded, report_paths=current['report_paths'])
            return len(prefixes) == 1 and normalized == current
        except (KeyError, ValueError, TypeError):
            return False

    def _path(self, run_id):
        if not isinstance(run_id, str) or re.fullmatch(r'[0-9a-f]{32}', run_id) is None:
            raise KeyError('Unknown analysis')
        return self.directory / run_id

    def _read(self, run_id):
        try:
            job = json.loads((self._path(run_id) / 'job.json').read_bytes())
        except FileNotFoundError as exc:
            raise KeyError('Unknown analysis') from exc
        if not isinstance(job, dict) or job['schema_version'] != SCHEMA or job['run_id'] != run_id:
            raise ValueError('Invalid workspace metadata')
        if (job['status'] not in ('running', 'ready', 'failed', 'interrupted')
                or job['ai_mode'] not in ('mock', 'unavailable')
                or not isinstance(job['capture'], str)
                or (job['capture'] != 'ftp-validation' and re.fullmatch(r'(?:capture|auth|upload):[0-9a-f]{32}', job['capture']) is None)
                or not isinstance(job['stages'], list) or job['stages'] != list(STAGES[:len(job['stages'])])
                or not isinstance(job['incident_ids'], list)
                or any(not isinstance(i, str) or re.fullmatch(r'incident:[0-9a-f]{64}', i) is None for i in job['incident_ids'])
                or len(set(job['incident_ids'])) != len(job['incident_ids'])
                or datetime.fromisoformat(job['created_at']).tzinfo is None
                or not isinstance(job.get('reports', {}), dict)
                or (job['report_id'] is not None and not isinstance(job['report_id'], str))
                or (job['audit'] is not None and not isinstance(job['audit'], dict))
                or (job['error'] is not None and not isinstance(job['error'], str))):
            raise ValueError('Invalid workspace metadata fields')
        for identity, record in job.get('reports', {}).items():
            if (identity not in job['incident_ids'] or not isinstance(record, dict)
                    or not isinstance(record.get('report_id'), str) or not isinstance(record.get('audit'), dict)):
                raise ValueError('Invalid workspace report metadata')
        if 'owner' in job:
            username(job['owner'])
        return job

    def _write(self, job):
        self._ensure_writer()
        root = self._path(job['run_id'])
        if (root / 'job.json').exists():
            IncidentRepository(root / 'incidents').require_writable()
        atomic_write(root / 'job.json',
                     (json.dumps(job, indent=2, allow_nan=False) + '\n').encode())

    def upload_pcap(self, stream, size, *, principal, finish_input):
        principal.require_write()
        if type(size) is not int or size <= 0:
            raise UploadRequest(400, 'empty_upload', 'The upload body is empty.')
        if size > MAX_BYTES:
            raise UploadRequest(413, 'upload_too_large', 'The upload exceeds the 16 MiB limit.')
        with self.lock:
            self._ensure_writer()
            try:
                uploads = private_directory(self.directory / 'uploads')
            except (OSError, ValueError) as exc:
                raise UploadRequest(500, 'storage_failed', 'Upload storage is unavailable.') from exc
            count = sum(re.fullmatch(r'[0-9a-f]{32}', entry.name) is not None for entry in uploads.iterdir())
            if count >= self.budget.limits['max_captures']:
                raise StorageLimit('Workspace upload limit reached; existing records were preserved')
            with self.budget.reserve(amount=size):
                directory = uploads / uuid.uuid4().hex
                directory.mkdir(mode=0o700)
                sync_directory(self.directory)
                sync_directory(uploads)
                partial = directory / 'capture.pcap.partial'
                try:
                    assign_source(directory, principal.username)
                    with partial.open('xb') as output:
                        try:
                            remaining = size
                            while remaining:
                                chunk = stream.read1(min(remaining, 65536))
                                if not chunk:
                                    raise UploadRequest(400, 'incomplete_upload',
                                                        'The request body ended before Content-Length.')
                                output.write(chunk)
                                remaining -= len(chunk)
                            finish_input()
                            received_at = now()
                        finally:
                            output.flush()
                            os.fchmod(output.fileno(), 0o400)
                            os.fsync(output.fileno())
                    try:
                        digest, metadata = _upload_metadata(partial)
                    except CaptureError as exc:
                        if str(exc) == 'Capture exceeds the configured packet limit':
                            raise UploadRequest(413, 'packet_limit_exceeded',
                                                'The upload exceeds the 100,000 packet limit.') from None
                        raise UploadRequest(422, 'invalid_pcap',
                                            'A complete supported classic PCAP is required.') from None
                    if not metadata['packet_count']:
                        raise UploadRequest(422, 'empty_capture', 'The PCAP contains no packet records.')
                    self.budget.check()
                    partial.rename(directory / 'capture.pcap')
                    sync_directory(directory)
                    manifest = _upload_manifest(directory, digest=digest, metadata=metadata,
                                                owner=principal.username, received_at=received_at)
                    atomic_write(directory / UPLOAD_MANIFEST,
                                 (json.dumps(manifest, sort_keys=True, allow_nan=False) + '\n').encode(),
                                 replace=False, mode=0o400)
                except Exception as exc:
                    code = exc.code if isinstance(exc, UploadRequest) else 'upload_failed'
                    atomic_write(directory / 'failure.json',
                                 (json.dumps(dict(schema_version=UPLOAD_SCHEMA, status='failed',
                                                  code=code)) + '\n').encode(),
                                 replace=False, mode=0o400)
                    raise
        return dict(capture_id='upload:' + directory.name, bytes=metadata['bytes'],
                    packet_count=metadata['packet_count'], sha256=digest)

    def _uploaded_source(self, directory):
        manifest_path = directory / UPLOAD_MANIFEST
        capture = directory / 'capture.pcap'
        try:
            for path in (directory.parent, directory):
                info = path.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ValueError('Unsafe uploaded capture directory')
            if (directory / 'failure.json').exists() or (directory / 'failure.json').is_symlink():
                raise ValueError('Upload did not complete')
            for path in (manifest_path, capture):
                info = path.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_nlink != 1 or info.st_mode & 0o277):
                    raise ValueError('Unsafe uploaded capture file')
            checksum = file_sha256(manifest_path)
            manifest = private_json(manifest_path)
            owner = username(source_owner(directory))
            received_at = manifest['received_at']
            digest, metadata = _upload_metadata(capture)
            expected = _upload_manifest(directory, digest=digest, metadata=metadata,
                                        owner=owner, received_at=received_at)
            if (not metadata['packet_count'] or datetime.fromisoformat(received_at).utcoffset() is None
                    or json.dumps(expected, sort_keys=True) != json.dumps(manifest, sort_keys=True)
                    or file_sha256(manifest_path) != checksum):
                raise ValueError('Upload evidence does not match the receipt')
        except (OSError, KeyError, ValueError, TypeError) as exc:
            raise ValueError('Uploaded capture is incomplete or unavailable') from exc
        return capture, dict(manifest=manifest, manifest_sha256=checksum)

    def catalog(self, *, principal=None):
        captures = [dict(id='ftp-validation', name='FTP authentication · validated capture',
                     description='A small, existing capture with reconstructable FTP sessions and authentication-rule evidence.',
                     available=FIXTURE.is_file(), bytes=FIXTURE.stat().st_size if FIXTURE.is_file() else None,
                     sha256=FIXTURE_SHA256)]
        roots = (
            ('captures', 'capture', 'Acquired',
             'A bounded acquired capture; supported FTP evidence is evaluated without ML inference.'),
            ('uploads', 'upload', 'Uploaded',
             'An uploaded PCAP validated for bounded offline investigation.'),
        )
        for location, prefix, label, description in roots:
            base = self.directory / location
            if base.is_symlink():
                continue
            for directory in sorted(base.glob('*')):
                if directory.is_symlink() or not directory.is_dir() or re.fullmatch(r'[0-9a-f]{32}', directory.name) is None:
                    continue
                try:
                    if prefix == 'upload':
                        owner = _upload_owner(directory)
                        if principal is not None and not principal.owns(owner):
                            continue
                    elif principal is not None and principal.role != 'admin' and not principal.owns(source_owner(directory)):
                        continue
                except (ValueError, OSError, KeyError, TypeError):
                    continue
                identity = prefix + ':' + directory.name
                entry = dict(id=identity, name=label + ' network capture · ' + directory.name[:8],
                             description=description, available=False, bytes=None, sha256=None,
                             source_id=directory.name)
                try:
                    _, provenance = self._source(identity, principal=principal)
                    manifest = provenance['manifest']
                    entry.update(available=True, bytes=manifest['bytes'], sha256=manifest['sha256'],
                                 capture_id=manifest['capture_id'], provenance=provenance)
                except (ValueError, OSError, KeyError, TypeError) as exc:
                    # Failed/incomplete intake is visible to the owner but never admitted.
                    entry['error'] = ('Upload did not complete or its evidence is unavailable'
                                      if prefix == 'upload' else f'{type(exc).__name__}: {exc}')
                captures.append(entry)
        return captures

    def _source(self, capture_id, *, principal=None):
        if re.fullmatch(r'auth:[0-9a-f]{32}', capture_id):
            from ml.peelsight.web_auth_evidence import validate_source
            directory = self.directory / 'auth-captures' / capture_id.split(':')[1]
            if principal is not None and not principal.owns(source_owner(directory)):
                raise KeyError('Unknown authentication source')
            manifest = validate_source(directory)
            return directory / 'authentication.jsonl', dict(
                manifest=manifest, manifest_sha256=file_sha256(directory / 'manifest.json'))
        if capture_id == 'ftp-validation':
            if not FIXTURE.is_file() or file_sha256(FIXTURE) != FIXTURE_SHA256:
                raise ValueError('The available capture is missing or its digest has changed')
            return FIXTURE, None
        if re.fullmatch(r'upload:[0-9a-f]{32}', capture_id):
            directory = self.directory / 'uploads' / capture_id.split(':')[1]
            if directory.is_symlink() or directory.parent.is_symlink():
                raise KeyError('Unknown upload')
            owner = _upload_owner(directory)
            if principal is not None and not principal.owns(owner):
                raise KeyError('Unknown upload')
            return self._uploaded_source(directory)
        if not isinstance(capture_id, str) or re.fullmatch(r'capture:[0-9a-f]{32}', capture_id) is None:
            raise ValueError('Choose a supported capture and AI presentation mode')
        from ml.peelsight.capture import validate_source
        directory = self.directory / 'captures' / capture_id.split(':')[1]
        if directory.is_symlink() or directory.parent.is_symlink():
            raise KeyError('Unknown capture')
        if principal is not None and not principal.owns(source_owner(directory)):
            raise KeyError('Unknown capture')
        # Hash before and after validation so a manifest edit cannot race its binding.
        path = directory / 'manifest.json'
        try:
            checksum = file_sha256(path)
            manifest = validate_source(directory)
        except OSError as exc:
            raise ValueError('Acquired capture is incomplete or unavailable') from exc
        if file_sha256(path) != checksum:
            raise ValueError('Acquisition manifest changed during validation')
        if manifest['source_id'] != directory.name:
            raise ValueError('Acquisition source identity mismatch')
        return directory / 'capture.pcap', dict(manifest=manifest, manifest_sha256=checksum)

    def list_runs(self, *, principal=None):
        with self.lock:
            jobs = [self._read(p.parent.name) for p in self.directory.glob('*/job.json')]
            if principal is not None:
                jobs = [job for job in jobs if principal.owns(job.get('owner'))]
            return sorted(jobs, key=lambda j: (j['created_at'], j['run_id']), reverse=True)

    def _authorize_run(self, run_id, principal, *, write=False):
        job = self._read(run_id)
        if principal is not None:
            if not principal.owns(job.get('owner')):
                raise KeyError('Unknown analysis')
            if write:
                principal.require_write()
        if write:
            if job['capture'].startswith('auth:'):
                raise PermissionError('Historical Platform Authentication Audit is read-only')
            IncidentRepository(self._path(run_id) / 'incidents').require_writable()
        return job

    def status(self, run_id, *, principal=None):
        with self.lock:
            return self._authorize_run(run_id, principal)

    def start(self, capture_id='ftp-validation', ai_mode='mock', *, principal=None):
        if principal is not None:
            principal.require_write()
        if isinstance(capture_id, str) and capture_id.startswith('auth:'):
            raise ValueError('Platform authentication records cannot start NIDS analysis')
        if ai_mode not in ('mock', 'unavailable'):
            raise ValueError('Choose a supported capture and AI presentation mode')
        _, provenance = self._source(capture_id, principal=principal)
        with self.lock:
            self._ensure_writer()
            if self.active is not None:
                raise Conflict('An analysis is already running')
            reservation = self.budget.reserve(resource='runs')
            try:
                identity = uuid.uuid4().hex
                self._path(identity).mkdir(exist_ok=False, mode=0o700)
                sync_directory(self.directory)
                job = dict(schema_version=SCHEMA, run_id=identity, created_at=now(), status='running',
                           capture=capture_id, ai_mode=ai_mode, stages=[], incident_ids=[],
                           report_id=None, audit=None, error=None)
                if provenance is not None:
                    job['source_provenance'] = provenance
                if principal is not None:
                    job['owner'] = principal.username
                job['reports'] = {}
                self._write(job)
                self.active = identity
                self._reservations[identity] = reservation
                self.executor.submit(self._process, identity)
                return job
            except BaseException:
                self._reservations.pop(locals().get('identity'), None)
                self.active = None
                reservation.close()
                raise

    def _completed(self, run_id, stage):
        with self.lock:
            self.budget.check()
            job = self._read(run_id)
            job['stages'].append(stage)
            self._write(job)

    def _process(self, run_id):
        try:
            self._process_network(run_id)
        finally:
            with self.lock:
                try:
                    reservation = self._reservations.pop(run_id, None)
                    if reservation is not None:
                        reservation.close()
                finally:
                    if self.active == run_id:
                        self.active = None

    def _process_network(self, run_id):
        root = self._path(run_id)
        started = self._authorize_run(run_id, None, write=True)
        try:
            source, provenance = self._source(started['capture'])
            if provenance != started.get('source_provenance'):
                raise ValueError('Acquisition source changed after analysis was requested')
            if provenance is not None:
                receipt = root / 'source-manifest.json'
                atomic_write(receipt, (source.parent / _capture_manifest_file(provenance)).read_bytes(), replace=False, mode=0o444)
                if file_sha256(receipt) != provenance['manifest_sha256']:
                    raise ValueError('Acquisition manifest changed while retaining provenance')
            evidence_run(source, root / 'evidence')
            _, verified = self._source(started['capture'])
            if verified != provenance:
                raise ValueError('Acquisition source changed during evidence processing')
            self._completed(run_id, 'capture')
            repo = IncidentRepository.create(root / 'evidence', root / 'incidents')
            incidents = repo.list_incidents()
            self._completed(run_id, 'incidents')
            for stage, action in (
                ('observables', repo.save_observables), ('timeline', repo.save_timeline),
                ('analysis', repo.save_analysis),
            ):
                for incident in incidents:
                    action(incident['incident_id'])
                self._completed(run_id, stage)
            mode = self.status(run_id)['ai_mode']
            for incident in incidents:
                repo.save_ai_analysis(incident['incident_id'], MockProvider() if mode == 'mock' else None,
                    provider_name='offline-mock' if mode == 'mock' else 'unconfigured',
                    model_name='deterministic-fixture-v1' if mode == 'mock' else 'unspecified')
            self._completed(run_id, 'ai')
            for incident in incidents:
                repo.save_attack_mappings(incident['incident_id'])
            self._completed(run_id, 'attack')
            bundle = DirectoryStore(root / 'evidence').load()
            sync_directory(root / 'incidents')
            network = self._publish_network_review(run_id, bundle)
            _, verified = self._source(started['capture'])
            if verified != provenance:
                raise ValueError('Acquisition source changed during analysis')
            with self.lock:
                self.budget.check()
                job = self._read(run_id)
                job.update(status='ready', incident_ids=[i['incident_id'] for i in incidents],
                           capture_summary=bundle['summary'], ml=bundle['ml'], network_review=network)
                self._write(job)
                event('intake_complete', status='ready', run_id=run_id, count=len(incidents))
        except Exception as exc:
            event('intake_failed', status='failed', run_id=run_id, error_type=type(exc).__name__)
            # Persist failure, never a completion marker for partial artifacts.
            with self.lock:
                job = self._read(run_id)
                job.update(status='failed', error=f'{type(exc).__name__}: {exc}')
                self._write(job)

    def _publish_network_review(self, run_id, bundle):
        """Run the experimental packet rules once and keep their review beside the run.

        This is additive. A capture these rules cannot read still completes its
        supported analysis, and the recorded outcome keeps a missing review from
        ever being shown as a clean result.
        """
        try:
            review = network_review.publish(self.directory, run_id, bundle=bundle, config=NETWORK_RULES,
                                            writer=self._writer)
            key = (digest(bundle), digest(NETWORK_RULES), network_review.fingerprint(self.directory, run_id))
        except Exception as exc:
            event('network_review_unavailable', status='failed', run_id=run_id, error_type=type(exc).__name__)
            return dict(status='unavailable')
        with self.lock:
            self._remember_review(run_id, key, review)
        return dict(status='published', configuration=copy.deepcopy(NETWORK_RULES))

    def _remember_review(self, run_id, key, review):
        """Keep the last few verified reviews. Publishing verifies exactly as loading does."""
        self._verified_reviews.pop(run_id, None)
        self._verified_reviews[run_id] = key, review
        while len(self._verified_reviews) > 8:
            del self._verified_reviews[next(iter(self._verified_reviews))]

    def _network_review(self, job, bundle):
        """Show the stored review only after it was replayed from the retained capture.

        A replay reads every packet again, which takes seconds on a large capture.
        The replay is deterministic, so a review this process already verified is
        shown again only while the evidence, the settings and the stored bytes are
        all unchanged. Any difference, and every restart, replays it.
        """
        recorded = job.get('network_review')
        if recorded is None:
            return None  # This run finished before the packet rules were connected.
        if not isinstance(recorded, dict) or recorded.get('status') != 'published':
            return dict(status='unavailable')
        run_id = job['run_id']
        try:
            settings = recorded['configuration']
            key = (digest(bundle), digest(settings), network_review.fingerprint(self.directory, run_id))
            if self._verified_reviews.get(run_id, (None, None))[0] != key:
                self._verified_reviews.pop(run_id, None)
                review = network_review.load(self.directory, run_id, bundle=bundle, config=settings,
                                             writer=self._writer)
                if network_review.fingerprint(self.directory, run_id) != key[2]:
                    raise ValueError('Stored network review changed while it was verified')
                self._remember_review(run_id, key, review)
            return dict(status='verified', review=copy.deepcopy(self._verified_reviews[run_id][1]))
        except (ValueError, OSError, KeyError, TypeError) as exc:
            self._verified_reviews.pop(run_id, None)
            event('network_review_unverified', status='failed', run_id=run_id, error_type=type(exc).__name__)
            return dict(status='unverified')

    def _context(self, run_id, incident_id=None):
        job = self._read(run_id)
        if job['status'] != 'ready':
            raise Conflict('Analysis is not complete')
        repo = IncidentRepository(self._path(run_id) / 'incidents')
        incidents = repo.list_incidents()
        bundle = DirectoryStore(self._path(run_id) / 'evidence').load()
        self._verify_receipt(job, bundle)
        if (job['stages'] != list(STAGES) or job['incident_ids'] != [i['incident_id'] for i in incidents]
                or job.get('ml') != bundle['ml'] or job.get('capture_summary') != bundle['summary']):
            raise ValueError('Run completion metadata does not match verified evidence/incident stages')
        if incident_id is not None and incident_id not in {i['incident_id'] for i in incidents}:
            raise KeyError('Unknown incident for this analysis')
        selected = incident_id if incident_id is not None else (incidents[0]['incident_id'] if incidents else None)
        return job, repo, incidents, selected

    def _verify_receipt(self, job, bundle):
        """Bind navigation provenance to retained receipt and verified raw evidence.

        Completed analysis remains usable if the original acquired source is no
        longer present: its byte-identical receipt and raw PCAP copy are retained.
        These are local integrity checks, not protection from rewriting all files.
        """
        if job['capture'].startswith('auth:') != (bundle.get('source_kind') == 'web_auth'):
            raise ValueError('Run source kind does not match retained evidence')
        provenance = job.get('source_provenance')
        if job['capture'] == 'ftp-validation':
            if provenance is not None or bundle['capture']['sha256'] != FIXTURE_SHA256:
                raise ValueError('Fixture evidence/provenance mismatch')
            return
        if not isinstance(job['capture'], str) or re.fullmatch(r'(?:capture|auth|upload):[0-9a-f]{32}', job['capture']) is None:
            raise ValueError('Invalid acquired source reference')
        if not isinstance(provenance, dict):
            raise ValueError('Acquired evidence requires retained source provenance')
        manifest = provenance['manifest']
        receipt = self._path(job['run_id']) / 'source-manifest.json'
        if (job['capture'].startswith('upload:') != (manifest.get('schema_version') == UPLOAD_SCHEMA)
                or file_sha256(receipt) != provenance['manifest_sha256']
                or json.loads(receipt.read_bytes()) != manifest
                or manifest['source_id'] != job['capture'].split(':')[1]
                or manifest['status'] != 'complete'
                or manifest['capture_id'] != bundle['capture']['capture_id']
                or manifest['sha256'] != bundle['capture']['sha256']
                or manifest['bytes'] != bundle['capture']['size_bytes']):
            raise ValueError('Acquisition receipt/evidence provenance mismatch')

    @staticmethod
    def _project(job, incident_id):
        result = copy.deepcopy(job)
        if 'reports' in result:
            report = result['reports'].get(incident_id, {})
            result.update(report_id=report.get('report_id'), audit=report.get('audit'))
        return result

    @staticmethod
    def _require_incident(incident_id):
        if incident_id is None:
            raise Conflict('No rule-seeded incident is available; retained observations are not a benign classification')

    def view(self, run_id, incident_id=None, *, principal=None):
        with self.lock:
            self._authorize_run(run_id, principal)
            job, repo, incidents, incident_id = self._context(run_id, incident_id)
            bundle = DirectoryStore(self._path(run_id) / 'evidence').load()
            response = dict(job=self._project(job, incident_id), incidents=incidents,
                            selected_incident_id=incident_id, capture_evidence=bundle,
                            source_provenance=copy.deepcopy(job.get('source_provenance')),
                            investigation=None, presentation=None, review_target=None, latest_review_id=None)
            if job['capture'].startswith('auth:'):
                response['label'] = 'Historical Platform Authentication Audit'
                if incident_id is not None:
                    response['investigation'] = Investigator(repo).investigate(incident_id)
                    response['reviews'] = repo.load_reviews(incident_id)
                    response['responses'] = [
                        repo.load_response_recommendations(incident_id, review['review_id'])
                        for review in response['reviews']
                    ]
                    response['sidecars'] = {
                        name: getattr(repo, 'load_' + name)(incident_id)
                        for name in ('observables', 'timeline', 'analysis', 'ai_analysis', 'attack_mappings')
                    }
                return public_run(response)
            response['network_review'] = self._network_review(job, bundle)
            if incident_id is None:
                return public_run(response)
            investigation = Investigator(repo).investigate(incident_id)
            report = IncidentReporter(repo).generate(incident_id)
            mappings = report['sections']['attack_mappings']['data']['mappings']
            mapping_id = mappings[0]['mapping_id'] if mappings else None
            response.update(investigation=investigation, presentation=report,
                            review_target=repo.review_target(incident_id, mapping_id),
                            latest_review_id=report['sections']['analyst_reviews']['data']['latest_review_id'])
            return public_run(response)

    def review(self, run_id, *, decision, reviewer, rationale, expected_target_sha256,
               mapping_id, expected_latest_review_id, incident_id=None, principal=None):
        with self.lock:
            self._ensure_writer()
            self._authorize_run(run_id, principal, write=True)
            if principal is not None and reviewer != principal.username:
                raise PermissionError('Reviewer must match the authenticated account')
            job, repo, _, incident_id = self._context(run_id, incident_id)
            self._require_incident(incident_id)
            history = repo.load_reviews(incident_id)
            if expected_latest_review_id != (history[-1]['review_id'] if history else None):
                raise Conflict('Review history changed; refresh before submitting')
            # The existing workflow validates identity, decision, text and target.
            with self.budget.reserve(amount=16 * 1024**2):
                return self._review_commit(job, repo, incident_id, decision=decision,
                    reviewer=reviewer, rationale=rationale, expected_target_sha256=expected_target_sha256,
                    mapping_id=mapping_id)

    def _review_commit(self, job, repo, incident_id, **decision):
        review = repo.submit_review(incident_id, **decision)
        # Invalidate navigation to prior reports immediately after a new review.
        # Old immutable report records/evidence stay untouched.
        # Reporter inventories the complete repository. Any review therefore
        # invalidates every saved report navigation entry, including other incidents.
        job.update(report_id=None, audit=None, reports={})
        self._write(job)
        repo.save_response_recommendations(incident_id, review['review_id'])
        sync_directory(self._path(job['run_id']) / 'incidents')
        self.budget.check()
        return review

    def report(self, run_id, *, incident_id=None, principal=None):
        with self.lock:
            self._ensure_writer()
            self._authorize_run(run_id, principal, write=True)
            job, repo, incidents, incident_id = self._context(run_id, incident_id)
            self._require_incident(incident_id)
            reviews = repo.load_reviews(incident_id)
            if not reviews:
                raise Conflict('Record an analyst review before generating the final report')
            selected = self._project(job, incident_id)
            if selected['report_id'] is not None:
                # Repeated clicks do not create another snapshot.
                repo.load_report(incident_id, selected['report_id'])
                return selected
            with self.budget.reserve(amount=32 * 1024**2):
                return self._report_commit(job, repo, incidents, incident_id, reviews)

    def _report_commit(self, job, repo, incidents, incident_id, reviews):
        run_id = job['run_id']
        model = repo.save_report(incident_id)
        sync_directory(self._path(run_id) / 'incidents')
        exports = self._path(run_id) / 'reports'
        if len(incidents) > 1:
            exports /= incident_id.split(':')[1]
        exports.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(exports / 'incident-report.json', (json.dumps(model, indent=2, allow_nan=False) + '\n').encode())
        atomic_write(exports / 'incident-report.md', IncidentReporter(repo).markdown(model).encode())
        audit = audit_chain(self._path(run_id), incident_id, model['report_id'], reviews[-1]['review_id'],
                            report_directory=exports)
        job.setdefault('reports', {})[incident_id] = dict(report_id=model['report_id'], audit=audit)
        # Preserve the legacy fields as the default (first) incident projection.
        job.update(report_id=job['reports'].get(incidents[0]['incident_id'], {}).get('report_id'),
                   audit=job['reports'].get(incidents[0]['incident_id'], {}).get('audit'))
        self._write(job)
        self.budget.check()
        return self._project(job, incident_id)

    def export(self, run_id, format, *, incident_id=None, principal=None):
        if format not in ('json', 'markdown'):
            raise ValueError('Supported report formats: json, markdown')
        with self.lock:
            self._authorize_run(run_id, principal)
            job, repo, _, incident_id = self._context(run_id, incident_id)
            self._require_incident(incident_id)
            selected = self._project(job, incident_id)
            if selected['report_id'] is None:
                raise Conflict('Generate the current incident report first')
            model = repo.load_report(incident_id, selected['report_id'])
            if not job['capture'].startswith('auth:'):
                return _network_download(repo, model, format)
            return (json.dumps(model, indent=2, allow_nan=False) + '\n' if format == 'json'
                    else IncidentReporter(repo).markdown(model))
