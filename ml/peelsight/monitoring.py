"""Local 120-second acquisition controller with one serial analysis slot."""

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import re
from threading import Event, RLock, Thread
import time
from uuid import uuid4

from ml.pipeline.persistence import WorkspaceLock, private_directory
from ml.pipeline.store import file_sha256

from .access import credentials_header, private_json, save_json, username
from .capture import CaptureCancelled, CaptureError, run_capture, validate_request
from .capture_intake import (
    _base_url, _credentials, monitoring_bootstrap, monitoring_run_status, submit_source,
)

WINDOW_SECONDS = 120
SCHEMA = 'peelsight-monitoring-local-v1'
LOCK = '.peelsight-monitoring.lock'
METADATA = '.peelsight-monitoring.json'
LIVE = {'starting', 'capturing', 'pending', 'submitting', 'analyzing', 'stopping'}
TERMINAL = {'stopped', 'failed', 'interrupted'}
ANALYSIS_TERMINAL = ('ready', 'failed', 'interrupted')


class MonitoringError(ValueError):
    """The controller could not safely start or reconcile acquisition."""


def _identity(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{32}', value) is not None


def _digest(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


class MonitoringController:
    """Coordinate capture and analysis without changing the existing service.

    One captured window is outstanding at a time. A running analysis blocks
    the next acquisition, so the service never receives a monitoring backlog.
    The snapshot is local private state; HTTP and browser access belong to L05.
    """

    def __init__(self, workspace, *, server, credentials=None, capture=run_capture,
                 bootstrap=monitoring_bootstrap, submit=submit_source, run_status=monitoring_run_status,
                 monotonic=time.monotonic, utc_now=_utc_now, wait=None):
        self.workspace = private_directory(workspace).resolve()
        self.server = _base_url(server)
        self.credentials = deepcopy(_credentials(self.workspace, credentials))
        if self.credentials is None:
            raise MonitoringError('Monitoring requires local credentials')
        credentials_header(self.credentials)
        self.owner = username(self.credentials['username'])
        self._capture, self._bootstrap, self._submit, self._run_status = (
            capture, bootstrap, submit, run_status,
        )
        self._monotonic, self._utc_now = monotonic, utc_now
        self._guard, self._stop = RLock(), Event()
        self._wait = self._stop.wait if wait is None else wait
        self._path = self.workspace / METADATA
        self._thread = None
        self._closed = False
        self._gap_clock = None

    def _read(self):
        try:
            record = private_json(self._path)
        except FileNotFoundError:
            return None
        state = record.get('state')
        if (record.get('schema_version') != SCHEMA
                or not isinstance(state, str) or state not in LIVE | TERMINAL
                or record.get('owner') != self.owner or record.get('server') != self.server
                or not _identity(record.get('session_id'))
                or type(record.get('window_index')) is not int
                or type(record.get('completed_windows')) is not int
                or not 0 <= record['completed_windows'] <= record['window_index']
                or 'gap_started_at' not in record
                or (record['gap_started_at'] is not None
                    and not isinstance(record['gap_started_at'], str))):
            raise MonitoringError('Monitoring snapshot is invalid or belongs to another owner/server')
        self._validate_admission(record, state)
        return record

    @staticmethod
    def _validate_admission(record, state):
        keys = ('outstanding', 'source_id', 'manifest_sha256', 'run_id', 'submission', 'analysis_result')
        if any(key not in record for key in keys):
            raise MonitoringError('Monitoring snapshot has incomplete admission fields')
        outstanding, source, manifest, run, submission, outcome = (record[key] for key in keys)
        if (type(outstanding) is not bool or submission not in (None, 'uncertain', 'confirmed')
                or outcome not in (None, 'not_submitted', *ANALYSIS_TERMINAL)
                or (source is not None and (not _identity(source) or record['window_index'] == 0))
                or (manifest is not None and (not _digest(manifest) or source is None))
                or (run is not None and (not _identity(run) or manifest is None))):
            raise MonitoringError('Monitoring snapshot has invalid admission fields')
        if manifest is None:
            valid = not outstanding and run is None and submission is None and outcome is None
        elif submission is None:
            valid = run is None and outcome == (None if outstanding else 'not_submitted')
        elif submission == 'uncertain':
            valid = outstanding and run is None and outcome is None
        else:
            valid = run is not None and (outcome is None if outstanding else outcome in ANALYSIS_TERMINAL)
        phase_valid = {
            'starting': source is None,
            'capturing': source is not None and manifest is None,
            'pending': outstanding and submission is None,
            'submitting': submission == 'uncertain',
            'analyzing': submission == 'confirmed',
        }.get(state, True)
        if not valid or not phase_valid:
            raise MonitoringError('Monitoring snapshot has inconsistent admission state')

    def status(self):
        """Return the last published local state, including any open gap."""
        with self._guard:
            state = self._read()
            if state is None:
                return dict(state='idle', collection_loss='unknown')
            if self._thread is not None and self._thread.is_alive() and self._stop.is_set():
                if state['state'] in LIVE:
                    state['state'] = 'stopping'
            return state

    def _save(self, record, **changes):
        record.update(changes, updated_at=self._utc_now())
        save_json(self._path, record)

    def start(self, *, interface, bpf_filter='tcp port 21'):
        """Start one controller for this workspace and return its initial state."""
        validate_request(interface, bpf_filter)
        with self._guard:
            if self._closed:
                raise MonitoringError('Monitoring controller is closed')
            if self._thread is not None and self._thread.is_alive():
                raise MonitoringError('Monitoring is already running')
            lease = WorkspaceLock(self.workspace, LOCK)
            try:
                previous = self._read()
                if previous and (previous['state'] != 'stopped' or previous.get('outstanding')):
                    raise MonitoringError('Prior monitoring requires explicit recovery')
                self._stop.clear()
                self._bootstrap(self.workspace, self.server, credentials=self.credentials)
                # An inherited acquisition lock remains held by any surviving child.
                with WorkspaceLock(self.workspace, '.peelsight-capture.lock'):
                    pass
                now = self._utc_now()
                record = dict(schema_version=SCHEMA, session_id=uuid4().hex, owner=self.owner,
                              server=self.server, interface=interface, state='starting',
                              window_index=0, completed_windows=0, outstanding=False,
                              source_id=None, run_id=None, manifest_sha256=None,
                              submission=None, analysis_result=None,
                              collection_loss='unknown', kernel_drops=None,
                              gap_started_at=now, gap_reason='startup', last_gap=None,
                              total_gap_seconds=0.0, failure=None, created_at=now)
                self._save(record)
                initial = deepcopy(record)
                self._gap_clock = self._monotonic()
                self._thread = Thread(target=self._run, args=(lease, record, bpf_filter),
                                      name='peelsight-monitoring')
                self._thread.start()
            except BaseException:
                lease.close()
                raise
            return initial

    def stop(self):
        """Request acquisition stop. Existing service analysis is left intact."""
        self._stop.set()

    def wait_stopped(self, timeout=None):
        with self._guard:
            thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def close(self):
        with self._guard:
            self._closed = True
            self._stop.set()
        self.wait_stopped()

    def _ready(self, record, directory):
        if not _identity(directory.name):
            raise MonitoringError('Invalid acquisition source reference')
        now = self._utc_now()
        elapsed = max(0.0, self._monotonic() - self._gap_clock)
        self._save(record, state='capturing', source_id=directory.name, observed_ready_at=now,
                   last_gap=dict(started_at=record['gap_started_at'], ended_at=now,
                                 seconds=elapsed, reason=record['gap_reason'], estimate='observed_lower_bound'),
                   total_gap_seconds=record['total_gap_seconds'] + elapsed,
                   gap_started_at=None, gap_reason=None)

    def _gap(self, record, reason, **changes):
        if record['gap_started_at'] is None:
            self._gap_clock = self._monotonic()
            changes['gap_started_at'] = self._utc_now()
        self._save(record, gap_reason=reason, **changes)

    def _matches_source(self, job, record):
        provenance = job.get('source_provenance')
        return (job.get('owner') == self.owner and job.get('capture') == 'capture:' + record['source_id']
                and job.get('ai_mode') == 'mock'
                and isinstance(provenance, dict)
                and provenance.get('manifest_sha256') == record['manifest_sha256'])

    def _status_of_run(self, record):
        job = self._run_status(self.server, record['run_id'], credentials=self.credentials)
        if job.get('run_id') != record['run_id'] or not self._matches_source(job, record):
            raise MonitoringError('Existing run does not match monitoring evidence')
        state = job.get('status')
        if state not in ('running', 'ready', 'failed', 'interrupted'):
            raise MonitoringError('Existing run has an unknown status')
        return state

    def _admit(self, record):
        # Persist intent before the existing POST. Never repeat an uncertain POST.
        self._save(record, state='submitting', submission='uncertain')
        # Stop sets the shared event without waiting for the durable write.
        # This post-write decision is the start of an in-flight admission.
        if self._stop.is_set():
            self._save(record, state='pending', submission=None)
            return False
        receipt = self._submit(self.workspace, record['source_id'], server=self.server,
                               credentials=self.credentials)
        if not _identity(receipt.get('run_id')) or receipt.get('source_id') != record['source_id']:
            raise MonitoringError('Intake returned a different source or invalid run')
        self._save(record, state='analyzing', run_id=receipt['run_id'], submission='confirmed')
        return True

    def _window(self, record, bpf_filter):
        self._save(record, state='starting', window_index=record['window_index'] + 1,
                   source_id=None, manifest_sha256=None, run_id=None,
                   observed_ready_at=None, capture_ended_at=None, kernel_drops=None,
                   submission=None, analysis_result=None)
        directory, manifest = self._capture(
            self.workspace, interface=record['interface'], duration=WINDOW_SECONDS,
            bpf_filter=bpf_filter, owner=self.owner, cancel_requested=self._stop.is_set,
            ready_callback=lambda directory: self._ready(record, directory),
            stopped_callback=lambda: self._gap(record, 'capture_finalization'),
        )
        if not _identity(directory.name) or record['source_id'] != directory.name:
            raise MonitoringError('Completed capture does not match the ready source')
        expected_directory = self.workspace / 'captures' / directory.name
        if directory != expected_directory:
            raise MonitoringError('Capture source is outside the monitoring workspace')
        digest = file_sha256(directory / 'manifest.json')
        self._gap(record, 'analysis_backpressure', state='pending', outstanding=True,
                  manifest_sha256=digest, capture_ended_at=manifest['ended_at'],
                  kernel_drops=manifest['capture_statistics']['packets_dropped_by_kernel'])
        if self._stop.is_set():
            return
        if not self._admit(record):
            return
        while not self._stop.is_set():
            state = self._status_of_run(record)
            if state != 'running':
                ready = state == 'ready'
                self._save(record, outstanding=False, analysis_result=state,
                           completed_windows=record['completed_windows'] + int(ready))
                if not ready:
                    raise MonitoringError('Analysis did not complete successfully')
                return
            self._wait(1)

    def _run(self, lease, record, bpf_filter):
        try:
            while not self._stop.is_set():
                # Recheck authority before another acquisition; intake also
                # checks the receiving workspace and authenticates its POST.
                self._window(record, bpf_filter)
                if not self._stop.is_set():
                    self._bootstrap(self.workspace, self.server, credentials=self.credentials)
            self._gap(record, 'stopped', state='stopping')
            self._save(record, state='stopped')
        except CaptureCancelled as exc:
            self._gap(record, 'stopped', state='stopping',
                      source_id=exc.directory.name if exc.directory is not None else record['source_id'])
            self._save(record, state='stopped')
        except Exception as exc:
            source_id = (exc.directory.name if isinstance(exc, CaptureError) and exc.directory is not None
                         else record['source_id'])
            reason = 'capture_or_intake_failed'
            drops = exc.metadata.get('packets_dropped_by_kernel') if isinstance(exc, CaptureError) else None
            changes = {'kernel_drops': drops} if drops is not None else {}
            self._gap(record, reason, state='failed', failure=reason, source_id=source_id, **changes)
        finally:
            lease.close()

    def recover(self):
        """Explicitly reconcile local interruption, without replaying a POST.

        A source with uncertain admission or still-running analysis remains
        blocked. A surviving capture child's lock blocks any recovery attempt.
        """
        with self._guard, WorkspaceLock(self.workspace, LOCK):
            record = self._read()
            if record is None:
                return self.status()
            with WorkspaceLock(self.workspace, '.peelsight-capture.lock'):
                pass
            if record['state'] in LIVE:
                self._save(record, state='interrupted', gap_reason='interrupted',
                           gap_started_at=record['gap_started_at'] or self._utc_now(),
                           failure='interrupted')
            if record['outstanding']:
                if record['run_id'] is None and record.get('submission') is None:
                    # Capture was retained before any admission was attempted.
                    self._save(record, outstanding=False, analysis_result='not_submitted')
                    self._save(record, state='stopped', gap_reason='recovered')
                    return deepcopy(record)
                bootstrap = self._bootstrap(self.workspace, self.server, credentials=self.credentials)
                if record['run_id'] is None:
                    candidates = [job for job in bootstrap.get('runs', [])
                                  if job.get('capture') == 'capture:' + record['source_id']]
                    if (len(candidates) != 1 or not _identity(candidates[0].get('run_id'))
                            or not self._matches_source(candidates[0], record)):
                        # Absent, conflicting or ambiguous evidence can neither
                        # clear the outstanding slot nor authorize retry.
                        return deepcopy(record)
                    self._save(record, run_id=candidates[0]['run_id'], submission='confirmed')
                state = self._status_of_run(record)
                if state == 'running':
                    return deepcopy(record)
                self._save(record, outstanding=False, analysis_result=state,
                           completed_windows=record['completed_windows'] + int(state == 'ready'))
            self._save(record, state='stopped', gap_reason='recovered')
            return deepcopy(record)
