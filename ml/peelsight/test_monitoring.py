"""Deterministic monitoring controller checks using no live acquisition."""

import hashlib
import json
from pathlib import Path
from threading import Event
import tempfile
import unittest
from unittest.mock import patch

from ml.pipeline.persistence import WorkspaceLock

from .access import save_json

from .capture import CaptureCancelled
from .monitoring import MonitoringController, MonitoringError


class FakeReceiver:
    def __init__(self, root):
        self.root = root
        self.count = 0
        self.clock = 0
        self.jobs = {}
        self.windows = []
        self.events = []
        self.controller = None
        self.stop_after = 2
        self.capture_ready = Event()
        self.capture_release = Event()
        self.capture_wait = False
        self.stop_before_submit = False
        self.lose_reply = False
        self.unknown_loss = True
        self.bad_status = False
        self.stop_during_analysis = False
        self.captures = root / 'captures'
        self.captures.mkdir()

    def capture(self, workspace, *, interface, duration, bpf_filter, owner,
                cancel_requested, ready_callback, stopped_callback):
        self.windows.append((duration, interface, owner))
        self.events.append('capture')
        self.count += 1
        self.clock += 2
        directory = self.captures / f'{self.count:032x}'
        directory.mkdir()
        ready_callback(directory)
        self.capture_ready.set()
        if self.capture_wait:
            if not self.capture_release.wait(5):
                raise RuntimeError('Capture test synchronization timed out')
            if cancel_requested():
                (directory / 'failure.json').write_text('{}')
                raise CaptureCancelled('Stopped', directory)
        self.clock += duration
        stopped_callback()
        (directory / 'manifest.json').write_text('{}')
        if self.stop_before_submit:
            self.controller.stop()
        return directory, dict(ended_at=str(self.clock), capture_statistics=dict(
            packets_dropped_by_kernel=None if self.unknown_loss else 0,
        ))

    def bootstrap(self, workspace, server, *, credentials):
        return dict(runs=list(self.jobs.values()))

    def submit(self, workspace, source, *, server, credentials):
        self.events.append('submit')
        run_id = f'{self.count + 10:032x}'
        manifest = hashlib.sha256((self.captures / source / 'manifest.json').read_bytes()).hexdigest()
        self.jobs[run_id] = dict(run_id=run_id, owner='analyst', ai_mode='mock', capture='capture:' + source,
                                 source_provenance=dict(manifest_sha256=manifest), status='running')
        if self.lose_reply:
            raise ValueError('Simulated lost response')
        return dict(run_id=run_id, source_id=source)

    def status(self, server, run_id, *, credentials):
        job = self.jobs[run_id].copy()
        self.events.append('status:' + job['status'])
        if job['status'] == 'running':
            self.jobs[run_id]['status'] = 'ready'
            if self.stop_during_analysis:
                self.controller.stop()
        elif self.count >= self.stop_after:
            self.controller.stop()
        if self.bad_status:
            job['owner'] = 'foreign'
        return job

    def wait(self, seconds):
        self.clock += seconds


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.receiver = FakeReceiver(self.root)
        self.controller = self.new_controller()
        self.addCleanup(self.controller.close)
        self.addCleanup(self.receiver.capture_release.set)

    def new_controller(self):
        fake = self.receiver
        controller = MonitoringController(
            self.root, server='http://127.0.0.1:8767',
            credentials=dict(username='analyst', password='test-only-secret'),
            capture=fake.capture, bootstrap=fake.bootstrap, submit=fake.submit, run_status=fake.status,
            monotonic=lambda: fake.clock, utc_now=lambda: str(fake.clock), wait=fake.wait,
        )
        fake.controller = controller
        return controller

    def test_sequential_windows_and_observed_gaps(self):
        self.assertEqual(self.controller.status()['state'], 'idle')
        first = self.controller.start(interface='lo0')
        self.assertEqual(first['state'], 'starting')
        self.assertTrue(self.controller.wait_stopped(5))
        final = self.controller.status()
        self.assertEqual(self.receiver.windows, [(120, 'lo0', 'analyst')] * 2)
        self.assertEqual(self.receiver.events,
                         ['capture', 'submit', 'status:running', 'status:ready'] * 2)
        self.assertEqual((final['state'], final['completed_windows']), ('stopped', 2))
        self.assertEqual(final['last_gap']['seconds'], 3)
        self.assertEqual(final['total_gap_seconds'], 5)
        self.assertEqual(final['collection_loss'], 'unknown')
        self.assertIsNone(final['kernel_drops'])
        self.assertNotIn('test-only-secret', (self.root / '.peelsight-monitoring.json').read_text())

    def test_stop_active_capture_preserves_partial_and_blocks_concurrent_start(self):
        self.receiver.capture_wait = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.receiver.capture_ready.wait(5))
        other = self.new_controller()
        self.addCleanup(other.close)
        with self.assertRaises(ValueError):
            other.start(interface='lo0')
        self.controller.stop()
        self.assertEqual(self.controller.status()['state'], 'stopping')
        self.receiver.capture_release.set()
        self.assertTrue(self.controller.wait_stopped(5))
        final = self.controller.status()
        self.assertEqual(final['state'], 'stopped')
        self.assertTrue((self.receiver.captures / final['source_id'] / 'failure.json').is_file())
        self.assertEqual(self.receiver.events, ['capture'])

    def test_stop_after_capture_retains_unsubmitted_source(self):
        self.receiver.stop_before_submit = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.controller.wait_stopped(5))
        state = self.controller.status()
        self.assertTrue(state['outstanding'])
        self.assertEqual(self.receiver.events, ['capture'])
        self.assertTrue((self.receiver.captures / state['source_id'] / 'manifest.json').is_file())
        recovered = self.controller.recover()
        self.assertFalse(recovered['outstanding'])
        self.assertEqual(recovered['analysis_result'], 'not_submitted')

    def test_lost_admission_reply_is_not_replayed(self):
        self.receiver.lose_reply = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.controller.wait_stopped(5))
        restarted = self.new_controller()
        self.addCleanup(restarted.close)
        self.assertEqual(restarted.status()['submission'], 'uncertain')
        with self.assertRaises(MonitoringError):
            restarted.start(interface='lo0')
        jobs, self.receiver.jobs = self.receiver.jobs, {}
        state = restarted.recover()
        self.assertTrue(state['outstanding'])
        self.assertIsNone(state['run_id'])
        self.receiver.jobs = jobs
        state = restarted.recover()
        self.assertTrue(state['outstanding'])
        self.assertIsNotNone(state['run_id'])
        state = restarted.recover()
        self.assertFalse(state['outstanding'])
        self.assertEqual(state['analysis_result'], 'ready')
        self.assertEqual(self.receiver.events, ['capture', 'submit', 'status:running', 'status:ready'])

    def test_restart_never_signals_or_reacquires_with_writer_lock(self):
        self.receiver.capture_wait = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.receiver.capture_ready.wait(5))
        other = self.new_controller()
        self.addCleanup(other.close)
        with self.assertRaises(ValueError):
            other.recover()
        self.controller.stop()
        self.receiver.capture_release.set()
        self.assertTrue(self.controller.wait_stopped(5))
        with WorkspaceLock(self.root, '.peelsight-capture.lock'):
            with self.assertRaises(ValueError):
                other.recover()

    def test_provenance_mismatch_fails_closed(self):
        self.receiver.bad_status = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.controller.wait_stopped(5))
        self.assertEqual(self.controller.status()['state'], 'failed')
        self.assertTrue(self.controller.status()['outstanding'])
        with self.assertRaises(MonitoringError):
            self.controller.recover()

    def test_stop_during_analysis_leaves_admitted_run_for_recovery(self):
        self.receiver.stop_during_analysis = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.controller.wait_stopped(5))
        state = self.controller.status()
        self.assertEqual(state['state'], 'stopped')
        self.assertTrue(state['outstanding'])
        self.assertEqual(self.receiver.events, ['capture', 'submit', 'status:running'])
        with self.assertRaises(MonitoringError):
            self.controller.start(interface='lo0')
        recovered = self.controller.recover()
        self.assertEqual(recovered['analysis_result'], 'ready')
        self.assertFalse(recovered['outstanding'])
        self.assertEqual(recovered['completed_windows'], 1)

    def test_stop_during_admission_intent_persistence_prevents_post(self):
        intent_saving, finish_save = Event(), Event()
        self.addCleanup(finish_save.set)

        def wait_during_intent(path, value):
            if value['state'] == 'submitting':
                intent_saving.set()
                if not finish_save.wait(5):
                    raise RuntimeError('Admission test synchronization timed out')
            save_json(path, value)

        with patch('ml.peelsight.monitoring.save_json', side_effect=wait_during_intent):
            self.controller.start(interface='lo0')
            self.assertTrue(intent_saving.wait(5))
            self.controller.stop()
            finish_save.set()
            self.assertTrue(self.controller.wait_stopped(5))
        self.assertEqual(self.receiver.events, ['capture'])
        state = self.controller.status()
        self.assertEqual(state['state'], 'stopped')
        self.assertIsNone(state['submission'])
        self.assertIsNone(state['run_id'])
        self.assertTrue(state['outstanding'])
        self.assertEqual(self.controller.recover()['analysis_result'], 'not_submitted')

    def test_restart_rejects_invalid_admission_state_without_changes(self):
        self.receiver.stop_before_submit = True
        self.controller.start(interface='lo0')
        self.assertTrue(self.controller.wait_stopped(5))
        path = self.root / '.peelsight-monitoring.json'
        valid = json.loads(path.read_bytes())
        self.assertTrue(valid['outstanding'])
        mutations = (
            {'outstanding': 'false'},
            {'outstanding': False},
            {'source_id': None},
            {'manifest_sha256': None},
            {'run_id': 'c' * 32},
            {'submission': 'confirmed'},
            {'state': 'starting'},
            {'state': 'submitting'},
            {'state': 'analyzing'},
            {'analysis_result': 'ready'},
        )
        malformed = [dict(valid, **mutation) for mutation in mutations]
        malformed.append({key: value for key, value in valid.items() if key != 'outstanding'})
        for record in malformed:
            with self.subTest(record=record):
                save_json(path, record)
                initial = path.read_bytes()
                with self.assertRaises(MonitoringError):
                    self.controller.recover()
                with self.assertRaises(MonitoringError):
                    self.controller.start(interface='lo0')
                self.assertEqual(path.read_bytes(), initial)
        self.assertEqual(self.receiver.events, ['capture'])
