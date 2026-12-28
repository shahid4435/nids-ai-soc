"""Authenticated ephemeral-loopback monitoring checks with a synthetic controller."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import hashlib
import json
from pathlib import Path
import tempfile
from threading import Event, Thread
import unittest
from unittest.mock import patch
from uuid import uuid4

from ml.demo.server import DemoHTTPServer
from ml.demo.service import DemoService
from ml.peelsight.access import credentials_header, password_record, save_json
from ml.peelsight.capture import CaptureCancelled
from ml.peelsight.monitoring import LOCK, METADATA, SCHEMA, MonitoringController
from ml.pipeline.persistence import WorkspaceLock


PASSWORD = 'synthetic-test-secret'
ROOT = '/api/monitoring'
START = ROOT + '/sessions'
STATUS = ROOT + '/status'
INTERFACES = ROOT + '/interfaces'
REQUEST = {'interface_id': 'local-card', 'request_id': 'test_request'}
OWNER = 'operator-test'


class SyntheticController:
    def __init__(self, workspace, owner, enter, release, starts):
        self.workspace, self.owner = workspace, owner
        self.enter, self.release = enter, release
        self.row = {'state': 'idle'}
        self.starts = starts
        self.stops = 0
        self.closed = False

    def start(self, *, interface):
        # Only host policy may select the actual capture interface.
        if interface != 'test0':
            raise ValueError('Unauthorized synthetic device')
        self.starts.append(self)
        self.enter.set()
        if not self.release.wait(5):
            raise ValueError('Synthetic test synchronization timed out')
        self.row = dict(state='starting', owner=self.owner, session_id=uuid4().hex,
                        created_at='2026-12-28T00:00:00+00:00', window_index=0)
        return self.row.copy()

    def status(self):
        return self.row.copy()

    def stop(self):
        self.stops += 1
        self.row['state'] = 'stopping'

    def close(self):
        self.closed = True


class MonitoringHTTPTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='peelsight-monitoring-api-')
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.controllers = []
        self.enter, self.release = Event(), Event()
        self.release.set()
        self.service = DemoService(self.workspace, monitoring_factory=self.factory,
                                   monitoring_interfaces={'local-card': 'test0', 'spare': 'test1'})
        self.addCleanup(self.service.close)
        self.users_file = self.workspace / 'test-users.json'
        roles = {OWNER: 'analyst', 'other': 'analyst', 'viewer': 'viewer', 'admin': 'admin'}
        save_json(self.users_file, dict(schema_version='peelsight-users-v1',
                             users={user: password_record(PASSWORD, role) for user, role in roles.items()}))
        self.start_server()
        self.addCleanup(self.release.set)
        self.tokens = {}
        for name in roles:
            header = credentials_header(dict(username=name, password=PASSWORD))
            self.tokens[name] = self.server.auth.csrf(self.server.auth.authenticate(header))

    def start_server(self, **limits):
        self.server = DemoHTTPServer(0, self.service, users_file=self.users_file, **limits)
        self.addCleanup(self.server.server_close)
        thread = Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def factory(self, workspace, owner):
        controller = SyntheticController(workspace, owner, self.enter, self.release, self.controllers)
        controller.server = f'http://127.0.0.1:{self.server.server_port}'
        controller.credentials = dict(username=owner, password=PASSWORD)
        return controller

    def real_factory(self, capture, *, receiver=None, password=PASSWORD, **options):
        self.service.monitoring.factory = lambda workspace, owner: MonitoringController(
            workspace, server=receiver or f'http://127.0.0.1:{self.server.server_port}',
            credentials=dict(username=owner, password=password), capture=capture, **options,
        )

    def request(self, path, body=None, *, user=OWNER, csrf=True, headers=None):
        headers = dict(headers or {})
        if user:
            headers.setdefault('Authorization', credentials_header(dict(username=user, password=PASSWORD)))
        if body is not None:
            headers.setdefault('Content-Type', 'application/json')
            if user and csrf:
                headers.setdefault('X-PeelSight-Token', self.tokens[user])
        client = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
        try:
            client.request('GET' if body is None else 'POST', path,
                           body=json.dumps(body) if isinstance(body, dict) else body, headers=headers)
            response = client.getresponse()
            return response.status, json.loads(response.read())
        finally:
            client.close()

    def start(self):
        status, payload = self.request(START, REQUEST)
        self.assertEqual(status, 202)
        return payload['session']['session_id'], self.controllers[0]

    def test_default_unavailable_and_explicit_interface_allowlist(self):
        self.assertEqual(self.request(INTERFACES), (200, {
            'schema_version': 'interfaces-v1', 'unavailable_reason': None,
            'interfaces': [{'id': 'local-card', 'label': 'Authorized local interface 1'},
                           {'id': 'spare', 'label': 'Authorized local interface 2'}],
        }))
        self.assertEqual(self.request(START, dict(REQUEST, interface_id='test0'))[0], 403)
        self.service.monitoring.factory = None
        self.assertEqual(self.request(STATUS), (200, {
            'schema_version': 'monitoring-status-v1',
            'capability': 'unavailable', 'unavailable_reason': 'containment_unverified',
            'can_start': False, 'session': None,
        }))
        self.assertEqual(self.request(START, REQUEST)[0], 503)
        self.assertEqual(self.controllers, [])

    def test_auth_role_and_owner_isolation(self):
        self.assertEqual(self.request(STATUS, user=None)[0], 401)
        self.assertEqual(self.request(INTERFACES, user='viewer')[0], 403)
        self.assertEqual(self.request(START, REQUEST, user='viewer')[0], 403)
        session, fake = self.start()
        stop = START + '/' + session + '/stop'
        hidden = self.request(STATUS, user='other')[1]
        self.assertIsNone(hidden['session'])
        self.assertFalse(hidden['can_start'])
        self.assertEqual(self.request(stop, {}, user='other')[0], 404)
        self.assertEqual(self.request(stop, {}, user='viewer')[0], 403)
        self.assertEqual(self.request(STATUS, user='admin')[1]['session']['session_id'], session)
        self.assertEqual(self.request(stop, {}, user='admin')[0], 202)
        self.assertEqual(fake.stops, 1)
        self.assertEqual(self.request(stop, {}, user='admin')[0], 202)
        self.assertEqual(fake.stops, 1)

    def test_csrf_and_strict_shape_preserve_existing_request_rules(self):
        self.assertEqual(self.request(START, REQUEST, csrf=False), (403, {
            'error': 'Refresh the dashboard session before submitting', 'code': 'csrf_invalid',
        }))
        self.assertEqual(self.request(START, REQUEST, headers={'Origin': 'https://example.test'})[0], 403)
        self.assertEqual(self.request(START, dict(REQUEST, duration=5))[0], 400)
        self.assertEqual(self.request(START, '{"interface_id":"local-card","request_id":"a","request_id":"b"}')[0], 400)
        self.assertEqual(self.request(STATUS + '?query=1')[0], 400)
        self.assertEqual(self.controllers, [])
        session, fake = self.start()
        stop = START + '/' + session + '/stop'
        self.assertEqual(self.request(stop, {}, csrf=False)[0], 403)
        self.assertEqual(self.request(stop, {'anything': True})[0], 400)
        self.assertEqual(fake.stops, 0)

    def test_browser_cookie_still_requires_its_session_token(self):
        browser = self.server.browser_auth.login(OWNER, PASSWORD, ('127.0.0.1', 0),
                                                 self.server.server_port)
        headers = {'Cookie': browser['cookie'].split(';', 1)[0]}
        self.assertEqual(self.request(STATUS, user=None, headers=headers)[0], 200)
        self.assertEqual(self.request(START, REQUEST, user=None, headers=headers)[0], 403)
        self.assertEqual(self.request(START, REQUEST, user=None, headers={
            **headers, 'X-PeelSight-Token': self.tokens['other'],
        })[0], 403)
        self.assertEqual(self.request(START, REQUEST, user=None, headers={
            **headers, 'X-PeelSight-Token': self.tokens[OWNER],
        })[0], 202)

    def test_concurrent_start_claim_allows_only_same_request_replay(self):
        self.release.clear()
        with ThreadPoolExecutor(max_workers=3) as pool:
            first = pool.submit(self.request, START, REQUEST)
            try:
                self.assertTrue(self.enter.wait(5))
                replay = pool.submit(self.request, START, REQUEST)
                foreign = pool.submit(self.request, START, REQUEST, user='other')
            finally:
                self.release.set()
            initial, again, conflict = first.result(), replay.result(), foreign.result()
        self.assertEqual((initial[0], again[0], conflict[0]), (202, 200, 409))
        self.assertEqual(initial[1]['session']['session_id'], again[1]['session']['session_id'])
        self.assertNotIn('session', conflict[1])
        self.assertEqual(len(self.controllers), 1)
        self.assertEqual(self.request(START, dict(REQUEST, interface_id='spare'))[1]['code'],
                         'request_id_conflict')

    def test_lifecycle_and_independent_analysis_state(self):
        session, fake = self.start()
        initial = self.request(STATUS)[1]['session']
        self.assertEqual(initial['state'], 'starting')
        self.assertIsNone(initial['current_window']['packet_count'])
        fake.row.update(state='capturing', window_index=1,
                        observed_ready_at='2026-12-28T00:00:01+00:00')
        self.assertEqual(self.request(STATUS)[1]['session']['state'], 'running')
        fake.row.update(state='pending', manifest_sha256='a' * 64, outstanding=True,
                        capture_ended_at='2026-12-28T00:02:01+00:00',
                        source_id='b' * 32, gap_started_at='2026-12-28T00:02:01+00:00',
                        gap_reason='analysis_backpressure', failure=None)
        pending = self.request(STATUS)[1]['session']
        self.assertEqual((pending['state'], pending['queue_depth']), ('paused', 1))
        self.assertEqual(pending['last_gap'], {'seconds': None, 'reason': 'backlog'})
        self.assertEqual(pending['recent_windows'][0]['analysis_status'], 'queued')
        self.assertIsNone(pending['recent_windows'][0]['packet_count'])
        fake.row.update(state='analyzing', run_id='c' * 32)
        job = dict(run_id='c' * 32, owner=OWNER, capture='capture:' + 'b' * 32, status='running', ai_mode='mock',
                   source_provenance=dict(manifest_sha256='a' * 64))
        with patch.object(self.service, '_read', return_value=job):
            analyzing = self.request(STATUS)[1]['session']
        self.assertEqual((analyzing['recent_windows'][0]['capture_state'],
                          analyzing['recent_windows'][0]['analysis_status']), ('complete', 'running'))
        self.assertEqual(analyzing['queue_depth'], 0)
        fake.row.update(analysis_result='ready', outstanding=False, state='stopped')
        with patch.object(self.service, '_read', return_value=dict(job, status='ready')):
            completed = self.request(STATUS)[1]['session']
        self.assertEqual(completed['latest_completed_run_id'], 'c' * 32)
        self.assertEqual(completed['completed_window_count'], 1)
        self.assertEqual(completed['collection_loss'], 'unknown')
        self.assertEqual(self.request(START + '/' + session + '/stop', {})[0], 200)
        self.assertEqual(fake.stops, 0)
        self.assertEqual(self.request(START, REQUEST)[0], 200)
        self.assertEqual(len(self.controllers), 1)

    def test_analysis_can_finish_independently_after_stop(self):
        _, fake = self.start()
        fake.row.update(state='stopped', window_index=1, outstanding=True,
                        manifest_sha256='a' * 64, source_id='b' * 32, run_id='c' * 32)
        job = dict(run_id='c' * 32, owner=OWNER, capture='capture:' + 'b' * 32, status='ready', ai_mode='mock',
                   source_provenance=dict(manifest_sha256='a' * 64))
        with patch.object(self.service, '_read', return_value=job):
            payload = self.request(STATUS)[1]
        self.assertFalse(payload['can_start'])
        session = payload['session']
        self.assertEqual(session['state'], 'stopped')
        self.assertEqual(session['recent_windows'][0]['analysis_status'], 'ready')
        self.assertEqual(session['latest_completed_run_id'], 'c' * 32)
        with patch.object(self.service, '_read', return_value=dict(job, owner='other', run_id='d' * 32)):
            fake.row['run_id'] = 'd' * 32
            unavailable = self.request(STATUS)[1]['session']
        self.assertIsNone(unavailable['recent_windows'][0]['run_id'])
        self.assertEqual(unavailable['recent_windows'][0]['analysis_status'], 'interrupted')
        self.assertEqual(unavailable['error']['code'], 'evidence_unverified')

    def test_failed_session_preserves_evidence_and_requires_recovery(self):
        _, fake = self.start()
        fake.row.update(state='failed', failure='capture_or_intake_failed')
        status = self.request(STATUS)[1]
        self.assertFalse(status['can_start'])
        self.assertEqual(status['session']['state'], 'failed')
        self.assertEqual(status['session']['error']['code'], 'capture_failed')
        self.assertEqual(self.request(START, dict(REQUEST, request_id='next'))[0], 409)

    def test_controller_read_error_fails_closed_and_preserves_claim(self):
        session, fake = self.start()
        def invalid():
            raise ValueError('raw local details must stay private')
        fake.status = invalid
        payload = self.request(STATUS)[1]
        self.assertFalse(payload['can_start'])
        self.assertNotIn('raw local details', json.dumps(payload))
        self.assertEqual(self.request(START, dict(REQUEST, request_id='new'))[0], 409)
        self.assertEqual(self.request(START + '/' + session + '/stop', {})[0], 202)
        self.assertEqual(fake.stops, 1)


    def test_uncertain_submission_is_not_queued(self):
        _, fake = self.start()
        fake.row.update(state='submitting', window_index=1, outstanding=True,
                        manifest_sha256='a' * 64, source_id='b' * 32, submission='uncertain')
        session = self.request(STATUS)[1]['session']
        self.assertEqual(session['queue_depth'], 0)
        self.assertIsNone(session['recent_windows'][0]['run_id'])
        self.assertEqual(session['recent_windows'][0]['analysis_status'], 'interrupted')
        self.assertEqual(session['error']['code'], 'submission_unconfirmed')

    def test_host_admission_rejects_wrong_receiver_or_credentials(self):
        def no_capture(*args, **kwargs):
            self.fail('An unavailable receiver must block capture')

        for options in (dict(receiver='http://127.0.0.1:1'),
                        dict(password='different-synthetic-password')):
            with self.subTest(configuration=tuple(options)):
                self.real_factory(no_capture, **options)
                self.assertFalse(self.request(STATUS)[1]['can_start'])
                code, payload = self.request(START, REQUEST)
                self.assertEqual((code, payload['code']), (503, 'monitoring_unavailable'))
                self.assertFalse((self.workspace / METADATA).exists())
        self.real_factory(no_capture)
        self.assertTrue(self.request(STATUS)[1]['can_start'])

    def test_host_admission_checks_locks_without_creating_files(self):
        def no_capture(*args, **kwargs):
            self.fail('An admission probe may not invoke capture')

        self.real_factory(no_capture)
        self.assertTrue(self.request(STATUS)[1]['can_start'])
        self.assertFalse((self.workspace / LOCK).exists())
        self.assertFalse((self.workspace / '.peelsight-capture.lock').exists())
        for name in (LOCK, '.peelsight-capture.lock'):
            with self.subTest(name=name), WorkspaceLock(self.workspace, name):
                self.assertFalse(self.request(STATUS)[1]['can_start'])
                code, payload = self.request(START, REQUEST)
                self.assertEqual(code, 503)
                self.assertEqual(payload['code'], 'monitoring_unavailable')
                self.assertNotIn(name, json.dumps(payload))
                self.assertFalse((self.workspace / METADATA).exists())
            self.assertTrue(self.request(STATUS)[1]['can_start'])

    def prepare_capacity_case(self, **limits):
        self.start_server(**limits)
        header = credentials_header(dict(username=OWNER, password=PASSWORD))
        self.tokens[OWNER] = self.server.auth.csrf(self.server.auth.authenticate(header))
        captured = Event()

        def cancelled_capture(*args, **kwargs):
            captured.set()
            raise CaptureCancelled('Synthetic capture stopped')

        self.real_factory(cancelled_capture)
        return captured

    def wait_for_free_slots(self):
        # A reply reaches the client just before its handler thread returns the
        # connection slot. With one or two slots, the next request must wait.
        slots, held = self.server.slots, 0
        try:
            for _ in range(self.server.max_connections):
                self.assertTrue(slots.acquire(timeout=5), 'A finished request kept its slot')
                held += 1
        finally:
            for _ in range(held):
                slots.release()

    def assert_capacity_blocks_start(self, **limits):
        captured = self.prepare_capacity_case(**limits)
        code, status = self.request(STATUS)
        self.assertEqual(code, 200)
        self.assertFalse(status['can_start'])
        with self.server.rate_lock:
            # Give the POST a fresh window after observing status.
            self.assertEqual(len(self.server.rates[('user', OWNER)]), 1)
            self.server.rates[('user', OWNER)].clear()
        self.wait_for_free_slots()
        code, error = self.request(START, REQUEST)
        self.assertEqual((code, error['code']), (503, 'monitoring_unavailable'))
        self.assertFalse(captured.is_set())
        self.assertFalse((self.workspace / METADATA).exists())
        self.assertFalse((self.workspace / LOCK).exists())
        self.assertFalse((self.workspace / '.peelsight-capture.lock').exists())

    def test_host_admission_requires_a_second_connection_slot(self):
        self.assert_capacity_blocks_start(max_connections=1)

    def test_host_admission_requires_a_second_account_request(self):
        self.assert_capacity_blocks_start(rate_limit=1)
        self.assertEqual(self.request(STATUS)[0], 429)

    def test_host_admission_checks_remaining_rate_budget_without_charging(self):
        captured = self.prepare_capacity_case(rate_limit=3)
        self.assertTrue(self.request(STATUS)[1]['can_start'])
        self.assertFalse(self.request(STATUS)[1]['can_start'])
        with self.server.rate_lock:
            self.assertEqual(len(self.server.rates[('user', OWNER)]), 2)
        code, error = self.request(START, REQUEST)
        self.assertEqual((code, error['code']), (503, 'monitoring_unavailable'))
        self.assertEqual(self.request(STATUS)[0], 429)
        self.assertFalse(captured.is_set())
        self.assertFalse((self.workspace / METADATA).exists())
        self.assertFalse((self.workspace / LOCK).exists())

    def test_host_admission_starts_with_sufficient_capacity(self):
        captured = self.prepare_capacity_case(max_connections=2, rate_limit=3)
        self.assertTrue(self.request(STATUS)[1]['can_start'])
        self.wait_for_free_slots()
        self.assertEqual(self.request(START, REQUEST)[0], 202)
        self.assertTrue(captured.wait(5))
        self.assertTrue(self.service.monitoring.current['controller'].wait_stopped(5))
        self.assertTrue((self.workspace / METADATA).exists())
        self.wait_for_free_slots()
        self.assertEqual(self.request(STATUS)[0], 429)

    def test_start_replay_reports_capacity_for_the_next_start(self):
        self.prepare_capacity_case(rate_limit=4)
        code, first = self.request(START, REQUEST)
        self.assertEqual(code, 202)
        self.assertTrue(self.service.monitoring.current['controller'].wait_stopped(5))
        code, replay = self.request(START, REQUEST)
        self.assertEqual(code, 200)
        self.assertEqual(replay['session']['session_id'], first['session']['session_id'])
        self.assertFalse(replay['can_start'])
        with self.server.rate_lock:
            self.assertEqual(len(self.server.rates[('user', OWNER)]), 3)

    def test_restarted_service_admits_only_l04_reconciled_owner(self):
        def cancelled_capture(*args, **kwargs):
            raise CaptureCancelled('Synthetic capture stopped')

        self.real_factory(cancelled_capture)
        server = f'http://127.0.0.1:{self.server.server_port}'
        path = self.workspace / METADATA
        retained = dict(schema_version=SCHEMA, session_id='d' * 32, owner=OWNER, server=server,
                        state='interrupted', window_index=1, completed_windows=0,
                        outstanding=False, source_id=None, run_id=None, manifest_sha256=None,
                        submission=None, analysis_result=None,
                        gap_started_at='2026-12-28T00:00:00+00:00')
        for record in (retained, dict(retained, server='http://127.0.0.1:1', state='stopped'),
                       dict(retained, state='stopped', outstanding=True)):
            save_json(path, record)
            before = path.read_bytes()
            self.assertFalse(self.request(STATUS)[1]['can_start'])
            self.assertEqual(self.request(START, REQUEST)[0], 503)
            self.assertEqual(path.read_bytes(), before)
        save_json(path, retained)
        recovery = self.service.monitoring.factory(self.workspace, OWNER)
        self.assertEqual(recovery.recover()['state'], 'stopped')
        recovery.close()
        for actor in ('other', 'admin'):
            status = self.request(STATUS, user=actor)[1]
            self.assertFalse(status['can_start'])
            self.assertIsNone(status['session'])
            error = self.request(START, REQUEST, user=actor)
            self.assertEqual(error[0], 503)
            self.assertNotIn(retained['session_id'], json.dumps(error))
        self.assertTrue(self.request(STATUS)[1]['can_start'])
        code, reply = self.request(START, REQUEST)
        self.assertEqual(code, 202)
        self.assertNotEqual(reply['session']['session_id'], retained['session_id'])
        active = self.service.monitoring.current['controller']
        self.assertTrue(active.wait_stopped(5))
        self.assertEqual(active.status()['state'], 'stopped')
        self.assertFalse(self.request(STATUS, user='other')[1]['can_start'])
        self.assertEqual(self.request(START, REQUEST, user='other')[0], 503)

    def test_l04_ready_link_survives_rollover_without_browser_polling(self):
        first, second = '1' * 32, '2' * 32
        run = '3' * 32
        second_window, finish = Event(), Event()
        self.addCleanup(finish.set)
        jobs = {}

        def capture(workspace, *, ready_callback, stopped_callback, **options):
            source = workspace / 'captures' / (second if jobs else first)
            source.mkdir(parents=True)
            ready_callback(source)
            if source.name == second:
                second_window.set()
                if not finish.wait(5):
                    raise RuntimeError('Synthetic test synchronization timed out')
                raise CaptureCancelled('Synthetic capture stopped', source)
            stopped_callback()
            (source / 'manifest.json').write_bytes(b'{}')
            return source, dict(ended_at='2026-12-28T00:02:00+00:00',
                                capture_statistics={'packets_dropped_by_kernel': None})

        def submit(workspace, source_id, **options):
            self.assertEqual(source_id, first)
            jobs[run] = dict(run_id=run, owner=OWNER, capture='capture:' + first,
                             status='ready', ai_mode='mock',
                             source_provenance=dict(manifest_sha256=hashlib.sha256(b'{}').hexdigest()))
            return dict(run_id=run, source_id=first)

        # Only capture, intake submission and the job store are simulated.
        # L04 reads run status through its normal authenticated loopback client.
        self.real_factory(capture, submit=submit)
        with patch.object(self.service, '_read', side_effect=jobs.__getitem__):
            self.assertEqual(self.request(START, REQUEST)[0], 202)
            try:
                self.assertTrue(second_window.wait(5))
                session = self.request(STATUS)[1]['session']
                self.assertEqual(session['current_window']['index'], 2)
                self.assertEqual(session['latest_completed_run_id'], run)
                self.assertIsNone(self.request(STATUS, user='other')[1]['session'])
                jobs[run]['source_provenance'] = {'manifest_sha256': 'a' * 64}
                self.assertIsNone(self.request(STATUS)[1]['session']['latest_completed_run_id'])
            finally:
                finish.set()
                active = self.service.monitoring.current['controller']
                self.assertTrue(active.wait_stopped(5))
