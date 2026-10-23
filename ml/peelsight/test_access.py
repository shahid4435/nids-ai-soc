"""Controlled-access, HTTP bounds and storage guards; disposable evidence only."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ml.demo.server import DemoHTTPServer
from ml.demo.service import DemoService
from ml.demo.test_intake import make_source
from ml.pipeline.store import file_sha256
from ml.pipeline.test_offline import conversation
from ml.peelsight.access import (Accounts, Principal, assign_source, credentials_header,
                                password_record, private_json, save_json, source_owner)
from ml.peelsight.capture import run_capture
from ml.peelsight.storage import StorageLimit, WorkspaceBudget


def complete(service, **kwargs):
    job = service.start(**kwargs)
    deadline = time.monotonic() + 60
    while service.status(job['run_id'])['status'] == 'running':
        if time.monotonic() > deadline:
            raise AssertionError('Test analysis timed out')
        time.sleep(.01)
    assert service.status(job['run_id'])['status'] == 'ready'
    return job['run_id']


class AccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.credentials = {name: dict(username=name, password=name + '-private-test-password')
                           for name in ('alice', 'bob', 'reader', 'admin')}
        cls.records = {name: password_record(value['password'],
                            'admin' if name == 'admin' else 'viewer' if name == 'reader' else 'analyst')
                       for name, value in cls.credentials.items()}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-access-')
        self.root = Path(self.temp.name)
        self.service = DemoService(self.root)
        self.users = self.root / 'users.json'
        save_json(self.users, dict(schema_version='peelsight-users-v1', users=self.records))
        self.server = DemoHTTPServer(0, self.service, users_file=self.users)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.service.close()
        self.temp.cleanup()

    def request(self, path, *, user='alice', body=None, token=None, raw=None, headers=None):
        client = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=60)
        values = dict(headers or {})
        if user is not None:
            values.setdefault('Authorization', credentials_header(self.credentials[user]))
        if body is not None or raw is not None:
            values.setdefault('Content-Type', 'application/json')
            values.setdefault('X-PeelSight-Token', token or '')
        try:
            client.request('GET' if body is None and raw is None else 'POST', path,
                           body=raw if raw is not None else json.dumps(body) if body is not None else None,
                           headers=values)
            response = client.getresponse()
            return response.status, dict(response.getheaders()), json.loads(response.read())
        finally:
            client.close()

    def bootstrap(self, user='alice'):
        status, _, result = self.request('/api/bootstrap', user=user)
        self.assertEqual(status, 200)
        return result

    def own_run(self, owner='alice'):
        source, directory, _ = make_source(self.root, conversation([530] * 5))
        assign_source(directory, owner)
        principal = self.server.auth.authenticate(credentials_header(self.credentials[owner]))
        identity = complete(self.service, capture_id=source, principal=principal)
        return identity, source

    def test_all_assets_and_reads_require_authentication(self):
        for path in ('/', '/app.js', '/style.css', '/theme.js', '/api/bootstrap', '/api/runs/' + 'a' * 32):
            status, headers, body = self.request(path, user=None)
            self.assertEqual(status, 401)
            self.assertIn('Basic realm="PeelSight"', headers['WWW-Authenticate'])
            self.assertNotIn('token', body)

    def test_valid_credentials_get_identity_and_invalid_credentials_fail(self):
        self.assertEqual(self.bootstrap()['user'], dict(username='alice', role='analyst'))
        for header in ('Basic invalid!', 'Bearer nope', 'Basic YWxpY2U6d3Jvbmc=', 'Basic bm9ib2R5Ondyb25n'):
            self.assertEqual(self.request('/api/bootstrap', user=None,
                                         headers={'Authorization': header})[0], 401)

    def test_account_disable_revokes_cached_credentials_immediately(self):
        self.bootstrap()
        config = private_json(self.users)
        config['users']['alice']['enabled'] = False
        save_json(self.users, config)
        self.assertEqual(self.request('/api/bootstrap')[0], 401)

    def test_password_rotation_revokes_cached_credentials(self):
        self.bootstrap()
        config = private_json(self.users)
        config['users']['alice'] = password_record('replacement-private-password')
        save_json(self.users, config)
        self.assertEqual(self.request('/api/bootstrap')[0], 401)

    def test_tokens_are_account_bound(self):
        alice, bob = self.bootstrap(), self.bootstrap('bob')
        self.assertNotEqual(alice['token'], bob['token'])
        self.assertEqual(self.request('/api/runs', body={}, token=bob['token'])[0], 403)
        self.assertEqual(self.service.list_runs(), [])

    def test_ten_authenticated_users_keep_separate_run_views(self):
        credentials = {f'user{i}': dict(username=f'user{i}', password=f'user{i}-private-test-password')
                       for i in range(10)}
        self.credentials = dict(self.credentials, **credentials)
        config = private_json(self.users)
        config['users'].update({name: password_record(value['password']) for name, value in credentials.items()})
        save_json(self.users, config)
        identities = {}
        for name in credentials:
            source, directory, _ = make_source(self.root, conversation([230]))
            assign_source(directory, name)
            identities[name] = complete(self.service, capture_id=source, principal=Principal(name, 'analyst'))
        barrier = threading.Barrier(10)

        def read(name):
            barrier.wait(timeout=10)
            own = self.request('/api/runs/' + identities[name], user=name)
            other = identities['user1' if name == 'user0' else 'user0']
            foreign = self.request('/api/runs/' + other, user=name)
            return name, own, foreign

        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(executor.map(read, credentials))
        for name, own, foreign in results:
            self.assertEqual(own[0], 200)
            self.assertEqual(own[2]['job']['owner'], name)
            self.assertEqual(foreign[0], 404)

    def test_legacy_unassigned_runs_are_administrator_only(self):
        source, _, _ = make_source(self.root, conversation([230]))
        identity = complete(self.service, capture_id=source)
        self.assertEqual(self.bootstrap()['runs'], [])
        self.assertEqual(self.request('/api/runs/' + identity)[0], 404)
        self.assertEqual(self.request('/api/runs/' + identity, user='admin')[0], 200)

    def test_owner_scope_survives_restart(self):
        identity, _ = self.own_run()
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.service.close()
        self.service = DemoService(self.root)
        self.server = DemoHTTPServer(0, self.service, users_file=self.users)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
        self.assertEqual(self.request('/api/runs/' + identity)[0], 200)
        self.assertEqual(self.request('/api/runs/' + identity, user='bob')[0], 404)

    def test_viewer_can_read_own_records_but_cannot_mutate(self):
        source, directory, _ = make_source(self.root, conversation([530] * 5))
        assign_source(directory, 'reader')
        identity = complete(self.service, capture_id=source, principal=Principal('reader', 'analyst'))
        viewer = self.bootstrap('reader')
        status, _, view = self.request('/api/runs/' + identity, user='reader')
        self.assertEqual(status, 200)
        self.assertEqual(self.request('/api/runs', user='reader', body={}, token=viewer['token'])[0], 403)
        self.assertEqual(self.request('/api/runs/' + identity + '/report', user='reader', body={}, token=viewer['token'])[0], 403)
        target = view['review_target']
        decision = dict(decision='needs_more_evidence', reviewer='reader', rationale='Read-only test',
                        mapping_id=target['target']['mapping_id'], expected_target_sha256=target['target_sha256'],
                        expected_latest_review_id=None)
        self.assertEqual(self.request('/api/runs/' + identity + '/review', user='reader',
                                      body=decision, token=viewer['token'])[0], 403)

    def test_client_cannot_assign_owner_or_submit_another_source(self):
        _, source = self.own_run('bob')
        token = self.bootstrap()['token']
        self.assertEqual(self.request('/api/runs', body={'capture_id': source}, token=token)[0], 404)
        self.assertEqual(self.request('/api/runs', body={'owner': 'bob'}, token=token)[0], 400)

    def test_raw_pcap_credentials_and_filesystem_paths_are_not_routes(self):
        identity, source = self.own_run()
        for path in ('/../../CLAUDE.md', '/%2e%2e/CLAUDE.md', '/.peelsight-users.json',
                     '/users.json', f'/{identity}/evidence/capture.pcap',
                     f'/api/runs/{identity}/capture.pcap',
                     '/captures/' + source.split(':')[1] + '/capture.pcap'):
            self.assertEqual(self.request(path)[0], 404)
        self.assertEqual(self.request('/api/runs/' + identity + '?incident_id=../../elsewhere')[0], 404)

    def test_oversized_and_unframed_requests_are_rejected(self):
        token = self.bootstrap()['token']
        self.assertEqual(self.request('/api/runs', raw='x' * 32769, token=token)[0], 400)
        self.assertEqual(self.request('/api/runs', raw='{}', token=token,
                                      headers={'Transfer-Encoding': 'chunked'})[0], 400)
        self.assertEqual(self.service.list_runs(), [])

    def test_incomplete_body_times_out_without_mutation(self):
        token = self.bootstrap()['token']
        self.server.input_timeout = .2
        client = socket.create_connection(('127.0.0.1', self.server.server_port), timeout=2)
        try:
            authorization = credentials_header(self.credentials['alice'])
            client.sendall((f'POST /api/runs HTTP/1.1\r\nHost: 127.0.0.1:{self.server.server_port}\r\n'
                            f'Authorization: {authorization}\r\nContent-Type: application/json\r\n'
                            f'X-PeelSight-Token: {token}\r\nContent-Length: 100\r\n\r\n' + '{').encode())
            response = client.recv(4096)
            # Deadline shutdown may win the race with a socket-timeout 408.
            self.assertTrue(not response or response.startswith(b'HTTP/1.0 408'), response)
        finally:
            client.close()
        self.assertEqual(self.service.list_runs(), [])

    def test_connection_cap_returns_503(self):
        self.server.slots = threading.BoundedSemaphore(1)
        held = socket.create_connection(('127.0.0.1', self.server.server_port), timeout=3)
        try:
            deadline = time.monotonic() + 3
            while self.server.slots._value != 0:
                self.assertLess(time.monotonic(), deadline); time.sleep(.01)
            self.assertEqual(self.request('/api/bootstrap')[0], 503)
        finally:
            held.close()

    def test_authenticated_rate_limit_is_bounded(self):
        self.server.rate_limit = 2
        self.bootstrap(); self.bootstrap()
        self.assertEqual(self.request('/api/bootstrap')[0], 429)

    def test_failed_login_rate_limit_is_bounded(self):
        with self.server.rate_lock:
            from collections import deque
            self.server.rates[('login', '127.0.0.1')] = deque([time.monotonic()] * 30)
        self.assertEqual(self.request('/api/bootstrap', user=None)[0], 429)

    def test_request_lock_wait_is_bounded(self):
        ready, release = threading.Event(), threading.Event()
        self.server.operation_timeout = .05

        def hold():
            with self.service.lock:
                ready.set(); release.wait(timeout=5)

        worker = threading.Thread(target=hold); worker.start()
        try:
            self.assertTrue(ready.wait(timeout=2))
            self.assertEqual(self.request('/api/bootstrap')[0], 503)
        finally:
            release.set(); worker.join()

    def test_response_limit_is_explicit(self):
        self.server.max_response_bytes = 32
        status, _, result = self.request('/api/bootstrap')
        self.assertEqual(status, 503)
        self.assertIn('resource limit', result['error'])

    def test_storage_admission_errors_are_http_507(self):
        token = self.bootstrap()['token']
        with patch.object(self.service.budget, 'reserve', side_effect=StorageLimit('Audit budget full')):
            self.assertEqual(self.request('/api/runs', body={}, token=token)[0], 507)
        self.assertEqual(self.service.list_runs(), [])


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-storage-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_unsafe_existing_workspace_is_rejected_without_chmod(self):
        workspace = self.root / 'unsafe'; workspace.mkdir(mode=0o755)
        with self.assertRaisesRegex(ValueError, '0700'):
            DemoService(workspace)
        self.assertEqual(workspace.stat().st_mode & 0o777, 0o755)

    def test_symlink_workspace_is_rejected(self):
        link = self.root / 'link'; link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            DemoService(link)

    def test_run_count_limit_preserves_committed_evidence(self):
        service = DemoService(self.root, storage_limits={'max_runs': 1})
        self.addCleanup(service.close)
        source, _, _ = make_source(self.root, conversation([230]))
        identity = complete(service, capture_id=source)
        before = file_sha256(self.root / identity / 'evidence/capture.pcap')
        with self.assertRaises(StorageLimit):
            service.start(capture_id=source)
        self.assertEqual(len(service.list_runs()), 1)
        self.assertEqual(file_sha256(self.root / identity / 'evidence/capture.pcap'), before)

    def test_byte_budget_rejects_before_another_run_directory(self):
        service = DemoService(self.root, storage_limits={'max_bytes': 131072, 'run_reserve_bytes': 262144})
        self.addCleanup(service.close)
        with self.assertRaises(StorageLimit):
            service.start()
        self.assertEqual(service.list_runs(), [])
        self.assertEqual(list(service.budget.reservations.glob('*.json')), [])

    def test_free_space_floor_prevents_admission(self):
        budget = WorkspaceBudget(self.root)
        with patch('ml.peelsight.storage.shutil.disk_usage', return_value=SimpleNamespace(free=0)):
            with self.assertRaises(StorageLimit):
                budget.reserve()

    def test_capture_count_limit_prevents_process_start(self):
        WorkspaceBudget(self.root, {'max_captures': 1})
        (self.root / 'captures' / ('a' * 32)).mkdir(parents=True, mode=0o700)
        with patch('ml.peelsight.capture._run_capture') as process, self.assertRaises(StorageLimit):
            run_capture(self.root, interface='lo0', duration=1)
        process.assert_not_called()

    def test_server_and_capture_reservations_cannot_overbook_admission(self):
        budget = WorkspaceBudget(self.root, {'max_bytes': 1024**2, 'min_free_bytes': 0,
                                             'run_reserve_bytes': 600000})
        barrier = threading.Barrier(2)

        def reserve(kind):
            barrier.wait(timeout=5)
            try:
                return budget.reserve(kind=kind, amount=600000)
            except StorageLimit:
                return None

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(reserve, ['server', 'capture']))
        self.assertEqual(sum(result is not None for result in results), 1)
        for result in results:
            if result is not None:
                result.close()

    def test_recovery_releases_only_matching_admission_metadata(self):
        budget = WorkspaceBudget(self.root)
        server = budget.reserve(kind='server', amount=4096)
        capture = budget.reserve(kind='capture', amount=4096)
        # reset requires its caller to hold the corresponding existing writer lock.
        from ml.pipeline.persistence import WorkspaceLock
        with WorkspaceLock(self.root):
            budget.reset('server')
        self.assertFalse((budget.reservations / (server.identity + '.json')).exists())
        self.assertTrue((budget.reservations / (capture.identity + '.json')).exists())
        capture.close()

    def test_source_ownership_is_private_and_cannot_be_reassigned(self):
        directory = self.root / 'source'; directory.mkdir(mode=0o700)
        assign_source(directory, 'alice')
        self.assertEqual(source_owner(directory), 'alice')
        self.assertEqual((directory / 'owner.json').stat().st_mode & 0o777, 0o600)
        with self.assertRaises(PermissionError):
            assign_source(directory, 'bob')

    def test_world_readable_account_file_is_rejected(self):
        path = self.root / 'users.json'
        path.write_text('{}'); path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'private'):
            Accounts(self.root, path)


if __name__ == '__main__':
    unittest.main()
