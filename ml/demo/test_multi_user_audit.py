"""Controlled-access regressions plus existing single-writer concurrency controls.

Disposable synthetic evidence only; no live traffic, model loading or training.
The fail-closed multi-file failure test documents the retained P1 limitation.
"""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from ml.demo.server import DemoHTTPServer
from ml.demo.service import Conflict, DemoService
from ml.demo.test_intake import make_source
from ml.incidents.repository import IncidentRepository
from ml.pipeline.test_offline import conversation
from ml.peelsight.access import assign_source, credentials_header, load_credentials, password_record, private_json, save_json


class MultiUserAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-multiuser-audit-')
        self.root = Path(self.temp.name)
        self.service = DemoService(self.root)
        self.source, _, _ = make_source(self.root, conversation([530] * 5))
        self.server = DemoHTTPServer(0, self.service)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.service.close()
        self.temp.cleanup()

    def request(self, path, body=None, token=None, credentials=None):
        # Each call is a distinct authenticated connection without shared cookies.
        client = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=90)
        try:
            credentials = credentials or load_credentials(self.server.auth.local_credentials)
            headers = {'Authorization': credentials_header(credentials)}
            if body is not None:
                headers.update({'Content-Type': 'application/json', 'X-PeelSight-Token': token or ''})
            client.request('GET' if body is None else 'POST', path,
                           body=None if body is None else json.dumps(body), headers=headers)
            response = client.getresponse()
            return response.status, dict(response.getheaders()), json.loads(response.read())
        finally:
            client.close()

    def completed(self, identity):
        deadline = time.monotonic() + 60
        while self.service.status(identity)['status'] == 'running':
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)
        self.assertEqual(self.service.status(identity)['status'], 'ready')
        return identity

    def ready(self):
        return self.completed(self.service.start(capture_id=self.source)['run_id'])

    @staticmethod
    def decision(view):
        target = view['review_target']
        return dict(decision='needs_more_evidence', reviewer='caller-chosen-other-analyst',
                    rationale='Disposable audit evidence; malicious intent remains unestablished.',
                    expected_target_sha256=target['target_sha256'],
                    mapping_id=target['target']['mapping_id'],
                    expected_latest_review_id=view['latest_review_id'])

    def parallel(self, action, count=10):
        barrier = threading.Barrier(count)

        def invoke(_):
            barrier.wait(timeout=30)
            return action()

        with ThreadPoolExecutor(max_workers=count) as executor:
            return list(executor.map(invoke, range(count)))

    def test_distinct_accounts_cannot_read_or_mutate_other_runs(self):
        alice = dict(username='alice', password='alice-private-test-password')
        bob = dict(username='bob', password='bob-private-test-password')
        config = private_json(self.server.auth.path)
        config['users'].update(alice=password_record(alice['password']), bob=password_record(bob['password']))
        save_json(self.server.auth.path, config)
        actor = self.server.auth.authenticate(credentials_header(alice))
        assign_source(self.root / 'captures' / self.source.split(':')[1], 'alice')
        identity = self.completed(self.service.start(capture_id=self.source, principal=actor)['run_id'])
        _, _, first = self.request('/api/bootstrap', credentials=alice)
        _, _, second = self.request('/api/bootstrap', credentials=bob)
        self.assertNotEqual(first['token'], second['token'])
        self.assertEqual(second['runs'], [])
        self.assertNotIn(self.source, [row['id'] for row in second['captures']])
        for suffix in ('', '/status', '/report?format=json'):
            self.assertEqual(self.request('/api/runs/' + identity + suffix, credentials=bob)[0], 404)
        status, _, view = self.request('/api/runs/' + identity, credentials=alice)
        self.assertEqual(status, 200)
        body = dict(self.decision(view), reviewer='alice')
        self.assertEqual(self.request('/api/runs/' + identity + '/review', body, second['token'], alice)[0], 403)
        self.assertEqual(self.request('/api/runs/' + identity + '/review', body, second['token'], bob)[0], 404)
        self.assertEqual(self.request('/api/runs/' + identity + '/review',
                                     dict(body, reviewer='bob'), first['token'], alice)[0], 403)
        status, _, review = self.request('/api/runs/' + identity + '/review', body, first['token'], alice)
        self.assertEqual(status, 201)
        self.assertEqual(review['reviewer'], 'alice')
        self.assertEqual(self.request('/api/runs/' + identity + '/report', {}, first['token'], alice)[0], 200)
        self.assertEqual(self.request('/api/runs/' + identity + '/report?format=json', credentials=bob)[0], 404)
        self.assertEqual(self.request('/api/runs/' + identity + '/report?format=json', credentials=alice)[0], 200)

    def test_ten_simultaneous_starts_admit_one_and_reject_nine(self):
        entered, release = threading.Event(), threading.Event()
        original = self.service._process

        def held(identity):
            entered.set()
            if not release.wait(timeout=60):
                raise RuntimeError('Audit worker was not released')
            original(identity)

        def submit():
            try:
                return self.service.start(capture_id=self.source)['run_id']
            except Conflict:
                return 'conflict'

        try:
            with patch.object(self.service, '_process', side_effect=held):
                results = self.parallel(submit)
            self.assertTrue(entered.wait(timeout=5))
            self.assertEqual(results.count('conflict'), 9)
            self.assertEqual(len(self.service.list_runs()), 1)
        finally:
            release.set()
        self.completed(next(result for result in results if result != 'conflict'))

    def test_ten_stale_review_submissions_commit_exactly_once(self):
        identity = self.ready()
        view = self.service.view(identity)
        body = self.decision(view)

        def review():
            try:
                return self.service.review(identity, **body)['review_id']
            except Conflict:
                return 'conflict'

        results = self.parallel(review)
        self.assertEqual(results.count('conflict'), 9)
        repo = IncidentRepository(self.root / identity / 'incidents')
        self.assertEqual(len(repo.load_reviews(view['selected_incident_id'])), 1)
        self.assertEqual(repo.load_response_recommendations(
            view['selected_incident_id'], next(r for r in results if r != 'conflict'))['incident_id'],
            view['selected_incident_id'])

    def test_ten_report_requests_reuse_one_snapshot(self):
        identity = self.ready()
        self.service.review(identity, **self.decision(self.service.view(identity)))
        reports = self.parallel(lambda: self.service.report(identity)['report_id'])
        self.assertEqual(len(set(reports)), 1)
        self.assertEqual(len(list((self.root / identity / 'incidents').glob('report-v1-*.json'))), 1)
        self.assertEqual(json.loads(self.service.export(identity, 'json'))['report_id'], reports[0])

    def test_ten_http_readers_receive_consistent_evidence(self):
        identity = self.ready()
        responses = self.parallel(lambda: self.request('/api/runs/' + identity))
        self.assertTrue(all(status == 200 for status, _, _ in responses))
        self.assertEqual(len({view['capture_evidence']['capture']['sha256']
                              for _, _, view in responses}), 1)
        self.assertTrue(all(view['job']['status'] == 'ready' for _, _, view in responses))
        self.assertTrue(all(view['capture_evidence']['ml']['status'] == 'pcap_unvalidated'
                            for _, _, view in responses))

    def test_failed_recommendation_write_leaves_review_and_blocks_restart(self):
        identity = self.ready()
        view = self.service.view(identity)
        with patch.object(IncidentRepository, 'save_response_recommendations',
                          side_effect=OSError('injected audit write failure')):
            with self.assertRaisesRegex(OSError, 'injected audit write failure'):
                self.service.review(identity, **self.decision(view))
        repo = IncidentRepository(self.root / identity / 'incidents')
        self.assertEqual(len(repo.load_reviews(view['selected_incident_id'])), 1)
        self.assertEqual(self.service.status(identity)['reports'], {})
        self.service.close()
        with self.assertRaisesRegex(ValueError, 'Workspace recovery refused run'):
            DemoService(self.root)

    def test_server_first_workspace_is_private_with_umask_022(self):
        # The private test parent prevents actual disclosure; inspect child modes.
        previous = os.umask(0o022)
        other = None
        try:
            workspace = self.root / 'server-first'
            other = DemoService(workspace)
            source, directory, _ = make_source(workspace, conversation([530] * 5))
            directory.chmod(0o700)
            identity = other.start(capture_id=source)['run_id']
            deadline = time.monotonic() + 60
            while other.status(identity)['status'] == 'running':
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.01)
            self.assertEqual(other.status(identity)['status'], 'ready')
            self.assertEqual(workspace.stat().st_mode & 0o777, 0o700)
            self.assertEqual((workspace / identity).stat().st_mode & 0o777, 0o700)
            self.assertEqual((workspace / identity / 'evidence/capture.pcap').stat().st_mode & 0o777, 0o600)
            self.assertEqual((workspace / identity / 'job.json').stat().st_mode & 0o777, 0o600)
        finally:
            if other is not None:
                other.close()
            os.umask(previous)


if __name__ == '__main__':
    unittest.main()
