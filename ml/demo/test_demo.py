"""Real fixture/API regression; no training, model loads or external services."""

import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from ml.demo.service import DemoService, Conflict, STAGES
from ml.demo.server import DemoHTTPServer
from ml.pipeline.store import file_sha256
from ml.peelsight.access import credentials_header, load_credentials


def completed(service, **options):
    job = service.start(**options)
    deadline = time.monotonic() + 60
    while service.status(job['run_id'])['status'] == 'running':
        if time.monotonic() > deadline:
            raise AssertionError('Offline fixture analysis timed out')
        time.sleep(.02)
    result = service.status(job['run_id'])
    if result['status'] != 'ready':
        raise AssertionError(result)
    return result


def review_inputs(view, decision='needs_more_evidence', reviewer='fictional-test-reviewer'):
    target = view['review_target']
    return dict(decision=decision, reviewer=reviewer,
                rationale='Offline demonstration; observed failures do not establish intent.',
                expected_target_sha256=target['target_sha256'], mapping_id=target['target']['mapping_id'],
                expected_latest_review_id=view['latest_review_id'])


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='nids-dashboard-test-')
        self.addCleanup(self.temp.cleanup)
        self.service = DemoService(self.temp.name)
        self.addCleanup(self.service.close)

    def test_complete_workflow_twice_and_restart_preserves_results(self):
        fingerprints, identities = [], []
        for _ in range(2):
            job = completed(self.service)
            identity = job['run_id']
            self.assertEqual(tuple(job['stages']), STAGES)
            view = self.service.view(identity)
            investigation = view['investigation']
            sections = view['presentation']['sections']
            self.assertEqual(len(investigation['alerts']), 2)
            self.assertEqual(len(investigation['sessions']), 5)
            self.assertEqual(len(sections['observables']['data']['candidates']), 16)
            self.assertEqual(len(sections['timeline']['data']['entries']), 22)
            self.assertTrue(investigation['integrity']['verified'])
            self.assertEqual(investigation['ml']['status'], 'pcap_unvalidated')
            self.assertFalse(investigation['ml']['inference_attempted'])
            self.assertEqual(sections['analyst_reviews']['data']['history'], [])
            self.assertIsNone(sections['response_recommendations']['data'])
            with self.assertRaises(Conflict): self.service.report(identity)
            with self.assertRaises(Conflict): self.service.export(identity, 'json')
            timeline = sections['timeline']['data']
            self.assertTrue(any(e['timing']['state'] == 'session_start_bound' for e in timeline['entries']))
            self.assertTrue(any(r['relation'].startswith('indeterminate') for r in timeline['pairwise_ordering']))
            target = review_inputs(view)
            wrong = dict(target, expected_target_sha256='wrong')
            with self.assertRaises(ValueError): self.service.review(identity, **wrong)
            result = self.service.review(identity, **target)
            self.assertFalse(result['execution_authorized'])
            with self.assertRaises(Conflict): self.service.review(identity, **target)
            job = self.service.report(identity)
            self.assertEqual(job['audit']['cross_stage_validation'], 'passed')
            self.assertEqual(job['audit']['counts']['recommendations'], 3)
            self.assertEqual(job['audit']['counts']['analyst_reviews'], 1)
            model = json.loads(self.service.export(identity, 'json'))
            self.assertEqual(model['execution_status'], 'not_executed')
            self.assertIn('## Observed facts', self.service.export(identity, 'markdown'))
            # Reload/repeated generation cannot append reviews or rewrite reports.
            before = {str(p):file_sha256(p) for p in Path(self.temp.name).rglob('*') if p.is_file()}
            self.assertEqual(self.service.report(identity), job)
            self.assertEqual(before, {str(p):file_sha256(p) for p in Path(self.temp.name).rglob('*') if p.is_file()})
            fingerprints.append(job['audit']['substantive_sha256'])
            identities.append(job['audit']['stable_ids'])
        self.assertEqual(fingerprints[0], fingerprints[1])
        self.assertEqual(identities[0], identities[1])
        self.service.close()  # Restart releases the old process's workspace lock.
        other = DemoService(self.temp.name)
        try:
            self.assertEqual(len(other.list_runs()), 2)
            self.assertEqual(other.report(identity), job)
            self.assertEqual(json.loads(other.export(identity, 'json')), model)
        finally:
            other.close()

    def test_review_options_remain_judgments_and_invalidate_prior_report(self):
        job = completed(self.service)
        identity = job['run_id']
        for decision in ('approved', 'rejected', 'needs_more_evidence'):
            view = self.service.view(identity)
            result = self.service.review(identity, **review_inputs(view, decision))
            self.assertEqual(result['decision'], decision)
            self.assertFalse(result['executed'])
            self.assertIsNone(self.service.status(identity)['report_id'])
            with self.assertRaises(Conflict): self.service.export(identity, 'markdown')
            view = self.service.view(identity)
            mapping = view['presentation']['sections']['attack_mappings']['data']['mappings'][0]
            self.assertEqual(mapping['status'], 'candidate')
            self.assertFalse(mapping['confirmation']['satisfied'])
        self.assertEqual(len(view['presentation']['sections']['analyst_reviews']['data']['history']), 3)

    def test_provider_unavailable_is_preserved_not_fabricated(self):
        job = completed(self.service, ai_mode='unavailable')
        view = self.service.view(job['run_id'])
        self.assertEqual(view['presentation']['sections']['ai_analysis']['data']['status'], 'unavailable')
        self.assertEqual(view['presentation']['sections']['analysis']['data']['completion_status'], 'generated')

    def test_capture_catalog_and_boundaries(self):
        self.assertTrue(self.service.catalog()[0]['available'])
        with self.assertRaises(ValueError): self.service.start(capture_id='/tmp/not-a-catalog-capture')
        with self.assertRaises(ValueError): self.service.start(ai_mode='real-llm')
        with patch('ml.demo.service.file_sha256', return_value='changed'):
            with self.assertRaises(ValueError): self.service.start()
        with self.assertRaises(KeyError): self.service.status('../other')
        with self.assertRaises(ValueError): self.service.export('0'*32, 'html')

    def test_failure_and_interrupted_artifacts_are_not_accepted(self):
        gate = threading.Event()
        def fail(*args):
            gate.wait(5)
            raise ValueError('Explicit fixture failure')
        with patch('ml.demo.service.evidence_run', side_effect=fail):
            job = self.service.start()
            with self.assertRaises(Conflict): self.service.start()
            with self.assertRaises(Conflict): self.service.view(job['run_id'])
            gate.set()
            deadline = time.monotonic()+10
            while self.service.status(job['run_id'])['status'] == 'running' and time.monotonic()<deadline: time.sleep(.02)
        self.assertEqual(self.service.status(job['run_id'])['status'], 'failed')
        self.assertIn('Explicit fixture failure', self.service.status(job['run_id'])['error'])
        with self.service.lock:
            job.update(status='running')
            self.service._write(job)
        self.service.close()
        other = DemoService(self.temp.name)
        try:
            self.assertEqual(other.status(job['run_id'])['status'], 'interrupted')
            with self.assertRaises(Conflict): other.view(job['run_id'])
        finally:
            other.close()


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='nids-dashboard-http-')
        self.service = DemoService(self.temp.name)
        self.server = DemoHTTPServer(0, self.service)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.service.close()
        self.temp.cleanup()

    def request(self, path, body=None, **headers):
        client = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=30)
        try:
            headers.setdefault('Authorization', credentials_header(load_credentials(self.server.auth.local_credentials)))
            client.request('GET' if body is None else 'POST', path, body=body, headers=headers)
            response = client.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            client.close()

    def test_run_paths_stay_in_private_store(self):
        from ml.demo.test_intake import make_source
        from ml.pipeline.test_offline import conversation
        from ml.pipeline.store import DirectoryStore
        from ml.peelsight.access import password_record, private_json, save_json

        root = self.service.directory
        source, directory, manifest = make_source(root, conversation([530] * 5))
        owner = self.server.auth.authenticate(credentials_header(load_credentials(self.server.auth.local_credentials)))
        identity = completed(self.service, capture_id=source, principal=owner)['run_id']
        evidence = root / identity / 'evidence'
        store = DirectoryStore(evidence)
        original = store.load()
        self.assertEqual(original['capture']['original_path'], str(directory / 'capture.pcap'))
        def hashes():
            return {p.name: file_sha256(p) for p in evidence.iterdir() if p.is_file()}
        before = hashes()
        url = '/api/runs/' + identity
        status, _, data = self.request(url)
        self.assertEqual(status, 200)
        self.assertFalse(str(root) in data.decode())
        self.assertFalse(b'original_path' in data)
        self.assertEqual(json.loads(data)['capture_evidence']['capture']['sha256'], manifest['sha256'])
        self.assertEqual(store.load(), original)
        self.assertEqual(hashes(), before)
        other = dict(username='other', password='test-only-other-password')
        config = private_json(self.server.auth.path)
        config['users']['other'] = password_record(other['password'])
        save_json(self.server.auth.path, config)
        self.assertEqual(self.request(url, Authorization=credentials_header(other))[0], 404)

    def test_assets_bootstrap_and_request_guards(self):
        for path in ('/', '/style.css', '/app.js', '/theme.js'):
            status, headers, data = self.request(path)
            self.assertEqual(status, 200)
            self.assertIn('Content-Security-Policy', headers)
            self.assertTrue(data)
        status, _, data = self.request('/api/bootstrap')
        self.assertEqual(status, 200)
        bootstrap = json.loads(data)
        self.assertEqual(bootstrap['runs'], [])
        self.assertEqual(len(bootstrap['captures']), 1)
        headers = {'Content-Type':'application/json', 'X-Demo-Token':bootstrap['token']}
        self.assertEqual(self.request('/api/runs', '{}')[0], 403)
        self.assertEqual(self.request('/api/runs', '{}', **headers, Origin='https://other.example')[0], 403)
        self.assertEqual(self.request('/api/bootstrap', Host='attacker.example')[0], 403)
        for data in ('[]','null','{bad','{"ai_mode":NaN}','{"unknown":true}'):
            self.assertEqual(self.request('/api/runs', data, **headers)[0], 400)
        self.assertEqual(self.request('/../../CLAUDE.md')[0], 404)
        # A value that is not a run ID is an unknown run, in every form the dashboard can send it.
        for path in ('/api/runs/not-a-run/status', '/api/runs/a%2Fb/status', '/api/runs/%EF%BF%BD',
                     '/api/runs/%EF%BF%BD/report?format=json'):
            self.assertEqual(self.request(path)[0], 404, path)

    def test_product_session_header_and_legacy_compatibility(self):
        token = json.loads(self.request('/api/bootstrap')[2])['token']
        payload = '{"capture_id":"not-in-catalog"}'
        common = {'Content-Type': 'application/json'}
        # Valid tokens reach ordinary catalog validation, not permission failure.
        for name in ('X-PeelSight-Token', 'X-Demo-Token'):
            self.assertEqual(self.request('/api/runs', payload, **common, **{name: token})[0], 400)
        self.assertEqual(self.request('/api/runs', payload, **common,
            **{'X-PeelSight-Token': token, 'X-Demo-Token': token})[0], 400)
        self.assertEqual(self.request('/api/runs', payload, **common,
            **{'X-PeelSight-Token': token, 'X-Demo-Token': 'different'})[0], 403)

    def test_real_http_workflow(self):
        token = json.loads(self.request('/api/bootstrap')[2])['token']
        headers = {'Content-Type':'application/json', 'X-Demo-Token':token}
        status, _, data = self.request('/api/runs', '{"capture_id":"ftp-validation"}', **headers)
        self.assertEqual(status, 202)
        identity = json.loads(data)['run_id']
        deadline=time.monotonic()+60
        while True:
            job=json.loads(self.request(f'/api/runs/{identity}/status')[2])
            if job['status'] != 'running': break
            self.assertLess(time.monotonic(),deadline)
            time.sleep(.05)
        self.assertEqual(job['status'], 'ready')
        status,_,data=self.request(f'/api/runs/{identity}')
        self.assertEqual(status,200)
        view=json.loads(data)
        payload=json.dumps(review_inputs(view, reviewer='operator'))
        self.assertEqual(self.request(f'/api/runs/{identity}/review',payload,**headers)[0],201)
        self.assertEqual(self.request(f'/api/runs/{identity}/review',payload,**headers)[0],409)
        status,_,data=self.request(f'/api/runs/{identity}/report','{}',**headers)
        self.assertEqual(status,200)
        self.assertEqual(json.loads(data)['audit']['cross_stage_validation'],'passed')
        report_id = json.loads(data)['report_id']
        run = self.service.directory / identity
        snapshot = run / 'incidents' / f"report-v1-{report_id.split(':')[1]}.json"
        private = snapshot.read_bytes()
        source = json.loads(private)['record']['evidence']['capture']['original_path']
        for response in (data, self.request(f'/api/runs/{identity}')[2],
                         self.request(f'/api/runs/{identity}/status')[2], self.request('/api/bootstrap')[2]):
            self.assertFalse(str(self.service.directory) in response.decode())
        for format in ('markdown','json'):
            status,h,data=self.request(f'/api/runs/{identity}/report?format={format}')
            self.assertEqual(status,200)
            self.assertIn('attachment;',h['Content-Disposition'])
            self.assertIn(b'Path-redacted presentation', data)
            self.assertNotIn(b'original_path', data)
            self.assertNotIn(source.encode(), data)
            self.assertNotIn(str(run).encode(), data)
            self.assertIn(report_id.encode(), data)
            self.assertEqual(snapshot.read_bytes(), private)


if __name__ == '__main__':
    unittest.main()
