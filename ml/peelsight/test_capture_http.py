"""Existing HTTP routes consume acquired sources and select actual incidents."""

import http.client
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import subprocess

from scapy.all import Ether, IP, UDP, wrpcap

from ml.demo.server import DemoHTTPServer
from ml.demo.service import DemoService
from ml.demo.test_intake import make_source
from ml.peelsight.capture_intake import IntakeError, _request, check_service, submit_source
from ml.peelsight import capture, capture_intake
from ml.peelsight.test_capture import FakeClock, FakeProcess
from ml.peelsight.access import credentials_header, load_credentials
from ml.pipeline.test_offline import conversation


class CaptureHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-capture-http-')
        self.root = Path(self.temp.name).resolve()
        self.service = DemoService(self.root)
        self.server = DemoHTTPServer(0, self.service)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f'http://127.0.0.1:{self.server.server_port}'

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.service.close()
        self.temp.cleanup()

    def request(self, path, body=None):
        client = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=60)
        try:
            headers = {'Content-Type': 'application/json', 'X-PeelSight-Token': self.server.token}
            headers['Authorization'] = credentials_header(load_credentials(self.server.auth.local_credentials))
            client.request('GET' if body is None else 'POST', path,
                           body=None if body is None else json.dumps(body), headers=headers)
            response = client.getresponse()
            return response.status, json.loads(response.read())
        finally:
            client.close()

    def completed(self, source):
        result = submit_source(self.root, source.split(':')[1], server=self.url)
        deadline = time.monotonic() + 60
        while self.service.status(result['run_id'])['status'] == 'running':
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)
        self.assertEqual(self.service.status(result['run_id'])['status'], 'ready')
        return result['run_id']

    def test_local_submission_does_not_follow_redirects_with_session_token(self):
        def redirect(handler):
            handler.send_response(302)
            handler.send_header('Location', 'http://remote.invalid/receive')
            handler.send_header('Content-Length', '0')
            handler.end_headers()
        with patch.object(self.server.RequestHandlerClass, 'do_POST', redirect):
            with self.assertRaisesRegex(IntakeError, 'redirects are disabled'):
                _request(self.url+'/api/runs', body={}, token='private-local-session')

    def test_bounded_capture_process_seam_runs_cli_to_existing_soc_over_http(self):
        packets = conversation([530]*5)
        fixture = self.root/'disposable-input.pcap'
        wrpcap(str(fixture), packets)
        raw = fixture.read_bytes()
        clock = FakeClock()
        real_capture = capture.run_capture
        def metadata(command, **kwargs):
            text = 'tcpdump test seam\n' if '--version' in command else '1.test0 [Up]\n'
            return subprocess.CompletedProcess(command, 0, text, '')
        def process(command, **kwargs):
            child = FakeProcess(command, data=raw, **kwargs)
            child.count = len(packets)
            return child
        def acquire(workspace, **kwargs):
            return real_capture(workspace, command_runner=metadata, process_factory=process,
                                clock=clock, sleep=clock.sleep, **kwargs)
        output = io.StringIO()
        with patch.object(capture.shutil, 'which', return_value='/test/tcpdump'), \
             patch.object(capture_intake, 'run_capture', side_effect=acquire), \
             redirect_stdout(output), redirect_stderr(io.StringIO()):
            result = capture_intake.main(['--workspace', str(self.root), '--server', self.url,
                                          '--interface', 'test0', '--duration', '.1'])
        self.assertEqual(result, 0)
        receipt = json.loads(output.getvalue())
        deadline = time.monotonic()+60
        while self.service.status(receipt['run_id'])['status'] == 'running':
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)
        status, view = self.request('/api/runs/'+receipt['run_id'])
        self.assertEqual(status, 200)
        self.assertEqual(view['job']['status'], 'ready')
        self.assertEqual(len(view['incidents']), 1)
        self.assertEqual(view['source_provenance']['manifest']['interface'], 'test0')
        self.assertEqual(view['source_provenance']['manifest']['sha256'], receipt['capture_sha256'])
        self.assertEqual(view['capture_evidence']['ml']['status'], 'pcap_unvalidated')

    def test_cli_submission_zero_incident_and_retry_through_real_http(self):
        packet = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')/IP(src='192.0.2.1', dst='192.0.2.2')/UDP()
        packet.time = 1767225600
        source, _, manifest = make_source(self.root, [packet])
        check_service(self.root, self.url)
        identity = self.completed(source)
        status, view = self.request('/api/runs/' + identity)
        self.assertEqual(status, 200)
        self.assertEqual(view['incidents'], [])
        self.assertIsNone(view['investigation'])
        self.assertEqual(view['capture_evidence']['capture']['sha256'], manifest['sha256'])
        self.assertEqual(view['capture_evidence']['ml']['status'], 'pcap_unvalidated')
        retry = submit_source(self.root, source.split(':')[1], server=self.url)
        self.assertTrue(retry['reused_existing_run'])
        self.assertEqual(retry['run_id'], identity)
        self.assertEqual(len(self.service.list_runs()), 1)
        self.assertEqual(self.request('/api/runs/'+identity+'/report', {})[0], 409)

    def test_multiple_incident_queries_reviews_and_exports_stay_isolated(self):
        first = conversation([530]*5, port=41000)
        second = conversation([530]*5, port=42000)
        for packet in second:
            packet[IP].src = '192.0.2.3' if packet[IP].src == '192.0.2.1' else '192.0.2.4'
            packet[IP].dst = '192.0.2.4' if packet[IP].dst == '192.0.2.2' else '192.0.2.3'
        source, _, _ = make_source(self.root, first+second)
        identity = self.completed(source)
        status, view = self.request('/api/runs/'+identity)
        self.assertEqual(status, 200)
        self.assertEqual(len(view['incidents']), 2)
        selected = view['incidents'][1]['incident_id']
        query = '?incident_id=' + selected
        status, view = self.request('/api/runs/'+identity+query)
        self.assertEqual(status, 200)
        self.assertEqual(view['investigation']['incident']['incident_id'], selected)
        target = view['review_target']
        body = dict(decision='needs_more_evidence', reviewer='operator',
                    rationale='Disposable test exchanges; intent unknown.',
                    expected_target_sha256=target['target_sha256'],
                    mapping_id=target['target']['mapping_id'], expected_latest_review_id=view['latest_review_id'])
        self.assertEqual(self.request('/api/runs/'+identity+'/review'+query, body)[0], 201)
        status, job = self.request('/api/runs/'+identity+'/report'+query, {})
        self.assertEqual(status, 200)
        self.assertEqual(job['audit']['incident_id'], selected)
        status, report = self.request('/api/runs/'+identity+'/report'+query+'&format=json')
        self.assertEqual(status, 200)
        self.assertEqual(report['incident_id'], selected)
        self.assertEqual(self.request('/api/runs/'+identity+'/report?incident_id='+view['incidents'][0]['incident_id'])[0], 409)
        self.assertEqual(self.request('/api/runs/'+identity+'?incident_id=incident:unknown')[0], 404)
        self.assertEqual(self.request('/api/runs/'+identity+'?incident_id='+selected+'&incident_id='+selected)[0], 400)


if __name__ == '__main__':
    unittest.main()
