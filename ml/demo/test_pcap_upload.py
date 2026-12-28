"""Synthetic loopback coverage for bounded, authenticated PCAP upload."""

from contextlib import closing
from hashlib import sha256
import http.client
import json
from pathlib import Path
import socket
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import patch

from scapy.all import wrpcap

from ml.demo.server import DemoHTTPServer, UPLOAD_PATH
from ml.demo.service import DemoService, UPLOAD_MANIFEST, UPLOAD_SCHEMA
from ml.demo.test_demo import review_inputs
from ml.peelsight.access import credentials_header, password_record, save_json
from ml.peelsight.capture import MAX_BYTES, MAX_PACKETS
from ml.peelsight.test_capture import pcap_bytes
from ml.peelsight.test_capture_http import conversation
from ml.peelsight.backup import _health


PASSWORD = 'synthetic-upload-test-secret'


class UploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.accounts = {name: password_record(PASSWORD, role) for name, role in
                        (('owner', 'analyst'), ('other', 'analyst'), ('viewer', 'viewer'), ('admin', 'admin'))}

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='peelsight-upload-test-')
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.service = DemoService(self.workspace, storage_limits={'max_captures': 10})
        self.addCleanup(self.service.close)
        users_file = self.workspace / 'test-users.json'
        save_json(users_file, dict(schema_version='peelsight-users-v1', users=self.accounts))
        self.server = DemoHTTPServer(0, self.service, users_file=users_file)
        self.addCleanup(self.server.server_close)
        worker = Thread(target=self.server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.server.shutdown)

    def request(self, path, body=None, *, user='owner', csrf=True, headers=None, short=False):
        headers = dict(headers or {})
        if user:
            authorization = credentials_header(dict(username=user, password=PASSWORD))
            headers.setdefault('Authorization', authorization)
            if body is not None and csrf:
                headers.setdefault('X-PeelSight-Token',
                                   self.server.auth.csrf(self.server.auth.authenticate(authorization)))
        if isinstance(body, dict):
            headers.setdefault('Content-Type', 'application/json')
            body = json.dumps(body)
        elif body is not None:
            headers.setdefault('Content-Type', 'application/octet-stream')
        with closing(http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=15)) as client:
            client.request('GET' if body is None else 'POST', path, body=body, headers=headers)
            if short:
                client.sock.shutdown(socket.SHUT_WR)
            response = client.getresponse()
            return response.status, json.loads(response.read())

    def upload(self, body, **options):
        return self.request(UPLOAD_PATH, body, **options)

    def captures(self):
        return list((self.workspace / 'uploads').glob('*'))

    def assert_error(self, response, status, code):
        actual, data = response
        self.assertEqual(actual, status, data)
        self.assertEqual(data['code'], code)
        self.assertNotIn(str(self.workspace), str(data))

    def test_auth_write_role_csrf_and_origin_before_intake(self):
        for options, status, code in [
            ({'user': None}, 401, 'authentication_required'),
            ({'user': 'viewer'}, 403, 'forbidden'),
            ({'csrf': False}, 403, 'csrf_invalid'),
            ({'headers': {'Origin': 'http://example.invalid'}}, 403, 'forbidden'),
        ]:
            with self.subTest(code=code):
                self.assert_error(self.upload(pcap_bytes(), **options), status, code)
        self.assertEqual(self.captures(), [])

    def test_header_and_declared_size_guards(self):
        self.assert_error(self.upload(b''), 400, 'empty_upload')
        self.assert_error(self.upload(b'', headers={'Content-Length': str(MAX_BYTES + 1)}),
                          413, 'upload_too_large')
        self.assert_error(self.upload(b'', headers={'Content-Type': 'application/json'}),
                          415, 'unsupported_media_type')
        self.assert_error(self.upload(b'', headers={'Content-Encoding': 'gzip'}),
                          415, 'unsupported_media_type')
        self.assert_error(self.upload(b'', headers={'Transfer-Encoding': 'chunked'}),
                          400, 'invalid_request')
        self.assert_error(self.request(UPLOAD_PATH + '?filename=/untrusted', b''),
                          400, 'invalid_request')
        self.assertEqual(self.captures(), [])

    def test_unsafe_upload_directory_returns_redacted_storage_error(self):
        uploads = self.workspace / 'uploads'
        uploads.mkdir()
        uploads.chmod(0o755)
        self.assert_error(self.upload(pcap_bytes()), 500, 'storage_failed')
        self.assertEqual(self.captures(), [])

    def test_invalid_owner_is_indistinguishable_from_missing_upload(self):
        missing = {'capture_id': 'upload:' + '0' * 32}
        expected = self.request('/api/runs', missing, user='other')
        self.assertEqual(expected[0], 404)
        status, receipt = self.upload(pcap_bytes())
        self.assertEqual(status, 201, receipt)
        source = {'capture_id': receipt['capture_id']}
        self.assertEqual(self.request('/api/runs', source, user='other'), expected)
        directory, = self.captures()
        owner = directory / 'owner.json'
        owner.write_text('{}')
        for state in ('malformed', 'missing'):
            with self.subTest(state=state), patch.object(self.service, '_uploaded_source') as reader:
                for user in ('other', 'owner', 'admin'):
                    self.assertEqual(self.request('/api/runs', source, user=user), expected)
                    self.assertNotIn(receipt['capture_id'],
                                     str(self.request('/api/bootstrap', user=user)[1]))
                reader.assert_not_called()
            owner.unlink(missing_ok=True)

    def test_packet_cap_and_unsupported_or_truncated_captures(self):
        header, packet = pcap_bytes()[:24], pcap_bytes()[24:]
        for raw, status, code in [
            (header, 422, 'empty_capture'),
            (b'\x0a\x0d\x0d\x0a' + b'0' * 24, 422, 'invalid_pcap'),
            (pcap_bytes(linktype=999), 422, 'invalid_pcap'),
            (pcap_bytes()[:-1], 422, 'invalid_pcap'),
            (pcap_bytes(wire=61), 422, 'invalid_pcap'),
            (header + packet * (MAX_PACKETS + 1), 413, 'packet_limit_exceeded'),
        ]:
            with self.subTest(code=code, bytes=len(raw)):
                previous = set(self.captures())
                self.assert_error(self.upload(raw), status, code)
                directory, = set(self.captures()) - previous
                self.assertEqual((directory / 'capture.pcap.partial').read_bytes(), raw)
                self.assertFalse((directory / UPLOAD_MANIFEST).exists())
                self.assertEqual(json.loads((directory / 'failure.json').read_bytes())['code'], code)

    def test_short_body_retained_but_cannot_start(self):
        raw = pcap_bytes()[:30]
        self.assert_error(self.upload(raw, headers={'Content-Length': str(len(raw)+1)}, short=True),
                          400, 'incomplete_upload')
        directory, = self.captures()
        self.assertEqual((directory / 'capture.pcap.partial').read_bytes(), raw)
        capture = 'upload:' + directory.name
        self.assertEqual(self.request('/api/runs', {'capture_id': capture})[0], 400)
        catalog = self.request('/api/bootstrap')[1]['captures']
        self.assertFalse(next(row for row in catalog if row['id'] == capture)['available'])
        self.assertNotIn(capture, str(self.request('/api/bootstrap', user='other')[1]))

    def test_quota_counts_failed_and_successful_sources(self):
        self.assertEqual(self.upload(pcap_bytes())[0], 201)
        for _ in range(9):
            self.assert_error(self.upload(b'invalid'), 422, 'invalid_pcap')
        self.assert_error(self.upload(pcap_bytes()), 507, 'storage_pressure')
        self.assertEqual(len(self.captures()), 10)

    def test_owner_and_workspace_bound_post_upload(self):
        raw = pcap_bytes()
        code, result = self.upload(raw, headers={'Content-Disposition': 'attachment; filename="../../foreign"'})
        self.assertEqual(code, 201, result)
        source = result['capture_id']
        self.assertRegex(source, r'^upload:[a-f0-9]{32}$')
        directory, = self.captures()
        self.assertEqual({f.name for f in directory.iterdir()}, {'owner.json', UPLOAD_MANIFEST, 'capture.pcap'})
        self.assertEqual((directory / 'capture.pcap').read_bytes(), raw)
        self.assertEqual((directory / 'capture.pcap').stat().st_mode & 0o777, 0o400)
        self.assertEqual(result['sha256'], sha256(raw).hexdigest())
        self.assertNotIn(source, str(self.request('/api/bootstrap', user='other')[1]))
        self.assertEqual(self.request('/api/runs', {'capture_id': source}, user='other')[0], 404)
        with tempfile.TemporaryDirectory(prefix='peelsight-upload-other-') as second:
            other = DemoService(second)
            try:
                with self.assertRaises(KeyError):
                    other.start(capture_id=source)
            finally:
                other.close()

    def test_successful_upload_run_review_report_and_recovery(self):
        packets = conversation([530] * 5)
        capture_path = self.workspace / 'synthetic-fixture.pcap'
        wrpcap(str(capture_path), packets)
        raw = capture_path.read_bytes()
        capture_path.unlink()
        status, receipt = self.upload(raw)
        self.assertEqual(status, 201, receipt)
        self.assertEqual(receipt['packet_count'], len(packets))
        code, job = self.request('/api/runs', {'capture_id': receipt['capture_id']})
        self.assertEqual(code, 202, job)
        path = '/api/runs/' + job['run_id']
        deadline = time.monotonic() + 30
        while self.request(path+'/status')[1]['status'] == 'running':
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.02)
        status, view = self.request(path)
        self.assertEqual(status, 200, view)
        self.assertEqual(len(view['incidents']), 1)
        manifest = view['source_provenance']['manifest']
        self.assertEqual(manifest['schema_version'], UPLOAD_SCHEMA)
        self.assertEqual(manifest['sha256'], sha256(raw).hexdigest())
        self.assertNotIn('tcpdump_version', manifest)
        self.assertNotIn(str(self.workspace), str(view))
        self.assertEqual(self.request(path, user='other')[0], 404)
        self.assertEqual(self.request(path+'/review', review_inputs(view, reviewer='owner'))[0], 201)
        self.assertEqual(self.request(path+'/report', {})[0], 200)
        status, report = self.request(path+'/report')
        self.assertEqual(status, 200)
        self.assertIn('download_notice', report)
        # Simulate the operator relocating the original source; retained run
        # evidence and receipt still validate independently after restart.
        self.service.close()
        self.assertEqual(_health(self.workspace, users_file=self.workspace / 'test-users.json'),
                         {'runs': 1, 'incidents': 1})
        directory, = self.captures()
        directory.rename(self.workspace / 'relocated-source')
        reopened = DemoService(self.workspace)
        try:
            self.assertEqual(reopened.status(job['run_id'])['status'], 'ready')
            self.assertEqual(reopened.view(job['run_id'])['source_provenance']['manifest'], manifest)
        finally:
            reopened.close()

    def test_tamper_or_failed_analysis_preserves_upload(self):
        raw = pcap_bytes()
        status, receipt = self.upload(raw)
        self.assertEqual(status, 201, receipt)
        source = receipt['capture_id']
        directory, = self.captures()
        with patch('ml.demo.service.evidence_run', side_effect=ValueError('synthetic analysis failure')):
            code, job = self.request('/api/runs', {'capture_id': source})
            self.assertEqual(code, 202, job)
            deadline = time.monotonic() + 10
            path = '/api/runs/' + job['run_id'] + '/status'
            while (status := self.request(path)[1]['status']) == 'running':
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.02)
        self.assertEqual(status, 'failed')
        self.assertEqual((directory / 'capture.pcap').read_bytes(), raw)
        self.assertTrue((self.workspace / job['run_id'] / 'source-manifest.json').exists())
        pcap = directory / 'capture.pcap'
        pcap.chmod(0o600)
        pcap.write_bytes(pcap_bytes(timestamps=[(2, 123)]))
        pcap.chmod(0o400)
        self.assertEqual(self.request('/api/runs', {'capture_id': source})[0], 400)
