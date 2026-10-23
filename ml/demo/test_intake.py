"""Acquired-source intake and incident selection using disposable PCAP evidence.

All packets and acquisition receipts here are explicit test fixtures. These tests
send no network traffic, assign no dataset labels, and load no RF artifacts.
"""

import json
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from scapy.all import Ether, IP, UDP, wrpcap

from ml.demo.service import Conflict, DemoService
from ml.peelsight.capture import SCHEMA, VERSION, inspect_pcap
from ml.pipeline.offline import run as evidence_run
from ml.pipeline.store import file_sha256
from ml.pipeline.test_offline import conversation


def make_source(workspace, packets):
    """Create an explicit synthetic acquisition receipt for integration tests."""
    identity = uuid.uuid4().hex
    directory = Path(workspace) / 'captures' / identity
    directory.mkdir(parents=True)
    pcap = directory / 'capture.pcap'
    wrpcap(str(pcap), sorted(packets, key=lambda p: p.time))
    checksum = file_sha256(pcap)
    manifest = dict(schema_version=SCHEMA, status='complete', source_id=identity,
                    capture_id='capture:sha256:' + checksum, sha256=checksum,
                    bytes=pcap.stat().st_size, file='capture.pcap',
                    limits=dict(duration_seconds=15, packet_limit=100_000, byte_limit=16 * 1024 * 1024),
                    capture_metadata=inspect_pcap(pcap), provenance=dict(adapter_version=VERSION,
                        test_fixture='Synthetic local test receipt; no live acquisition or ML label'),
                    end_reason='duration_limit', started_at='2026-01-01T00:00:00+00:00',
                    ended_at='2026-01-01T00:00:15+00:00', interface='test0',
                    tcpdump_version='test-fixture', command=['test-fixture'])
    path = directory / 'manifest.json'
    path.write_text(json.dumps(manifest, sort_keys=True) + '\n')
    for file in (pcap, path):
        file.chmod(0o444)
    return 'capture:' + identity, directory, manifest


def rewrite_manifest(directory, transform):
    path = directory / 'manifest.json'
    manifest = json.loads(path.read_bytes())
    transform(manifest)
    path.chmod(0o644)
    path.write_text(json.dumps(manifest))
    path.chmod(0o444)


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-intake-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.service = DemoService(self.root)
        self.addCleanup(self.service.close)

    def source(self, packets):
        return make_source(self.root, packets)

    def completed(self, capture):
        job = self.service.start(capture_id=capture)
        deadline = time.monotonic() + 60
        while self.service.status(job['run_id'])['status'] == 'running':
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)
        result = self.service.status(job['run_id'])
        self.assertEqual(result['status'], 'ready', result)
        return result

    @staticmethod
    def review_inputs(view):
        target = view['review_target']
        return dict(decision='needs_more_evidence', reviewer='intake-test-operator',
                    rationale='Disposable test exchanges; malicious intent remains unestablished.',
                    mapping_id=target['target']['mapping_id'],
                    expected_target_sha256=target['target_sha256'],
                    expected_latest_review_id=view['latest_review_id'])

    def test_acquired_source_catalog_provenance_and_repeat_identity(self):
        source_id, directory, manifest = self.source(conversation([530] * 5))
        entry = next(e for e in self.service.catalog() if e['id'] == source_id)
        self.assertTrue(entry['available'])
        self.assertEqual(entry['sha256'], manifest['sha256'])
        self.assertEqual(entry['provenance']['manifest'], manifest)
        original = {p.name: p.read_bytes() for p in directory.iterdir()}
        first = self.completed(source_id)
        view = self.service.view(first['run_id'])
        self.assertEqual(len(view['incidents']), 1)
        self.assertEqual(view['source_provenance'], first['source_provenance'])
        self.assertEqual(view['source_provenance']['manifest_sha256'], file_sha256(directory / 'manifest.json'))
        self.assertEqual(view['capture_evidence']['capture']['sha256'], manifest['sha256'])
        self.assertEqual(view['investigation']['ml']['status'], 'pcap_unvalidated')
        self.assertFalse(view['investigation']['ml']['inference_attempted'])
        self.assertIsNone(view['investigation']['ml']['prediction'])
        second = self.completed(source_id)
        self.assertNotEqual(first['run_id'], second['run_id'])
        self.assertEqual(first['incident_ids'], second['incident_ids'])
        self.assertEqual(original, {p.name: p.read_bytes() for p in directory.iterdir()})

    def test_supported_capture_without_alert_has_observations_not_a_benign_verdict(self):
        source_id, _, _ = self.source(conversation([230]))
        job = self.completed(source_id)
        view = self.service.view(job['run_id'])
        self.assertEqual(view['incidents'], [])
        self.assertIsNone(view['selected_incident_id'])
        for field in ('investigation', 'presentation', 'review_target', 'latest_review_id'):
            self.assertIsNone(view[field])
        self.assertEqual(view['capture_evidence']['summary']['sessions'], 1)
        self.assertEqual(view['capture_evidence']['summary']['rule_alerts'], 0)
        self.assertTrue(view['capture_evidence']['packets'])
        self.assertEqual(view['capture_evidence']['ml']['status'], 'pcap_unvalidated')
        with self.assertRaises(Conflict):
            self.service.report(job['run_id'])
        with self.assertRaises(Conflict):
            self.service.export(job['run_id'], 'json')
        with self.assertRaises(Conflict):
            self.service.review(job['run_id'], decision='approved', reviewer='operator', rationale='test',
                                mapping_id=None, expected_target_sha256='', expected_latest_review_id=None)

    def test_unsupported_capture_is_explicit_and_never_creates_an_incident(self):
        packet = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=12345, dport=54321)
        packet.time = 1767225600
        source_id, _, _ = self.source([packet])
        view = self.service.view(self.completed(source_id)['run_id'])
        self.assertEqual(view['incidents'], [])
        self.assertTrue(any(e['event_type'] == 'unsupported_traffic' for e in view['capture_evidence']['events']))
        self.assertEqual(view['capture_evidence']['ml']['status'], 'pcap_unvalidated')

    def test_multiple_incidents_have_selected_review_and_export_boundaries(self):
        packets = conversation([530] * 5, port=45000)
        more = conversation([530] * 5, port=46000)
        for packet in more:
            if packet[IP].src == '192.0.2.2':
                packet[IP].src = '192.0.2.3'
            if packet[IP].dst == '192.0.2.2':
                packet[IP].dst = '192.0.2.3'
        source_id, _, _ = self.source(packets + more)
        job = self.completed(source_id)
        run_id = job['run_id']
        first, second = job['incident_ids']
        default = self.service.view(run_id)
        self.assertEqual(len(default['incidents']), 2)
        self.assertEqual(default['selected_incident_id'], first)
        view_b = self.service.view(run_id, second)
        self.assertEqual(view_b['investigation']['incident']['incident_id'], second)
        self.assertTrue(set(default['investigation']['incident']['related_session_ids']).isdisjoint(
            view_b['investigation']['incident']['related_session_ids']))
        # A target from another incident cannot be applied merely by changing selection.
        with self.assertRaises(ValueError):
            self.service.review(run_id, incident_id=second, **self.review_inputs(default))
        review_a = self.service.review(run_id, incident_id=first, **self.review_inputs(default))
        self.assertIsNone(self.service.view(run_id, second)['latest_review_id'])
        report_a = self.service.report(run_id, incident_id=first)
        old_report = self.root / run_id / 'incidents' / f"report-v1-{report_a['report_id'].split(':')[1]}.json"
        old_bytes = old_report.read_bytes()
        self.assertEqual(report_a['audit']['incident_id'], first)
        review_b = self.service.review(run_id, incident_id=second, **self.review_inputs(view_b))
        self.assertNotEqual(review_a['review_id'], review_b['review_id'])
        # Existing reporter snapshots cover the whole repository. A new review
        # deliberately invalidates all report navigation; old bytes stay intact.
        self.assertEqual(self.service.status(run_id)['reports'], {})
        self.assertIsNone(self.service.view(run_id, first)['job']['report_id'])
        self.assertEqual(old_report.read_bytes(), old_bytes)
        with self.assertRaises(Conflict):
            self.service.export(run_id, 'json', incident_id=first)
        for incident in (first, second):
            result = self.service.report(run_id, incident_id=incident)
            self.assertEqual(result['audit']['cross_stage_validation'], 'passed')
            self.assertEqual(result['audit']['incident_id'], incident)
            model = json.loads(self.service.export(run_id, 'json', incident_id=incident))
            self.assertEqual(model['incident_id'], incident)
            self.assertEqual(model['sections']['analyst_reviews']['data']['latest_review_id'],
                             review_a['review_id'] if incident == first else review_b['review_id'])
            self.assertEqual(Path(result['audit']['report_paths']['json']).parent.name, incident.split(':')[1])
        self.assertNotEqual(self.service.view(run_id, first)['job']['report_id'],
                            self.service.view(run_id, second)['job']['report_id'])
        with self.assertRaises(KeyError):
            self.service.view(run_id, 'incident:' + '0' * 64)
        with self.assertRaises(KeyError):
            self.service.report(run_id, incident_id='incident:' + '0' * 64)
        with self.assertRaises(KeyError):
            self.service.export(run_id, 'json', incident_id='incident:' + '0' * 64)

    def test_changed_or_incomplete_source_is_not_admitted(self):
        source_id, directory, _ = self.source(conversation([230]))
        (directory / 'capture.pcap').chmod(0o644)
        with (directory / 'capture.pcap').open('ab') as stream:
            stream.write(b'changed')
        (directory / 'capture.pcap').chmod(0o444)
        entry = next(e for e in self.service.catalog() if e['id'] == source_id)
        self.assertFalse(entry['available'])
        with self.assertRaises(ValueError):
            self.service.start(capture_id=source_id)
        (directory / 'manifest.json').unlink()
        self.assertFalse(next(e for e in self.service.catalog() if e['id'] == source_id)['available'])
        with self.assertRaises(ValueError):
            self.service.start(capture_id=source_id)
        with self.assertRaises(ValueError):
            self.service.start(capture_id='capture:../../other')

    def test_manifest_change_after_request_is_rejected_before_evidence(self):
        source_id, directory, _ = self.source(conversation([230]))
        with patch.object(self.service.executor, 'submit'):
            job = self.service.start(capture_id=source_id)
        rewrite_manifest(directory, lambda manifest: manifest.update(interface='changed0'))
        self.service._process(job['run_id'])
        failed = self.service.status(job['run_id'])
        self.assertEqual(failed['status'], 'failed')
        self.assertIn('source changed', failed['error'])
        self.assertFalse((self.root / job['run_id'] / 'evidence').exists())

    def test_manifest_change_during_extraction_is_rejected_with_evidence_retained(self):
        source_id, directory, _ = self.source(conversation([230]))
        def mutate_after_evidence(source, output):
            result = evidence_run(source, output)
            rewrite_manifest(directory, lambda manifest: manifest.update(interface='changed0'))
            return result
        with patch('ml.demo.service.evidence_run', side_effect=mutate_after_evidence):
            job = self.service.start(capture_id=source_id)
            deadline = time.monotonic() + 30
            while self.service.status(job['run_id'])['status'] == 'running':
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.01)
        self.assertEqual(self.service.status(job['run_id'])['status'], 'failed')
        self.assertTrue((self.root / job['run_id'] / 'evidence' / 'manifest.json').exists())
        with self.assertRaises(Conflict):
            self.service.view(job['run_id'])

    def test_retained_receipt_and_raw_copy_survive_original_source_removal(self):
        source_id, directory, manifest = self.source(conversation([230]))
        job = self.completed(source_id)
        receipt = self.root / job['run_id'] / 'source-manifest.json'
        self.assertEqual(file_sha256(receipt), file_sha256(directory / 'manifest.json'))
        self.assertEqual(receipt.stat().st_mode & 0o222, 0)
        shutil.rmtree(directory)
        view = self.service.view(job['run_id'])
        self.assertEqual(view['source_provenance']['manifest'], manifest)
        self.assertEqual(view['capture_evidence']['capture']['sha256'], manifest['sha256'])

    def test_job_provenance_and_retained_receipt_tampering_are_rejected(self):
        source_id, _, _ = self.source(conversation([230]))
        job = self.completed(source_id)
        identity = job['run_id']
        job['source_provenance']['manifest']['interface'] = 'forged0'
        self.service._write(job)
        with self.assertRaisesRegex(ValueError, 'receipt/evidence provenance mismatch'):
            self.service.view(identity)
        # Restoring navigation bytes does not conceal alteration of the receipt.
        receipt = self.root / identity / 'source-manifest.json'
        job['source_provenance']['manifest'] = json.loads(receipt.read_bytes())
        self.service._write(job)
        receipt.chmod(0o644)
        receipt.write_bytes(receipt.read_bytes() + b' ')
        receipt.chmod(0o444)
        with self.assertRaisesRegex(ValueError, 'receipt/evidence provenance mismatch'):
            self.service.view(identity)


if __name__ == '__main__':
    unittest.main()
