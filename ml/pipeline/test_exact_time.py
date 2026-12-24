"""Synthetic classic PCAP clocks. No live acquisition or sensitive payloads."""
from decimal import Decimal
from pathlib import Path
import struct
import tempfile
import unittest

from ml.detection.pcap_time import epoch_ns, NS
from ml.incidents.correlation import correlate
from ml.incidents.repository import IncidentRepository
from ml.pipeline.offline import process_capture, run
from ml.pipeline.schema import validate
from ml.pipeline.store import DirectoryStore
from ml.pipeline.test_offline import conversation

BASE = 1767225600 * NS


class ExactTimeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / 'fixture.pcap'

    def write(self, frames, times, nano=True):
        # Explicit wire fields avoid any conversion by a fixture writer.
        with self.path.open('wb') as stream:
            magic = 0xa1b23c4d if nano else 0xa1b2c3d4
            stream.write(struct.pack('<IHHIIII', magic, 2, 4, 0, 0, 65535, 1))
            for frame, stamp in zip(frames, times, strict=True):
                sec, fraction = divmod(stamp, NS)
                payload = bytes(frame)
                stream.write(struct.pack('<IIII', sec, fraction if nano else fraction // 1000,
                                         len(payload), len(payload)))
                stream.write(payload)

    def test_resolution_replay_and_order(self):
        for nano, spacing in ((False, 1000), (True, 1)):
            with self.subTest(nano=nano):
                frames = conversation([530] * 5)
                times = [BASE + i * spacing for i in range(25)]
                self.write(frames, times, nano)
                evidence = self.root / f'evidence-{spacing}'
                bundle = run(self.path, evidence)
                self.assertEqual(bundle, DirectoryStore(evidence).load())
                self.assertEqual(bundle, process_capture(self.path))
                self.assertEqual(bundle['capture']['timestamp_resolution'],
                                 'nanoseconds' if nano else 'microseconds')
                self.assertEqual(bundle['summary']['attempts'], 5)
                self.assertEqual([e['detection_name'] for e in bundle['events']
                                  if e['category'] == 'rule_alert'], ['FTP_PASS_FAILURE_BURST_V1'])
                self.assertEqual([p['timestamp_epoch_ns'] for p in bundle['packets']], times)
                self.assertEqual([epoch_ns(p['timestamp']) for p in bundle['packets']], times)
                for i, p in enumerate(bundle['packets'], start=1):
                    self.assertTrue(p['packet_ref'].endswith(f'#packet={i}'))
                    self.assertEqual(len(p['timestamp_epoch_seconds'].split('.')[1]), 9 if nano else 6)
                replies = [e for e in bundle['events'] if e['event_type'] == 'ftp_authentication_attempt']
                expected = times[6:23:4]
                self.assertEqual([epoch_ns(e['timestamp']) for e in replies], expected)
                self.assertEqual([int(Decimal(e['original_timestamp']) * NS) for e in replies], expected)
                repo = IncidentRepository.create(evidence, self.root / f'incidents-{spacing}')
                incident, = repo.list_incidents()
                self.assertEqual(epoch_ns(incident['observed_start']), times[0])
                self.assertEqual(epoch_ns(incident['observed_end']), times[-1])
                identity = incident['incident_id']
                observables = repo.save_observables(identity)
                values = [v for v in observables['candidates'] if v['observable_type'] == 'ftp_reply_code']
                self.assertEqual(epoch_ns(values[0]['first_observed']), expected[0])
                self.assertEqual(epoch_ns(values[0]['last_observed']), expected[-1])
                repo.save_timeline(identity)
                entries = repo.load_timeline(identity)['entries']
                self.assertEqual([epoch_ns(e['timing']['timestamp']) for e in entries
                                  if e['event_type'] == 'ftp_authentication_attempt'], expected)

    def test_single_session_reply_boundary(self):
        for delta in (0, 1, -1, 1000):
            with self.subTest(delta_ns=delta):
                frames = conversation([530] * 5)
                times = [BASE + 100_000_000 + (i - 6) * 15 * NS // 4 for i in range(25)]
                times[22] += delta
                self.write(frames, times)
                result = run(self.path, self.root / f'evidence-{delta}')
                self.assertEqual(result['summary']['attempts'], 5)
                self.assertEqual(result['summary']['rule_alerts'], int(delta <= 0))
                self.assertEqual(len(correlate(result)), int(delta <= 0))

    def test_both_inclusive_windows(self):
        for delta in (0, 1, -1):
            with self.subTest(delta_ns=delta):
                frames, times = [], []
                for i in range(5):
                    frames.extend(conversation([530], port=40000 + i))
                    start = BASE + i * 15 * NS + (delta if i == 4 else 0)
                    times.extend(range(start, start + 9))
                self.write(frames, times)
                bundle = process_capture(self.path)
                rules = {e['detection_name'] for e in bundle['events'] if e['category'] == 'rule_alert'}
                self.assertEqual(rules, set() if delta > 0 else {
                    'FTP_PASS_FAILURE_BURST_V1', 'FTP_LOGIN_SESSION_BURST_V1'})
                self.assertEqual(len(correlate(bundle)), 0 if delta > 0 else 1)

    def test_epoch_consistency(self):
        self.write(conversation([530]), range(BASE, BASE + 9))
        bundle = process_capture(self.path)
        for field in ('timestamp_epoch_ns', 'timestamp_epoch_seconds', 'timestamp'):
            packet = bundle['packets'][1]
            original = packet[field]
            packet[field] = bundle['packets'][0][field]
            with self.assertRaisesRegex(ValueError, "Inconsistent"):
                validate(bundle)
            packet[field] = original
        bundle['capture']['timestamp_resolution'] = 'microseconds'
        with self.assertRaisesRegex(ValueError, "Inconsistent"):
            validate(bundle)

    def test_cross_direction_tie_remains_ambiguous(self):
        frames = conversation([530] * 5)
        self.write(frames, [BASE] * len(frames))
        bundle = process_capture(self.path)
        self.assertEqual([p['packet_index'] for p in bundle['packets']], list(range(1, 26)))
        self.assertEqual(bundle['summary']['pairing_excluded_sessions'], 1)
        self.assertFalse(correlate(bundle))

    def test_legacy_capture_without_resolution_is_not_upgraded(self):
        self.write(conversation([530] * 5), [BASE + i * 1000 for i in range(25)], False)
        bundle = process_capture(self.path)
        del bundle['capture']['timestamp_resolution']
        for packet in bundle['packets']:
            del packet['timestamp_epoch_ns']
        from ml.incidents import _ftp_correlation_v1
        self.assertEqual(correlate(bundle), _ftp_correlation_v1.correlate(bundle))
        self.assertNotIn('timestamp_resolution', bundle['capture'])
