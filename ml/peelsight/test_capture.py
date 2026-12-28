"""Bounded capture/source contracts without capture privileges or live traffic."""

import json
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ml.peelsight import capture
from ml.pipeline.store import file_sha256


def pcap_bytes(*, linktype=1, endian='<', nano=False, timestamps=None,
               packet=b'\0' * 60, wire=None):
    magic = {(False, '<'): b'\xd4\xc3\xb2\xa1', (False, '>'): b'\xa1\xb2\xc3\xd4',
             (True, '<'): b'\x4d\x3c\xb2\xa1', (True, '>'): b'\xa1\xb2\x3c\x4d'}[nano, endian]
    header = magic + struct.pack(endian + 'HHIIII', 2, 4, 0, 0, 262144, linktype)
    timestamps = [(1700000000, 123456)] if timestamps is None else timestamps
    return header + b''.join(struct.pack(endian + 'IIII', sec, frac, len(packet),
                                         len(packet) if wire is None else wire) + packet
                             for sec, frac in timestamps)


class FakeClock:
    def __init__(self):
        self.value = 0

    def __call__(self):
        return self.value

    def sleep(self, value):
        self.value += value


class FakeProcess:
    def __init__(self, command, *, stderr, data, immediate=False, failed=False,
                 hang=False, dropped=0, ready=True, **kwargs):
        self.command, self.stderr, self.hang = command, stderr, hang
        self.signals = []
        self.returncode = 1 if failed else 0 if immediate else None
        self.path = Path(command[command.index('-w') + 1])
        self.path.write_bytes(data)
        if ready:
            self.stderr.write(b'tcpdump: listening on lo0, link-type NULL\n')
        self.stderr.flush()
        self.count = max(0, (len(data) - 24) // 76)
        self.dropped = dropped
        if failed:
            self.stderr.write(b'tcpdump: permission denied\n')
        if immediate:
            self.summary()

    def summary(self):
        self.stderr.write(f'{self.count} packets captured\n{self.count} packets received by filter\n{self.dropped} packets dropped by kernel\n'.encode())
        self.stderr.flush()

    def poll(self):
        return self.returncode

    def send_signal(self, value):
        self.signals.append(value)
        if not self.hang:
            self.returncode = 0
            self.summary()

    def wait(self, timeout=None):
        if self.hang and self.returncode is None:
            raise subprocess.TimeoutExpired(self.command, timeout)
        return self.returncode

    def kill(self):
        self.returncode = -9


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-capture-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def inspect(self, data, **kwargs):
        path = self.root / 'input.pcap'
        path.write_bytes(data)
        return capture.inspect_pcap(path, **kwargs)

    def acquire(self, data=None, *, options=None, **process_options):
        clock = FakeClock()
        self.processes = []
        self.metadata_calls = []
        def run(command, **kwargs):
            self.metadata_calls.append(command)
            text = 'tcpdump version 4.99.5\nlibpcap version 1.10.5\n' if '--version' in command else '1.lo0 [Loopback]\n2.en0 [Up]\n'
            return subprocess.CompletedProcess(command, 0, text, '')
        def popen(command, **kwargs):
            process = FakeProcess(command, data=pcap_bytes() if data is None else data,
                                  **process_options, **kwargs)
            self.processes.append(process)
            return process
        kwargs = dict(interface='lo0', duration=.1, process_factory=popen,
                      command_runner=run, clock=clock, sleep=clock.sleep)
        kwargs.update(options or {})
        with patch.object(capture.shutil, 'which', return_value='/test/tcpdump'):
            return capture.run_capture(self.root, **kwargs)

    def test_cancelled_process_is_reaped_and_partial_unpublished(self):
        ready = []
        stopped = []
        with self.assertRaises(capture.CaptureCancelled) as result:
            self.acquire(options={
                'ready_callback': ready.append,
                'cancel_requested': lambda: bool(ready),
                'stopped_callback': lambda: stopped.append(True),
            })
        directory = result.exception.directory
        self.assertEqual(self.processes[0].signals, [signal.SIGINT])
        self.assertEqual(self.processes[0].returncode, 0)
        self.assertEqual(stopped, [True])
        self.assertTrue((directory / 'capture.partial.pcap').is_file())
        self.assertTrue((directory / 'failure.json').is_file())
        self.assertFalse((directory / 'manifest.json').exists())

    def test_cancelled_unresponsive_process_is_killed_not_published(self):
        ready = []
        with self.assertRaises(capture.CaptureError) as result:
            self.acquire(hang=True, options={
                'ready_callback': ready.append,
                'cancel_requested': lambda: bool(ready),
            })
        self.assertNotIsInstance(result.exception, capture.CaptureCancelled)
        self.assertEqual(self.processes[0].signals, [signal.SIGINT])
        self.assertEqual(self.processes[0].returncode, -9)
        self.assertTrue((result.exception.directory / 'capture.partial.pcap').is_file())
        self.assertFalse((result.exception.directory / 'manifest.json').exists())

    def change_manifest(self, directory, action):
        path = directory / 'manifest.json'
        value = json.loads(path.read_bytes())
        action(value)
        path.chmod(0o644)
        path.write_text(json.dumps(value))
        path.chmod(0o444)

    def test_classic_endianness_and_resolution_preserve_exact_epoch(self):
        for endian in '<>':
            for nano in (False, True):
                with self.subTest(endian=endian, nano=nano):
                    metadata = self.inspect(pcap_bytes(endian=endian, nano=nano))
                    fraction = 123456 if nano else 123456000
                    self.assertEqual(metadata['first_packet_epoch_ns'], str(1700000000000000000 + fraction))
                    self.assertEqual(metadata['timestamp_resolution'], 'nanoseconds' if nano else 'microseconds')
                    self.assertIsNone(metadata['source_timezone'])
                    self.assertEqual(metadata['capture_clock_accuracy'], 'unverified')

    def test_supported_link_types_include_darwin_loopback(self):
        for linktype in capture.LINK_TYPES:
            self.assertEqual(self.inspect(pcap_bytes(linktype=linktype))['linktype'], linktype)

    def test_loopback_can_use_existing_ftp_reader(self):
        from collections import Counter
        from scapy.all import IP, TCP, Raw, Loopback
        from ml.detection.inspect_ftp_pcap import read_capture
        packet = bytes(Loopback() / IP(src='127.0.0.1', dst='127.0.0.1') /
                       TCP(sport=51000, dport=21, seq=1, flags='PA') / Raw(b'USER lab\r\n'))
        path = self.root / 'loopback.pcap'
        path.write_bytes(pcap_bytes(linktype=0, packet=packet))
        self.assertEqual(capture.inspect_pcap(path)['packet_count'], 1)
        records = list(read_capture(path, Counter()))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][7], b'USER lab\r\n')

    def test_empty_complete_capture_is_not_benign_classification(self):
        metadata = self.inspect(pcap_bytes(timestamps=[]))
        self.assertEqual(metadata['packet_count'], 0)
        self.assertIsNone(metadata['first_packet_utc'])
        self.assertNotIn('label', metadata)

    def test_bad_containers_and_incomplete_records_fail(self):
        complete = pcap_bytes()
        cases = [b'', complete[:23], complete[:-1], complete + b'x',
                 b'\x0a\x0d\x0d\x0a' + b'\0' * 24,
                 pcap_bytes(linktype=999), pcap_bytes(wire=1),
                 pcap_bytes(timestamps=[(1, 1000000)]),
                 pcap_bytes(timestamps=[(2, 0), (1, 0)])]
        for data in cases:
            with self.subTest(data=data[:25]), self.assertRaises(capture.CaptureError):
                self.inspect(data)

    def test_packet_truncation_count_preserved_in_failure(self):
        with self.assertRaises(capture.CaptureError) as caught:
            self.acquire(pcap_bytes(wire=61))
        directory = caught.exception.directory
        failure = json.loads((directory / 'failure.json').read_bytes())
        self.assertEqual(failure['validation_details']['packet_truncation_count'], 1)
        self.assertFalse((directory / 'manifest.json').exists())

    def test_duration_stop_publishes_hashed_immutable_source(self):
        directory, manifest = self.acquire()
        self.assertEqual(directory.parent, self.root / 'captures')
        self.assertEqual(manifest, capture.validate_source(directory))
        self.assertEqual(manifest['sha256'], file_sha256(directory / 'capture.pcap'))
        self.assertEqual(manifest['capture_id'], 'capture:sha256:' + manifest['sha256'])
        self.assertEqual(manifest['end_reason'], 'duration_limit')
        self.assertEqual(manifest['capture_metadata']['packet_count'], 1)
        self.assertEqual(manifest['capture_statistics']['packets_dropped_by_kernel'], 0)
        self.assertEqual(self.processes[0].signals, [signal.SIGINT])
        self.assertTrue(all(not (directory / name).stat().st_mode & 0o222
                            for name in ('capture.pcap', 'manifest.json')))
        self.assertEqual(manifest['command'][-1], 'tcp port 21')
        self.assertIn('-s', manifest['command'])
        self.assertIn('--immediate-mode', manifest['command'])
        self.assertEqual(manifest['tcpdump_version'].splitlines()[0], 'tcpdump version 4.99.5')
        self.assertFalse((directory / 'capture.partial.pcap').exists())

    def test_two_sources_keep_identical_input_hash_and_metadata(self):
        _, first = self.acquire()
        _, second = self.acquire()
        self.assertNotEqual(first['source_id'], second['source_id'])
        self.assertEqual(first['sha256'], second['sha256'])
        self.assertEqual(first['capture_metadata'], second['capture_metadata'])

    def test_packet_limit_completion(self):
        _, manifest = self.acquire(immediate=True, options=dict(packet_limit=1))
        self.assertEqual(manifest['end_reason'], 'packet_limit')
        self.assertEqual(self.processes[0].signals, [])

    def test_readiness_callback_runs_once_while_listening_not_on_permission_failure(self):
        notifications = []
        def ready(directory):
            self.assertIsNone(self.processes[0].poll())
            self.assertIn('listening on', (directory / 'tcpdump.stderr.log').read_text())
            self.assertFalse((directory / 'manifest.json').exists())
            notifications.append(directory)
        directory, _ = self.acquire(options=dict(ready_callback=ready))
        self.assertEqual(notifications, [directory])
        with self.assertRaises(capture.CaptureError):
            self.acquire(failed=True, options=dict(ready_callback=ready))
        self.assertEqual(notifications, [directory])

    def test_readiness_callback_failure_stops_and_preserves_capture(self):
        def broken(_):
            raise RuntimeError('Notification failure')
        with self.assertRaisesRegex(capture.CaptureError, 'notification failed') as caught:
            self.acquire(options=dict(ready_callback=broken))
        self.assertEqual(self.processes[0].signals, [signal.SIGINT])
        self.assertTrue((caught.exception.directory / 'failure.json').exists())
        self.assertFalse((caught.exception.directory / 'manifest.json').exists())

    def test_early_exit_and_permission_failure_are_not_ready(self):
        for options in (dict(immediate=True), dict(failed=True)):
            with self.subTest(options=options), self.assertRaises(capture.CaptureError) as caught:
                self.acquire(**options)
            self.assertTrue((caught.exception.directory / 'failure.json').is_file())
            self.assertFalse((caught.exception.directory / 'manifest.json').exists())

    def test_hung_stop_is_killed_and_failed(self):
        with self.assertRaisesRegex(capture.CaptureError, 'gracefully') as caught:
            self.acquire(hang=True)
        self.assertEqual(self.processes[0].returncode, -9)
        self.assertFalse((caught.exception.directory / 'manifest.json').exists())

    def test_interrupt_preserves_partial_and_never_publishes_ready(self):
        def interrupted(_):
            raise KeyboardInterrupt()
        with self.assertRaisesRegex(capture.CaptureError, 'interrupted') as caught:
            self.acquire(options=dict(sleep=interrupted))
        directory = caught.exception.directory
        self.assertTrue((directory / 'capture.partial.pcap').exists())
        self.assertTrue((directory / 'failure.json').exists())
        self.assertFalse((directory / 'manifest.json').exists())
        self.assertEqual(self.processes[0].signals, [signal.SIGINT])

    def test_metadata_timeout_and_readiness_timeout_are_failed(self):
        def timed_out(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs['timeout'])
        with self.assertRaises(capture.CaptureError) as caught:
            self.acquire(options=dict(command_runner=timed_out))
        self.assertFalse((caught.exception.directory / 'manifest.json').exists())
        with self.assertRaisesRegex(capture.CaptureError, 'ready within'):
            self.acquire(ready=False, options=dict(duration=6))

    def test_malformed_capture_output_is_preserved_and_failed(self):
        with self.assertRaises(capture.CaptureError) as caught:
            self.acquire(pcap_bytes()[:-1])
        self.assertTrue((caught.exception.directory / 'capture.partial.pcap').exists())
        self.assertFalse((caught.exception.directory / 'manifest.json').exists())

    def test_manifest_statistics_and_types_cannot_hide_bad_source(self):
        changes = [lambda m: m.update(bytes=True),
                   lambda m: m.update(end_reason='interrupted'),
                   lambda m: m['capture_metadata'].update(packet_count=True),
                   lambda m: m['capture_statistics'].update(packets_captured=2),
                   lambda m: m['capture_statistics'].update(packets_dropped_by_kernel=1)]
        for change in changes:
            directory, _ = self.acquire()
            self.change_manifest(directory, change)
            with self.assertRaises(capture.CaptureError):
                capture.validate_source(directory)

    def test_byte_monitor_stops_early_and_oversize_is_rejected(self):
        _, manifest = self.acquire(options=dict(byte_limit=100))
        self.assertEqual(manifest['end_reason'], 'byte_limit')
        with self.assertRaisesRegex(capture.CaptureError, 'byte limit') as caught:
            self.acquire(pcap_bytes(packet=b'x' * 101), options=dict(byte_limit=100))
        self.assertFalse((caught.exception.directory / 'manifest.json').exists())

    def test_packet_limit_and_kernel_drops_fail(self):
        with self.assertRaisesRegex(capture.CaptureError, 'packet limit'):
            self.acquire(pcap_bytes(timestamps=[(1, 1), (1, 2)]), options=dict(packet_limit=1))
        with self.assertRaisesRegex(capture.CaptureError, 'dropped') as caught:
            self.acquire(dropped=1)
        details = {'packets_dropped_by_kernel': 1}
        self.assertEqual(caught.exception.metadata, details)
        recorded = json.loads((caught.exception.directory / 'failure.json').read_bytes())
        self.assertEqual(recorded['validation_details'], details)
        self.assertFalse((caught.exception.directory / 'manifest.json').exists())

    def test_invalid_options_fail_before_process_or_output(self):
        for options in (dict(duration=0), dict(duration=301), dict(duration=float('nan')),
                        dict(duration=True), dict(packet_limit=0), dict(packet_limit=100001),
                        dict(byte_limit=24), dict(byte_limit=capture.MAX_BYTES + 1),
                        dict(interface='-i lo0'), dict(bpf_filter=''), dict(bpf_filter='tcp\nport 21')):
            with self.subTest(options=options), self.assertRaises(capture.CaptureError):
                self.acquire(options=options)
        self.assertFalse((self.root / 'captures').exists())

    def test_missing_tcpdump_and_interface_are_explicit_failures(self):
        with patch.object(capture.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(capture.CaptureError, 'unavailable') as caught:
                capture.run_capture(self.root, interface='lo0')
        self.assertTrue((caught.exception.directory / 'failure.json').is_file())
        with self.assertRaisesRegex(capture.CaptureError, 'interface is unavailable'):
            self.acquire(options=dict(interface='not-an-interface'))

    def test_source_modifications_and_forged_metadata_are_rejected(self):
        directory, _ = self.acquire()
        self.change_manifest(directory, lambda m: m['capture_metadata'].update(packet_count=2))
        with self.assertRaisesRegex(capture.CaptureError, 'metadata mismatch'):
            capture.validate_source(directory)
        other, _ = self.acquire()
        raw = other / 'capture.pcap'
        raw.chmod(0o644)
        raw.write_bytes(raw.read_bytes() + b'x')
        raw.chmod(0o444)
        with self.assertRaisesRegex(capture.CaptureError, 'digest/size'):
            capture.validate_source(other)

    def test_symlinks_writable_and_failed_sources_are_rejected(self):
        directory, _ = self.acquire()
        link = self.root / 'source-link'
        link.symlink_to(directory, target_is_directory=True)
        with self.assertRaises(capture.CaptureError):
            capture.validate_source(link)
        raw = directory / 'capture.pcap'
        raw.chmod(0o644)
        with self.assertRaisesRegex(capture.CaptureError, 'read-only'):
            capture.validate_source(directory)
        raw.chmod(0o444)
        (directory / 'failure.json').write_text('{}')
        with self.assertRaisesRegex(capture.CaptureError, 'Failed'):
            capture.validate_source(directory)

    def test_source_file_symlink_and_workspace_symlink_rejected(self):
        directory, _ = self.acquire()
        raw = directory / 'capture.pcap'
        outside = self.root / 'outside.pcap'
        raw.rename(outside)
        raw.symlink_to(outside)
        with self.assertRaisesRegex(capture.CaptureError, 'regular files'):
            capture.validate_source(directory)
        link = self.root / 'workspace-link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(capture.CaptureError, 'symlink'):
            capture.run_capture(link, interface='lo0')

    def test_existing_capture_directory_is_never_overwritten(self):
        fixed = 'a' * 32
        with patch.object(capture.uuid, 'uuid4') as identity:
            identity.return_value.hex = fixed
            directory, _ = self.acquire()
            before = {p.name: file_sha256(p) for p in directory.iterdir()}
            with self.assertRaises(FileExistsError):
                self.acquire()
        self.assertEqual(before, {p.name: file_sha256(p) for p in directory.iterdir()})


if __name__ == '__main__':
    unittest.main()
