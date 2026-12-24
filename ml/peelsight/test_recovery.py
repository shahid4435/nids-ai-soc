"""Focused local crash/publication/locking controls; no traffic or model fitting."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr
import io

from scapy.all import wrpcap

from ml.demo.service import DemoService, SCHEMA, STAGES
from ml.demo.test_intake import make_source
from ml.demo.test_demo import completed
from ml.peelsight.capture import run_capture
from ml.demo.server import main
from ml.pipeline import persistence
from ml.pipeline.offline import run
from ml.pipeline.store import DirectoryStore, file_sha256
from ml.pipeline.test_offline import conversation


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-recovery-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def job(self, *, status='running'):
        identity = 'a'*32
        folder = self.root/identity
        folder.mkdir(exist_ok=True)
        data = dict(schema_version=SCHEMA, run_id=identity, status=status,
                    created_at='2026-10-20T00:00:00+00:00', capture='ftp-validation',
                    ai_mode='mock', stages=[], incident_ids=[], reports={},
                    report_id=None, audit=None, error=None)
        path = folder/'job.json'
        path.write_text(json.dumps(data))
        return path, data

    def inventory(self):
        return {str(p.relative_to(self.root)):file_sha256(p)
                for p in self.root.rglob('*') if p.is_file()}

    def test_failed_replace_preserves_previous_commit_and_partial_bytes(self):
        path = self.root/'record.json'
        path.write_bytes(b'{"old":true}')
        with patch.object(persistence.os, 'replace', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                persistence.atomic_write(path, b'{"new":true}')
        self.assertEqual(path.read_bytes(), b'{"old":true}')
        self.assertTrue(list(self.root.glob('.atomic-*')))

    def test_failed_flush_cannot_publish_a_completion_marker(self):
        path = self.root/'manifest.json'
        with patch.object(persistence.os, 'fsync', side_effect=OSError('disk failure')):
            with self.assertRaises(OSError):
                persistence.atomic_write(path, b'{}', replace=False)
        self.assertFalse(path.exists())

    def test_immutable_publication_refuses_overwrite(self):
        path = self.root/'manifest.json'
        persistence.atomic_write(path, b'original', replace=False, mode=0o444)
        with self.assertRaises(FileExistsError):
            persistence.atomic_write(path, b'replacement', replace=False)
        self.assertEqual(path.read_bytes(), b'original')
        self.assertEqual(path.stat().st_mode & 0o222, 0)

    def test_second_process_writer_is_rejected(self):
        with persistence.WorkspaceLock(self.root):
            result = subprocess.run([sys.executable, '-B', '-c',
                'import sys; from ml.pipeline.persistence import WorkspaceLock; WorkspaceLock(sys.argv[1])',
                str(self.root)], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Workspace writer already active', result.stderr)

    def test_inherited_capture_lock_blocks_new_writer_until_child_exits(self):
        lock = persistence.WorkspaceLock(self.root, '.peelsight-capture.lock')
        child = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(60)'],
                                 pass_fds=(lock.descriptor,))
        try:
            lock.close()
            with self.assertRaisesRegex(ValueError, 'writer already active'):
                persistence.WorkspaceLock(self.root, '.peelsight-capture.lock')
        finally:
            lock.close()
            child.kill()
            child.wait(timeout=5)
        with persistence.WorkspaceLock(self.root, '.peelsight-capture.lock'):
            pass

    def test_second_service_cannot_mark_the_active_job_interrupted(self):
        service = DemoService(self.root)
        self.addCleanup(service.close)
        with patch.object(service.executor, 'submit'):
            job = service.start()
        path = self.root/job['run_id']/'job.json'
        before = path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'writer already active'):
            DemoService(self.root)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(service.status(job['run_id'])['status'], 'running')
        service.close()
        restarted = DemoService(self.root)
        self.addCleanup(restarted.close)
        self.assertEqual(restarted.status(job['run_id'])['status'], 'interrupted')

    def test_second_launcher_exits_cleanly_without_starting_another_server(self):
        service = DemoService(self.root)
        self.addCleanup(service.close)
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as result:
            main(['--workspace', str(self.root), '--port', '8766'])
        self.assertEqual(result.exception.code, 2)
        self.assertIn('Workspace writer already active', error.getvalue())
        self.assertNotIn('Traceback', error.getvalue())

    def test_sigkill_releases_lock_and_restart_preserves_partial_evidence(self):
        path, job = self.job()
        evidence = path.parent/'evidence'
        evidence.mkdir()
        partial = evidence/'capture.pcap'
        partial.write_bytes(b'incomplete raw evidence')
        child = subprocess.Popen([sys.executable, '-B', '-c',
            'import sys,time; from ml.demo.service import DemoService; '
            's=DemoService(sys.argv[1]); print("READY",flush=True); time.sleep(60)', str(self.root)],
            stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), 'READY')
            # Model a crash while a newly accepted job remains running.
            path.write_text(json.dumps(job))
            child.kill()
            child.wait(timeout=5)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdout.close()
        service = DemoService(self.root)
        self.addCleanup(service.close)
        self.assertEqual(service.status(job['run_id'])['status'], 'interrupted')
        self.assertEqual(partial.read_bytes(), b'incomplete raw evidence')
        self.assertFalse((evidence/'manifest.json').exists())
        service.close()
        before = self.inventory()
        again = DemoService(self.root)
        again.close()
        self.assertEqual(before, self.inventory())

    def test_corrupt_job_stops_startup_without_repair_and_releases_lock(self):
        path, _ = self.job()
        path.write_bytes(b'{broken')
        with self.assertRaisesRegex(ValueError, 'recovery refused'):
            DemoService(self.root)
        self.assertEqual(path.read_bytes(), b'{broken')
        with persistence.WorkspaceLock(self.root):
            pass

    def test_orphan_run_with_only_unpublished_bytes_stops_startup(self):
        folder = self.root/('b'*32)
        folder.mkdir()
        partial = folder/'.atomic-interrupted'
        partial.write_bytes(b'{"status":')
        with self.assertRaisesRegex(ValueError, 'recovery refused'):
            DemoService(self.root)
        self.assertEqual(partial.read_bytes(), b'{"status":')
        self.assertFalse((folder/'job.json').exists())

    def test_malformed_job_fields_cannot_be_promoted_on_restart(self):
        path, original = self.job()
        for field, value in [('status', 'complete'), ('stages', ['timeline']),
                             ('capture', '../elsewhere'), ('reports', []), ('error', 42)]:
            with self.subTest(field=field):
                data = dict(original, **{field:value})
                path.write_text(json.dumps(data))
                before = path.read_bytes()
                with self.assertRaisesRegex(ValueError, 'recovery refused'):
                    DemoService(self.root)
                self.assertEqual(path.read_bytes(), before)

    def test_ready_metadata_without_evidence_is_rejected(self):
        path, data = self.job(status='ready')
        data['stages'] = list(STAGES)
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'recovery refused'):
            DemoService(self.root)
        self.assertEqual(json.loads(path.read_bytes())['status'], 'ready')

    def test_partial_evidence_write_has_no_valid_manifest_or_overwrite(self):
        source = self.root/'input.pcap'
        wrpcap(str(source), conversation([230]))
        output = self.root/'evidence'
        real_write = persistence.atomic_write
        def write(path, data, **kwargs):
            if Path(path).name == 'manifest.json':
                raise OSError('Termination before completion commit')
            return real_write(path, data, **kwargs)
        with patch('ml.pipeline._ftp_store_v1.atomic_write', side_effect=write), self.assertRaises(OSError):
            run(source, output)
        self.assertEqual((output/'capture.pcap').read_bytes(), source.read_bytes())
        with self.assertRaises(FileNotFoundError):
            DirectoryStore(output).load()
        with self.assertRaises(FileExistsError):
            run(source, output)

    def test_server_and_capture_locks_coexist_but_two_capture_writers_do_not(self):
        service = DemoService(self.root)
        self.addCleanup(service.close)
        with persistence.WorkspaceLock(self.root, '.peelsight-capture.lock'):
            with self.assertRaisesRegex(ValueError, 'writer already active'):
                run_capture(self.root, interface='test0', duration=.1)
        self.assertFalse((self.root/'captures').exists())

    def test_incomplete_capture_is_retained_unavailable_on_restart(self):
        source = self.root/'captures'/('c'*32)
        source.mkdir(parents=True)
        partial = source/'capture.partial.pcap'
        partial.write_bytes(b'partial original')
        service = DemoService(self.root)
        self.addCleanup(service.close)
        self.assertFalse(service.catalog()[-1]['available'])
        self.assertEqual(service.list_runs(), [])
        self.assertEqual(partial.read_bytes(), b'partial original')

    def test_completed_capture_survives_restart_but_corrupt_metadata_or_receipt_blocks_it(self):
        source, _, _ = make_source(self.root, conversation([230]))
        service = DemoService(self.root)
        job = completed(service, capture_id=source)
        service.close()
        restarted = DemoService(self.root)
        self.assertEqual(restarted.status(job['run_id'])['status'], 'ready')
        restarted.close()
        metadata = self.root/job['run_id']/'job.json'
        original = metadata.read_bytes()
        changed = json.loads(original)
        changed['capture_summary'] = dict(changed['capture_summary'], rule_alerts=999)
        metadata.write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError, 'recovery refused'):
            DemoService(self.root)
        metadata.write_bytes(original)
        receipt = self.root/job['run_id']/'source-manifest.json'
        receipt.chmod(0o644)
        receipt.write_bytes(b'partial receipt')
        with self.assertRaisesRegex(ValueError, 'recovery refused'):
            DemoService(self.root)
        self.assertEqual(receipt.read_bytes(), b'partial receipt')


if __name__ == '__main__':
    unittest.main()
