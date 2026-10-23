"""Cold backup/restore and real HTTP recovery using disposable evidence only."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import http.client
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from ml.demo.server import DemoHTTPServer
from ml.demo.service import DemoService
from ml.demo.test_demo import completed, review_inputs
from ml.demo.test_intake import make_source
from ml.pipeline.test_offline import conversation
from ml.pipeline.persistence import WorkspaceLock
from .access import Accounts, assign_source, credentials_header, load_credentials, password_record, private_json, save_json
from . import backup, deployment


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='peelsight-backup-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source, self.copy, self.restored = (self.root / n for n in ('source','backup','restored'))
        service = DemoService(self.source)
        Accounts(self.source)
        service.close()

    def snapshot(self, root=None):
        return backup._inventory(root or self.source)

    def frozen(self):
        backup.create_backup(self.source, self.copy)
        return backup.verify_backup(self.copy)

    def rewrite_manifest(self, change):
        path = self.copy / 'manifest.json'
        record = json.loads(path.read_bytes())
        change(record)
        data = (json.dumps(record) + '\n').encode()
        path.write_bytes(data)
        (self.copy / 'manifest.sha256').write_text(hashlib.sha256(data).hexdigest() + '\n')

    def test_empty_roundtrip_preserves_all_bytes_modes_and_original(self):
        before = self.snapshot()
        manifest = self.frozen()
        self.assertEqual(before, self.snapshot())
        original_backup = self.snapshot(self.copy)
        self.assertEqual(manifest['validation'], {'runs':0,'incidents':0})
        self.assertEqual(backup.restore_backup(self.copy,self.restored)['status'],'complete')
        self.assertEqual(before,self.snapshot(self.restored))
        self.assertEqual(before,self.snapshot())
        self.assertEqual(original_backup,self.snapshot(self.copy))

    def test_report_audit_relocation_changes_only_workspace_prefix(self):
        run_id='a'*32
        recorded=dict(substantive_sha256='unchanged',cross_stage_validation='passed',report_paths={
            'json':f'/old/{run_id}/reports/incident-report.json',
            'markdown':f'/old/{run_id}/reports/incident-report.md'})
        current=dict(recorded,report_paths={
            'json':f'/new/{run_id}/reports/incident-report.json',
            'markdown':f'/new/{run_id}/reports/incident-report.md'})
        compare=DemoService._same_report_audit
        self.assertTrue(compare(Path('/new')/run_id,recorded,current))
        self.assertFalse(compare(Path('/new')/run_id,dict(recorded,substantive_sha256='tampered'),current))
        for bad in (f'/old/{"b"*32}/reports/incident-report.json',
                    f'/old/{run_id}/other/incident-report.json',
                    f'/another/{run_id}/reports/incident-report.json'):
            altered=dict(recorded,report_paths=dict(recorded['report_paths'],json=bad))
            self.assertFalse(compare(Path('/new')/run_id,altered,current))

    def test_run_local_corrupt_evidence_never_falls_back_to_intact_original(self):
        # A second run-local location must verify its own copy, even when the
        # historical absolute reference still points to intact source evidence.
        from ml.incidents.repository import IncidentRepository
        from ml.pipeline.offline import run
        original=self.root/'original-evidence'
        source,folder,_=make_source(self.source,conversation([530]*5))
        run(folder/'capture.pcap',original)
        run_root=self.root/('b'*32);run_root.mkdir()
        repo=IncidentRepository.create(original,run_root/'incidents')
        shutil.copytree(original,run_root/'evidence')
        self.assertTrue(repo.load()[1]['events'])
        raw=run_root/'evidence/capture.pcap';raw.write_bytes(raw.read_bytes()+b'corrupt')
        with self.assertRaisesRegex(ValueError,'raw capture digest'):repo.load()

    def test_full_restore_http_auth_isolation_evidence_reviews_reports_and_restart(self):
        accounts = Accounts(self.source)
        data = private_json(accounts.path)
        credentials = {n:dict(username=n,password='disposable-backup-test-'+n) for n in ('alice','bob')}
        for n, cred in credentials.items():
            data['users'][n] = password_record(cred['password'],'analyst')
        save_json(accounts.path,data)
        alice = accounts.authenticate(credentials_header(credentials['alice']))
        service = DemoService(self.source)
        try:
            capture, directory, _ = make_source(self.source, conversation([530]*5))
            assign_source(directory,'alice')
            job = completed(service,capture_id=capture,principal=alice)
            run_id = job['run_id']
            view = service.view(run_id,principal=alice)
            service.review(run_id,principal=alice,**review_inputs(view,reviewer='alice'))
            report = service.report(run_id,principal=alice)
            exported = service.export(run_id,'json',principal=alice)
        finally:
            service.close()
        before = self.snapshot()
        self.frozen()
        offline = self.root / 'original-offline'
        self.source.rename(offline)  # Old absolute evidence/report paths unavailable.
        self.source = offline
        backup.restore_backup(self.copy,self.restored)
        self.assertEqual(before,self.snapshot())
        self.assertEqual(before,self.snapshot(self.restored))
        restored = DemoService(self.restored)
        server = DemoHTTPServer(0,restored)
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        def get(path,who=None):
            client = http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=60)
            headers = {'Authorization':credentials_header(credentials[who])} if who else {}
            try:
                client.request('GET',path,headers=headers)
                response = client.getresponse()
                return response.status,json.loads(response.read())
            finally:client.close()
        try:
            self.assertEqual(get('/api/bootstrap')[0],401)
            status, boot = get('/api/bootstrap','alice')
            self.assertEqual(status,200);self.assertEqual(len(boot['runs']),1)
            self.assertEqual(get('/api/bootstrap','bob')[1]['runs'],[])
            self.assertEqual(get('/api/runs/'+run_id,'bob')[0],404)
            status, view = get('/api/runs/'+run_id,'alice')
            self.assertEqual(status,200)
            self.assertEqual(view['job']['report_id'],report['report_id'])
            self.assertTrue(view['investigation']['integrity']['verified'])
            self.assertEqual(view['investigation']['ml']['status'],'pcap_unvalidated')
            sections = view['presentation']['sections']
            self.assertEqual(sections['analyst_reviews']['data']['history'][0]['reviewer'],'alice')
            self.assertIsNotNone(sections['response_recommendations']['data'])
            self.assertEqual(get('/api/runs/'+run_id+'/report?format=json','alice'),(200,json.loads(exported)))
        finally:
            server.shutdown();server.server_close();thread.join();restored.close()
        restarted = DemoService(self.restored)
        try:self.assertEqual(restarted.export(run_id,'json'),exported)
        finally:restarted.close()
        self.assertEqual(before,self.snapshot(self.restored))

    def test_active_server_capture_and_account_writers_are_rejected(self):
        for name in ('.peelsight-server.lock','.peelsight-capture.lock','.peelsight-accounts.lock'):
            with WorkspaceLock(self.source,name):
                before = self.snapshot()
                with self.assertRaisesRegex(backup.BackupError,'writer or maintenance active'):
                    backup.create_backup(self.source,self.copy)
                self.assertEqual(before,self.snapshot())
            self.assertFalse(self.copy.exists())

    def test_maintenance_prevents_new_process_writers_without_creating_files(self):
        before = self.snapshot()
        with backup.maintenance(self.source):
            result = subprocess.run([sys.executable,'-B','-c',
                'from ml.pipeline.persistence import WorkspaceLock; import sys\n'
                'try: WorkspaceLock(sys.argv[1],".peelsight-new.lock")\n'
                'except ValueError: sys.exit(0)\n'
                'sys.exit(1)',str(self.source)],capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(before,self.snapshot())

    def test_inherited_capture_lock_still_blocks_backup(self):
        lock = WorkspaceLock(self.source,'.peelsight-capture.lock')
        child = subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'],pass_fds=(lock.descriptor,))
        try:
            lock.close()
            with self.assertRaises(backup.BackupError):backup.create_backup(self.source,self.copy)
        finally:lock.close();child.terminate();child.wait(timeout=10)

    def test_corrupt_payload_rejected_and_original_unchanged(self):
        before = self.snapshot();self.frozen()
        path = self.copy / 'workspace/.peelsight-storage.json'
        path.chmod(0o600);path.write_text('{}')
        with self.assertRaisesRegex(backup.BackupError,'inventory/hash'):
            backup.restore_backup(self.copy,self.restored)
        self.assertFalse(self.restored.exists());self.assertEqual(before,self.snapshot())

    def test_missing_manifest_checksum_or_payload_rejected(self):
        self.frozen()
        for relative in ('manifest.json','manifest.sha256','workspace/.peelsight-users.json'):
            with self.subTest(relative=relative):
                path = self.copy / relative;data = path.read_bytes();mode = path.stat().st_mode & 0o777
                path.unlink()
                try:
                    with self.assertRaises((ValueError,OSError)):backup.restore_backup(self.copy,self.restored)
                    self.assertFalse(self.restored.exists())
                finally:path.write_bytes(data);path.chmod(mode)

    def test_existing_empty_nonempty_and_symlink_destinations_never_overwritten(self):
        self.frozen()
        self.restored.mkdir(mode=0o700)
        with self.assertRaises(backup.BackupError):backup.restore_backup(self.copy,self.restored)
        (self.restored/'keep').write_text('original')
        with self.assertRaises(backup.BackupError):backup.restore_backup(self.copy,self.restored)
        self.assertEqual((self.restored/'keep').read_text(),'original')
        alias=self.root/'alias';alias.symlink_to(self.source,target_is_directory=True)
        with self.assertRaises(backup.BackupError):backup.restore_backup(self.copy,alias)

    def test_atomic_publication_rejects_empty_directory_created_during_restore(self):
        self.frozen();publish = backup._publish
        def racing(stage,target):
            target.mkdir(mode=0o700)
            return publish(stage,target)
        with patch.object(backup,'_publish',side_effect=racing):
            with self.assertRaisesRegex(backup.BackupError,'not overwritten'):
                backup.restore_backup(self.copy,self.restored)
        self.assertEqual(list(self.restored.iterdir()),[])

    def test_failed_and_interrupted_restore_publish_no_destination_and_keep_staging(self):
        self.frozen();before = self.snapshot()
        for error in (OSError('disposable IO failure'),KeyboardInterrupt()):
            with patch.object(backup,'_copy_file',side_effect=error):
                with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                    code=deployment.main(['restore','--backup',str(self.copy),'--workspace',str(self.restored)])
            self.assertEqual(code,130 if isinstance(error,KeyboardInterrupt) else 2)
            self.assertFalse(self.restored.exists())
        self.assertEqual(len(list(self.root.glob('.peelsight-restore-*'))),2)
        self.assertEqual(before,self.snapshot())

    def test_backup_copy_failure_never_publishes_and_preserves_source(self):
        before=self.snapshot()
        with patch.object(backup,'_copy_file',side_effect=OSError('copy failed')):
            with self.assertRaises(OSError):backup.create_backup(self.source,self.copy)
        self.assertFalse(self.copy.exists());self.assertEqual(before,self.snapshot())
        self.assertTrue(list(self.root.glob('.peelsight-backup-*')))

    def test_unpublished_and_partial_capture_states_refused_without_repair(self):
        for prefix in ('.atomic-', '.revision-', '.observables-', '.timeline-',
                       '.analysis-', '.attack-mappings-', '.review-response-'):
            orphan=self.source/(prefix+'orphan');orphan.write_text('retained')
            before=self.snapshot()
            with self.assertRaisesRegex(backup.BackupError,'Unpublished'):self.frozen()
            self.assertEqual(before,self.snapshot());orphan.unlink()
        directory=self.source/'captures'/('a'*32);directory.mkdir(parents=True)
        before=self.snapshot()
        with self.assertRaises((ValueError,OSError)):self.frozen()
        self.assertEqual(before,self.snapshot());self.assertFalse(self.copy.exists())

    def test_running_or_corrupt_job_not_recovered_or_repaired_in_original(self):
        service=DemoService(self.source)
        with patch.object(service.executor,'submit'):job=service.start()
        service.close();before=self.snapshot()
        with self.assertRaisesRegex(backup.BackupError,'Non-ready|Pending storage'):self.frozen()
        self.assertEqual(before,self.snapshot())
        path=self.source/job['run_id']/'job.json';path.write_text('{"secret-test-content":')
        before=self.snapshot();errors=io.StringIO()
        with redirect_stderr(errors),redirect_stdout(io.StringIO()):
            code=deployment.main(['backup','--workspace',str(self.source),'--output',str(self.copy)])
        self.assertEqual(code,2);self.assertNotIn('secret-test-content',errors.getvalue())
        self.assertEqual(before,self.snapshot())

    def test_manifest_path_duplicates_runtime_and_untrusted_summary_rejected(self):
        for mutate in (lambda m:m['entries'][0].update(path='../escape'),
                       lambda m:m['entries'].append(m['entries'][0]),
                       lambda m:m['runtime'].update(python='wrong'),
                       lambda m:m.update(validation={'password':'must-not-print'})):
            with self.subTest(mutate=mutate):
                destination=self.root/('backup-'+str(id(mutate)))
                backup.create_backup(self.source,destination)
                old=self.copy;self.copy=destination
                self.rewrite_manifest(mutate)
                try:
                    with self.assertRaises(backup.BackupError):backup.verify_backup(destination)
                finally:self.copy=old

    def test_symlinks_hardlinks_unreadable_files_and_extra_payload_rejected(self):
        for mode in ('symlink','hardlink','unreadable'):
            path=self.source/'unsafe'
            if mode=='symlink':path.symlink_to(self.source/'.peelsight-storage.json')
            elif mode=='hardlink':path.hardlink_to(self.source/'.peelsight-storage.json')
            else:path.write_text('private');path.chmod(0)
            try:
                with self.assertRaises(backup.BackupError):self.frozen()
            finally:path.unlink()
        self.frozen();(self.copy/'workspace/extra').write_text('unlisted')
        with self.assertRaises(backup.BackupError):backup.verify_backup(self.copy)

    def test_external_authoritative_accounts_restored_as_default_byte_identically(self):
        (self.source/'.peelsight-users.json').unlink()
        (self.source/'.peelsight-local-credentials.json').unlink()
        external=self.root/'accounts';external.mkdir(mode=0o700)
        accounts=Accounts(external);cred=load_credentials(accounts.local_credentials)
        original=accounts.path.read_bytes()
        backup.create_backup(self.source,self.copy,users_file=accounts.path)
        backup.restore_backup(self.copy,self.restored)
        self.assertEqual((self.restored/'.peelsight-users.json').read_bytes(),original)
        self.assertEqual(Accounts(self.restored).authenticate(credentials_header(cred)).username,'operator')
        self.assertFalse((self.source/'.peelsight-users.json').exists())

    def test_external_accounts_shadowing_different_local_configuration_refused(self):
        external=self.root/'accounts';external.mkdir(mode=0o700);accounts=Accounts(external)
        before=self.snapshot()
        with self.assertRaisesRegex(backup.BackupError,'shadow'):
            backup.create_backup(self.source,self.copy,users_file=accounts.path)
        self.assertEqual(before,self.snapshot())

    def test_cli_dispatch_integrity_only_output_and_no_secrets(self):
        credentials=load_credentials(self.source/'.peelsight-local-credentials.json')
        output,errors=io.StringIO(),io.StringIO()
        with redirect_stdout(output),redirect_stderr(errors):
            self.assertEqual(deployment.main(['backup','--workspace',str(self.source),'--output',str(self.copy)]),0)
            self.assertEqual(deployment.main(['verify-backup','--backup',str(self.copy)]),0)
            self.assertEqual(deployment.main(['restore','--backup',str(self.copy),'--workspace',str(self.restored)]),0)
        text=output.getvalue()+errors.getvalue()+(self.copy/'manifest.json').read_text()
        self.assertNotIn(credentials['password'],text)
        record=private_json(self.source/'.peelsight-users.json')['users']['operator']
        self.assertNotIn(record['hash'],text);self.assertNotIn(record['salt'],text)
        self.assertEqual(len(output.getvalue().splitlines()),3)

    def test_insufficient_space_and_overlapping_trees_fail_before_copy(self):
        with patch.object(backup.shutil,'disk_usage',return_value=type('Disk',(),{'free':0})()):
            with self.assertRaisesRegex(backup.BackupError,'free space'):self.frozen()
        self.assertFalse(self.copy.exists());self.assertFalse(list(self.root.glob('.peelsight-backup-*')))
        with self.assertRaisesRegex(backup.BackupError,'separate'):
            backup.create_backup(self.source,self.source/'backup')


if __name__ == '__main__':
    unittest.main()
