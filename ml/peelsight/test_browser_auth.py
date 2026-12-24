"""Real local HTTP sign-in results and complete persisted web-auth SOC workflow."""

import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from ml.demo.server import DemoHTTPServer
from ml.demo.service import DemoService
from ml.peelsight.access import load_credentials, private_json, password_record, save_json
from ml.peelsight.web_auth_evidence import WebAuthStore, process_source, read_source


class BrowserAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='peelsight-browser-auth-')
        self.root=Path(self.temp.name).resolve()
        self.service=DemoService(self.root)
        self.server=DemoHTTPServer(0,self.service,web_auth_session='b'*32)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.credentials=load_credentials(self.server.auth.local_credentials)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.service.close()
        self.temp.cleanup()

    def request(self,path,body=None,*,cookie=None,headers=None):
        values=dict(headers or {})
        if cookie:
            values['Cookie']=cookie
        if body is not None:
            values.setdefault('Content-Type','application/json')
            values.setdefault('X-PeelSight-Login',self.server.browser_auth.csrf)
        client=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=15)
        try:
            client.request('POST' if body is not None else 'GET',path,
                           body=json.dumps(body) if body is not None else None,headers=values)
            response=client.getresponse()
            data=response.read()
            return response.status,dict(response.getheaders()),json.loads(data) if response.getheader('Content-Type','').startswith('application/json') else data
        finally:
            client.close()

    def login(self,password=None,**kwargs):
        return self.request('/api/auth/login',dict(username='operator',
            password=self.credentials['password'] if password is None else password),**kwargs)

    def wait_view(self,run,cookie):
        for _ in range(100):
            status,_,job=self.request('/api/runs/'+run+'/status',cookie=cookie)
            self.assertEqual(status,200)
            if job['status']!='running':
                self.assertEqual(job['status'],'ready',job.get('error'))
                break
            time.sleep(.02)
        status,_,view=self.request('/api/runs/'+run,cookie=cookie)
        self.assertEqual(status,200)
        return view

    def test_failed_and_successful_logins_remain_platform_audit_only(self):
        users_before=self.server.auth.path.read_bytes()
        credentials_before=self.server.auth.local_credentials.read_bytes()
        for _ in range(6):
            status,headers,_=self.login('wrong-private-browser-test')
            self.assertEqual(status,401)
            self.assertNotIn('WWW-Authenticate',headers)
        status,headers,result=self.login()
        self.assertEqual(status,200)
        self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        self.assertEqual(result['redirect'],'/#page=overview')
        auth_dirs=list((self.root/'auth-captures').iterdir())
        self.assertEqual(len(auth_dirs),1)
        header,rows=read_source(auth_dirs[0]/'authentication.jsonl')
        self.assertEqual([row['outcome'] for row in rows],['failure']*6+['success'])
        self.assertFalse(header['includes_passwords'])
        self.assertFalse(header['includes_packets'])
        self.assertEqual(list(self.root.glob('[0-9a-f]'*32)),[])
        with self.assertRaisesRegex(ValueError,'cannot start NIDS'):
            self.service.start('auth:'+auth_dirs[0].name)
        evidence=auth_dirs[0].parent/'processed-evidence'
        WebAuthStore(evidence).save(process_source(auth_dirs[0]/'authentication.jsonl'),auth_dirs[0]/'authentication.jsonl')
        from ml.incidents.repository import IncidentRepository
        with self.assertRaisesRegex(ValueError,'cannot create NIDS incidents'):
            IncidentRepository.create(evidence,auth_dirs[0].parent/'should-not-exist')
        raw=(auth_dirs[0]/'authentication.jsonl').read_text()
        self.assertNotIn('wrong-private-browser-test',raw)
        self.assertNotIn(self.credentials['password'],raw)
        self.assertEqual(self.server.auth.path.read_bytes(),users_before)
        self.assertEqual(self.server.auth.local_credentials.read_bytes(),credentials_before)

    def test_historical_audit_http_reads_only(self):
        from ml.peelsight.test_auth_recovery import seed_history, snapshot
        job = seed_history(self.service)
        run = job['run_id']
        before = snapshot(self.root / run)
        _, headers, _ = self.login()
        cookie = headers['Set-Cookie']
        _, _, bootstrap = self.request('/api/bootstrap', cookie=cookie)
        self.assertFalse(any(c['id'].startswith('auth:') for c in bootstrap['captures']))
        base = '/api/runs/' + run
        status, _, view = self.request(base, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(view['label'], 'Historical Platform Authentication Audit')
        decision = dict(decision='needs_more_evidence', reviewer='operator', rationale='Synthetic',
                        expected_target_sha256='unused', mapping_id=None,
                        expected_latest_review_id=view['reviews'][-1]['review_id'])
        for action, body in (('/review', decision), ('/report', {})):
            status, _, error = self.request(base + action, body, cookie=cookie,
                                           headers={'X-PeelSight-Token': bootstrap['token']})
            self.assertEqual(status, 403)
            self.assertIn('read-only', error['error'])
        status, _, report = self.request(base + '/report?format=json', cookie=cookie)
        self.assertEqual(status, 200)
        self.assertEqual(report['report_id'], job['report_id'])
        self.assertEqual(snapshot(self.root / run), before)

    def test_initial_page_and_missing_credentials_are_not_failed_attempts(self):
        self.assertEqual(self.request('/signin')[0],200)
        self.assertEqual(self.request('/api/bootstrap')[0],401)
        self.assertEqual(read_source(self.server.browser_auth.capture.path)[1],[])

    def test_csrf_and_origin_checks_prevent_forged_login(self):
        self.assertEqual(self.login('wrong',headers={'X-PeelSight-Login':'bad'})[0],403)
        self.assertEqual(self.login('wrong',headers={'Origin':'http://remote.invalid'})[0],403)
        self.assertEqual(read_source(self.server.browser_auth.capture.path)[1],[])

    def test_low_failure_count_does_not_manufacture_an_incident(self):
        self.login('wrong-test')
        status,headers,result=self.login()
        self.assertEqual(status,200)
        self.assertEqual(result['redirect'],'/#page=overview')
        self.assertIsNone(self.service.active)
        self.assertEqual(list(self.root.glob('[0-9a-f]'*32)),[])

    def test_cookie_is_revoked_on_password_rotation_and_invalid_basic_is_not_bypassed(self):
        _,headers,_=self.login()
        cookie=headers['Set-Cookie']
        self.assertEqual(self.request('/api/bootstrap',cookie=cookie)[0],200)
        self.assertEqual(self.request('/api/bootstrap',cookie=cookie,headers={'Authorization':'Basic invalid!'})[0],401)
        users=private_json(self.server.auth.path)
        users['users']['operator']=password_record('changed-private-test-password','admin')
        save_json(self.server.auth.path,users)
        self.assertEqual(self.request('/api/bootstrap',cookie=cookie)[0],401)

    def test_existing_login_throttle_is_shared_and_preserved(self):
        for _ in range(30):
            self.assertEqual(self.login('wrong-test')[0],401)
        self.assertEqual(self.login()[0],429)

    def test_tampered_retained_authentication_records_are_rejected(self):
        _,headers,result=self.login()
        self.assertEqual(result['redirect'],'/#page=overview')
        auth_dir=next((self.root/'auth-captures').iterdir())
        source=auth_dir/'authentication.jsonl'
        path=self.root/'tampered-authentication.jsonl'
        path.write_bytes(source.read_bytes())
        store=WebAuthStore(self.root/'processed-evidence')
        store.save(process_source(path),path)
        stored=store.directory/'authentication.jsonl'
        self.assertEqual(stored.read_bytes(),path.read_bytes())
        stored.chmod(0o600)
        stored.write_bytes(stored.read_bytes()+b'{}\n')
        with self.assertRaisesRegex(ValueError,'digest mismatch'):
            store.load()

    def test_viewer_cookie_keeps_existing_read_only_permissions(self):
        users=private_json(self.server.auth.path)
        users['users']['reader']=password_record('reader-private-test-password','viewer')
        save_json(self.server.auth.path,users)
        status,headers,_=self.request('/api/auth/login',dict(username='reader',password='reader-private-test-password'))
        self.assertEqual(status,200)
        cookie=headers['Set-Cookie']
        status,_,bootstrap=self.request('/api/bootstrap',cookie=cookie)
        self.assertEqual(status,200)
        self.assertEqual(bootstrap['user']['role'],'viewer')
        status,_,_=self.request('/api/runs',dict(capture_id='ftp-validation'),cookie=cookie,
                                headers={'X-PeelSight-Token':bootstrap['token']})
        self.assertEqual(status,403)

    def test_new_login_rotates_the_browser_session_cookie(self):
        _,first,_=self.login()
        _,second,_=self.login(cookie=first['Set-Cookie'])
        self.assertEqual(self.request('/api/bootstrap',cookie=first['Set-Cookie'])[0],401)
        self.assertEqual(self.request('/api/bootstrap',cookie=second['Set-Cookie'])[0],200)

    def test_idle_browser_preparation_does_not_drop_the_first_real_failure(self):
        self.server.browser_auth.capture.started=time.monotonic()-600
        self.assertEqual(self.login('wrong-test')[0],401)
        self.assertEqual(len(read_source(self.server.browser_auth.capture.path)[1]),1)

    def test_account_limit_does_not_issue_another_cookie(self):
        self.server.rate_limit=1
        self.assertEqual(self.login()[0],200)
        status,headers,_=self.login()
        self.assertEqual(status,429)
        self.assertNotIn('Set-Cookie',headers)
        self.assertEqual(len(self.server.browser_auth.sessions),1)


if __name__=='__main__':
    unittest.main()
