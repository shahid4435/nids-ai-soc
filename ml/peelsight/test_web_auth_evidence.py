"""Deterministic journal fixtures; no live traffic or account changes."""

from datetime import datetime, timedelta
import json
from pathlib import Path
import tempfile
import unittest

from ml.pipeline.schema import digest, encode
from ml.peelsight.web_auth_evidence import AuthenticationCapture, WebAuthStore, process_source, read_source


class WebEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='peelsight-web-evidence-')
        self.addCleanup(self.temp.cleanup)
        self.capture=AuthenticationCapture(Path(self.temp.name),'c'*32)

    def fixture(self, seconds, outcomes=None):
        outcomes=outcomes or [False]*len(seconds)
        for success in outcomes:
            self.capture.observe('operator',success,('127.0.0.1',40000),8766)
        header,rows=read_source(self.capture.path)
        previous=digest(header)
        start=datetime.fromisoformat(header['opened_at'])
        for row,offset in zip(rows,seconds):
            row['timestamp']=(start+timedelta(seconds=offset)).isoformat()
            row['previous_sha256']=previous
            row['record_id']='auth-record:'+digest({k:v for k,v in row.items() if k!='record_id'})
            previous=digest(row)
        self.capture.path.write_bytes(b'\n'.join(encode(row) for row in [header,*rows])+b'\n')
        return process_source(self.capture.path)

    def test_fifth_failure_at_exact_sixty_seconds_is_included(self):
        self.assertEqual(self.fixture([0,15,30,45,60])['summary']['rule_alerts'],1)

    def test_fifth_failure_outside_sixty_seconds_is_not_an_alert(self):
        self.assertEqual(self.fixture([0,15,30,45,60.01])['summary']['rule_alerts'],0)

    def test_success_does_not_clear_prior_failed_authentication(self):
        result=self.fixture([0,10,15,20,30,40],[False,False,True,False,False,False])
        self.assertEqual(result['summary']['rule_alerts'],1)

    def test_unexpected_password_field_is_rejected(self):
        self.fixture([0])
        rows=self.capture.path.read_bytes().splitlines()
        record=json.loads(rows[1])
        record['password']='forbidden-test-field'
        record['record_id']='auth-record:'+digest({k:v for k,v in record.items() if k!='record_id'})
        self.capture.path.write_bytes(rows[0]+b'\n'+encode(record)+b'\n')
        with self.assertRaises(ValueError):
            read_source(self.capture.path)

    def test_stored_journal_digest_rejects_tampering_of_the_loaded_copy(self):
        self.capture.observe('operator',False,('127.0.0.1',40000),8766)
        store=WebAuthStore(Path(self.temp.name)/'store')
        store.save(process_source(self.capture.path),self.capture.path)
        stored=store.directory/'authentication.jsonl'
        self.assertEqual(stored.read_bytes(),self.capture.path.read_bytes())
        stored.chmod(0o600)
        stored.write_bytes(stored.read_bytes()+b'{}\n')
        with self.assertRaisesRegex(ValueError,'digest mismatch'):
            store.load()

    def test_no_packets_or_ftp_reply_codes_are_invented(self):
        result=self.fixture([0,1,2,3,4,5])
        self.assertEqual(result['packets'],[])
        self.assertEqual(result['capture']['packet_statistics']['packets_read'],0)
        self.assertEqual(len(result['records']),6)
        self.assertTrue(all('ftp' not in event['event_type'] for event in result['events']))
        self.assertTrue(all('reply_code' not in event['details'] for event in result['events']))


if __name__=='__main__':
    unittest.main()
