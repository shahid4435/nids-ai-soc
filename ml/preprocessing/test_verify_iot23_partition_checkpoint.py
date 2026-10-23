"""Reuse tiny source-validated fixtures to verify checkpoint-backed resumes."""

from contextlib import redirect_stdout
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

from ml.pipeline.schema import encode
from ml.preprocessing import materialize_iot23_partitions as materializer
from ml.preprocessing import verify_iot23_partition_checkpoint as subject
from ml.preprocessing import test_materialize_iot23_partitions as fixtures


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.PartitionTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.root=self.fixture.root;self.plan=self.fixture.plan;self.checkpoint=self.root/'checkpoint'
        original=materializer._collision_report
        def capture(db):
            path=db.execute('PRAGMA database_list').fetchone()[2]
            subject.capture(self.root,path,self.checkpoint,plan=self.plan)
            return original(db)
        with patch.object(materializer,'_collision_report',side_effect=capture):self.manifest=self.fixture.build()

    def verify(self):
        with patch.object(materializer,'load_strategy',return_value=self.plan),redirect_stdout(io.StringIO()):
            return subject.verify(self.root,self.root/'one',self.checkpoint)

    def reseal(self):
        path=self.checkpoint/'checkpoint.json';seal=materializer._read(path)
        seal['index']=materializer._pin(self.checkpoint/'source-index.sqlite')
        path.write_bytes(encode(seal)+b'\n')

    def test_complete_checkpoint_reproduces_all_artifacts_without_source_row_reparse(self):
        with patch.object(materializer,'_open_rows',side_effect=AssertionError('frozen rows must be reused')):
            result=self.verify()
        self.assertEqual(result['dataset_status'],'READY')
        self.assertEqual(result['rank_records_recomputed'],4)
        self.assertEqual(result['selected_payloads_verified'],7)
        self.assertFalse(result['frozen_record_parsing_repeated'])
        self.assertEqual(len(result['checks']),5)
        self.assertTrue(all(c['byte_identical'] for c in result['checks']))

    def test_checkpoint_byte_tampering_rejected(self):
        with (self.checkpoint/'source-index.sqlite').open('ab') as stream:stream.write(b'changed')
        with self.assertRaisesRegex(ValueError,'fingerprint'):self.verify()
        self.assertFalse((self.root/'one/verification.json').exists())

    def test_every_stored_rank_is_recomputed_not_trusted(self):
        with sqlite3.connect(self.checkpoint/'source-index.sqlite') as db:
            db.execute("UPDATE identities SET rank=? WHERE role='training' AND label='Malicious'",(b'\x00'*32,))
        self.reseal()
        with self.assertRaisesRegex(ValueError,'rank differs'):self.verify()

    def test_payload_label_and_provenance_tampering_rejected_even_if_resealed(self):
        with sqlite3.connect(self.checkpoint/'source-index.sqlite') as db:
            native,payload=db.execute("SELECT native,payload FROM selected WHERE role='training' LIMIT 1").fetchone()
            row=json.loads(payload);row['original_official_label']='Unknown'
            db.execute('UPDATE selected SET payload=? WHERE native=?',(encode(row)+b'\n',native))
        self.reseal()
        with self.assertRaisesRegex(ValueError,'identity/label/provenance'):self.verify()

    def test_numeric_and_dimension_corruption_rejected(self):
        with sqlite3.connect(self.checkpoint/'source-index.sqlite') as db:
            native,payload=db.execute("SELECT native,payload FROM selected WHERE role='test' LIMIT 1").fetchone()
            row=json.loads(payload);row['feature_values'][1]=True
            db.execute('UPDATE selected SET payload=? WHERE native=?',(encode(row)+b'\n',native))
        self.reseal()
        with self.assertRaisesRegex(ValueError,'numeric integrity'):self.verify()

    def test_output_tampering_fails_byte_comparison(self):
        with (self.root/'one/test.jsonl.gz').open('ab') as stream:stream.write(b'changed')
        with self.assertRaisesRegex(ValueError,'not byte-identical'):self.verify()

    def test_source_hashes_rechecked_without_reextracting(self):
        source=self.plan['sources']['9']['records_file']['path']
        with (self.root/source).open('ab') as stream:stream.write(b'changed')
        with self.assertRaisesRegex(ValueError,'Source fingerprint'):self.verify()

    def test_capture_and_verification_completion_refuse_overwrite(self):
        with self.assertRaises(FileExistsError):subject.capture(self.root,'unused',self.checkpoint,plan=self.plan)
        self.verify()
        with self.assertRaises(FileExistsError):self.verify()

    def test_finish_incomplete_build_from_complete_index_without_frozen_reparse(self):
        output=self.root/'resumed'
        output.mkdir()  # Existing interrupted materializer created only an empty output directory.
        with patch.object(materializer,'load_strategy',return_value=self.plan),redirect_stdout(io.StringIO()), \
                patch.object(materializer,'_open_rows',side_effect=AssertionError('do not restart parsing')):
            manifest=subject.finish(self.root,output,self.checkpoint)
            self.assertFalse((output/'verification.json').exists())
            result=subject.verify(self.root,output,self.checkpoint)
        self.assertEqual(result['dataset_status'],'READY')
        self.assertEqual(manifest['partitions'],self.manifest['partitions'])
        for name in self.manifest['files']:
            self.assertEqual((output/name).read_bytes(),(self.root/'one'/name).read_bytes())

    def test_checkpoint_source_identity_metadata_is_checked(self):
        path=self.checkpoint/'checkpoint.json';seal=materializer._read(path)
        seal['source_manifest_ids']['training']='wrong-subset'
        path.write_bytes(encode(seal)+b'\n')
        with self.assertRaisesRegex(ValueError,'source subset identities'):self.verify()


if __name__=='__main__':unittest.main()
