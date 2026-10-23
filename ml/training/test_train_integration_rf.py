"""Bounded fixtures only: never fit or score the real holdout datasets."""

import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

from ml.inference.predict import FeatureContractError
from ml.pipeline.schema import encode
from ml.preprocessing import deterministic_flows as native
from ml.training import train_integration_rf as training
from ml.training.integration_metrics import evaluate_predictions


def fixture_row(role='validation', label='Benign'):
    source = dict(manifest_id='subset:sha256:'+'a'*64, release_version='fixture-v1',
                  capture_id='capture:sha256:'+'b'*64, annotation_sha256='c'*64)
    row = dict(schema_version=training.ROW_SCHEMA, partition=role,
        source_subset_id=source['manifest_id'], source_subset_version=source['release_version'],
        capture_id=source['capture_id'], native_flow_id='flow:'+'d'*64,
        official_flow_id='Cfixture', original_official_label=label,
        original_official_det_label='unchanged publisher string',
        extractor_version=native.VERSION, feature_schema_version=native.SCHEMA,
        source_record=dict(record_id='subset-row:sha256:'+'e'*64, line_number=1, sha256='f'*64),
        annotation_record=dict(data_row=1, line_number=9, reference='zeek:sha256:'+'c'*64+'#data-row=1'),
        feature_values=[1.0,1,1,40,40,0,0,2,18], start_epoch_ns=0, end_epoch_ns=1000000000,
        packet_ranges=[[1,2]], network_context=dict(protocol=6,
            source=dict(ip='192.0.2.1',port=10),destination=dict(ip='192.0.2.2',port=20)),
        selection_rank_sha256=None)
    if role == 'training' and label == 'Malicious':
        row['selection_rank_sha256'] = training.rank_key(dict(record_id=row['source_record']['record_id'],
            native_flow_id=row['native_flow_id'], official_flow_id=row['official_flow_id']), source['manifest_id'])[0]
    return row, source


class RowContractTests(unittest.TestCase):
    def test_original_labels_and_metadata_are_preserved(self):
        row, source = fixture_row()
        before = encode(row)
        training.validate_row(row,'validation',source)
        self.assertEqual(before,encode(row))

    def test_fixed_rf_configuration_and_defaults(self):
        from sklearn.ensemble import RandomForestClassifier
        expected = RandomForestClassifier(n_estimators=100,random_state=42,class_weight='balanced',n_jobs=-1)
        self.assertEqual(training.new_model().get_params(),expected.get_params())

    def test_schema_membership_and_label_failures(self):
        for key,value in [('schema_version','wrong'),('partition','test'),('source_subset_id','other'),
                          ('capture_id','other'),('extractor_version','wrong'),
                          ('feature_schema_version','wrong'),('original_official_label','attack')]:
            with self.subTest(key=key):
                row,source=fixture_row();row[key]=value
                with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)

    def test_raw_numeric_types_and_nonfinite_rejected(self):
        for value in [True,'1',float('nan'),float('inf'),-1,1e40]:
            with self.subTest(value=value):
                row,source=fixture_row();row['feature_values'][0]=value
                with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)

    def test_dimension_integer_counter_and_flags_rejected(self):
        for index,value in [(1,1.0),(1,0),(2,False),(7,256),(7,0.5),(5,50)]:
            with self.subTest(index=index,value=value):
                row,source=fixture_row();row['feature_values'][index]=value
                with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)
        row,source=fixture_row();row['feature_values'].pop()
        with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)

    def test_timing_packets_and_protocol_rejected(self):
        for key,value in [('end_epoch_ns',2000000000),('packet_ranges',[[1,1]]),('packet_ranges',[[2,2],[1,1]])]:
            row,source=fixture_row();row[key]=value
            with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)
        row,source=fixture_row();row['network_context']['protocol']=17
        with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)

    def test_annotation_provenance_rejected(self):
        for key,value in [('reference','invented'),('data_row',0),('line_number',False)]:
            row,source=fixture_row();row['annotation_record'][key]=value
            with self.assertRaises(FeatureContractError):training.validate_row(row,'validation',source)

    def test_hash_ranking_is_validated(self):
        row,source=fixture_row('training','Malicious')
        training.validate_row(row,'training',source)
        row['selection_rank_sha256']='0'*64
        with self.assertRaises(FeatureContractError):training.validate_row(row,'training',source)

    def test_no_overwrite_json(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'value.json';training.write_json(path,{'a':1})
            with self.assertRaises(FileExistsError):training.write_json(path,{'a':2})
            self.assertEqual(json.loads(path.read_text()),{'a':1})

    def test_prediction_ledger_deterministic(self):
        with tempfile.TemporaryDirectory() as temp:
            for name in ['a.gz','b.gz']:
                training.save_predictions(Path(temp)/name,[{'original_official_label':'Benign','prediction_value':0}])
            self.assertEqual((Path(temp)/'a.gz').read_bytes(),(Path(temp)/'b.gz').read_bytes())


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        cls.partitions={}
        for number,role in enumerate(training.ROLES):
            rows=[]
            for i in range(4):
                row,_=fixture_row(role,'Benign' if i<2 else 'Malicious')
                row['native_flow_id']='flow:'+f'{number*4+i:064x}'
                row['official_flow_id']=f'fixture-{role}-{i}'
                row['feature_values']=[0.0,1,0,40+i*20,0,0,0,2,0]
                row['annotation_record']['reference']+=f'-fixture-{role}-{i}'
                rows.append(row)
            frame=pd.DataFrame([r['feature_values'] for r in rows],columns=list(native.FEATURES))
            cls.partitions[role]=training.Partition(role,rows,frame,np.array([0,0,1,1]),'a'*64)
        directory=cls.root/training.PARTITIONS;directory.mkdir(parents=True)
        (directory/'manifest.json').write_text('{}');(directory/'verification.json').write_text('{}')
        files={}
        for role in training.ROLES:
            path=directory/(role+'.jsonl.gz')
            training.save_predictions(path,cls.partitions[role].rows)
            files[path.name]=training.pin(path)
        cls.manifest=dict(manifest_id='fixture-partitions',partitions={r:dict(count=4,original_label_counts=dict(Benign=2,Malicious=2)) for r in training.ROLES},
            files=files,feature_contract=dict(segmentation={},supported_scope='fixture'),
            policy_version=training.VERSION,collision_audit={},sources={})
        (directory/'manifest.json').write_bytes(encode(cls.manifest))
        for name in ['ml/training/train_integration_rf.py','ml/training/integration_metrics.py',
                     'ml/inference/integration.py','ml/preprocessing/deterministic_flows.py',
                     'ml/preprocessing/materialize_iot23_partitions.py','ml/pipeline/schema.py','ml/pipeline/store.py',
                     'ml/inference/predict.py','ml/preprocessing/compare_iot23_validated_groups.py']:
            path=cls.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('fixture code')
        from types import SimpleNamespace
        cls.calls=[]
        original=training.score_once
        def recorded(engine,partition):
            cls.calls.append(partition.role)
            if partition.role=='test':
                output=cls.root/training.OUTPUT
                assert (output/'validation_metrics.json').exists()
                assert (output/'final_test_lock.json').exists()
                assert (output/'final_test_started.json').exists()
            return original(engine,partition)
        with patch.object(training,'load_partitions',return_value=(cls.partitions,cls.manifest,{'limitations':['fixture only']})), \
             patch.object(training.subprocess,'run',return_value=SimpleNamespace(stdout='fixture-commit\n')), \
             patch.object(training,'score_once',side_effect=recorded):
            cls.release=training.train_release(cls.root)
        cls.output=cls.root/training.OUTPUT

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_validation_precedes_single_final_test(self):
        self.assertEqual(self.calls,['validation','test'])
        self.assertEqual(self.release['fit_count'],1)
        self.assertEqual(self.release['final_test_assessment_count'],1)

    def test_artifact_metadata_and_reload_verified(self):
        self.assertTrue((self.output/'model.joblib').exists())
        contract=training.read_json(self.output/'contract.json')
        self.assertEqual(contract['feature_names'],list(native.FEATURES))
        self.assertEqual(contract['model_parameters']['class_weight'],'balanced')
        self.assertTrue(self.release['deterministic_reload']['predictions_byte_identical'])
        self.assertTrue(self.release['deterministic_reload']['scores_byte_identical'])
        self.assertFalse(self.release['compatibility']['operational_pcap_connected'])

    def test_existing_release_cannot_rescore_or_refit(self):
        with patch.object(training,'load_partitions') as load:
            with self.assertRaises(FileExistsError):training.train_release(self.root)
            load.assert_not_called()

    def test_evaluation_reproduced_from_saved_predictions(self):
        # Replay metrics only: never call the model on the held-out data again.
        with gzip.open(self.output/'test_predictions.jsonl.gz','rt') as stream:
            rows=[json.loads(line) for line in stream]
        report=evaluate_predictions([training.LABELS[r['original_official_label']] for r in rows],
            [r['prediction_value'] for r in rows],[r['uncalibrated_attack_score'] for r in rows],
            self.partitions['test'].frame.to_numpy(),self.partitions['training'].frame.to_numpy(),
            validation_feature_rows=self.partitions['validation'].frame.to_numpy())
        self.assertEqual(encode(report),encode(training.read_json(self.output/'final_test_metrics.json')))

    def test_verify_release_does_not_predict_or_fit(self):
        from ml.inference.integration import IntegrationInferenceEngine
        from ml.training.verify_integration_rf import verify_release
        with patch.object(IntegrationInferenceEngine,'predict',side_effect=AssertionError('must not predict')):
            self.assertEqual(verify_release(self.root)['new_final_test_predictions'],0)


if __name__ == '__main__':
    unittest.main()
