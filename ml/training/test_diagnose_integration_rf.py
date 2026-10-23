"""Diagnosis tests never fit models or obtain new model predictions."""

import copy
import math
import unittest
from unittest.mock import patch

from sklearn.ensemble import RandomForestClassifier

from ml.training import diagnose_integration_rf as diagnosis


def fixture(identity='one', label='Malicious', predicted=0):
    row = dict(source_record=dict(record_id=identity,sha256='a'*64,line_number=1),
        native_flow_id='flow-'+identity,official_flow_id='official-'+identity,capture_id='capture',
        annotation_record=dict(reference='annotation-'+identity,data_row=1),
        original_official_label=label,original_official_det_label='C&C' if label=='Malicious' else '-',
        feature_values=[1.0,2,2,100,100,20,20,26,27],partition='test',
        network_context=dict(protocol=6,source=dict(ip='192.0.2.1',port=100),destination=dict(ip='192.0.2.2',port=6667)),
        packet_ranges=[[1,4]],start_epoch_ns=0,end_epoch_ns=1000000000)
    keys=('source_record','native_flow_id','official_flow_id','capture_id','annotation_record','original_official_label','partition')
    prediction={key:copy.deepcopy(row[key]) for key in keys}
    prediction.update(prediction_value=predicted,uncalibrated_attack_score=0.0 if not predicted else 1.0,score_is_calibrated=False)
    return row,prediction


class DiagnosticTests(unittest.TestCase):
    def test_quantiles_and_invalid_counts_are_explicit(self):
        result=diagnosis.distribution([0,1,2,float('nan'),float('inf')])
        self.assertEqual(result['count'],5)
        self.assertEqual(result['nonfinite_count'],2)
        self.assertEqual(result['quantiles']['0.5'],1)

    def test_historical_psi_formula(self):
        self.assertEqual(diagnosis.historical_psi([1,1],[1,1]),0)
        self.assertEqual(diagnosis.historical_psi([0,1],[0,1]),0)
        expected=(-.25)*math.log(.25/.5)+.25*math.log(.75/.5)
        self.assertAlmostEqual(diagnosis.historical_psi([0,0,1,1],[0,1,1,1]),expected)
        self.assertIsNone(diagnosis.historical_psi([],[]))

    def test_join_is_identity_based_not_positional(self):
        a,pa=fixture('a');b,pb=fixture('b')
        joined=diagnosis.join_predictions([a,b],[pb,pa])
        self.assertEqual([r['source_record']['record_id'] for r,_,_ in joined],['b','a'])

    def test_unmatched_duplicate_missing_or_relabelled_prediction_rejected(self):
        row,pred=fixture()
        wrong=copy.deepcopy(pred);wrong['original_official_label']='Benign'
        for records,predictions in [([row],[wrong]),([row],[pred,pred]),([row],[]),([],[pred]),([row,row],[pred])]:
            with self.subTest(predictions=predictions):
                with self.assertRaises(ValueError):diagnosis.join_predictions(records,predictions)

    def test_aggregate_preserves_cross_label_collision(self):
        bad,pbad=fixture('bad',predicted=0)
        benign,pbenign=fixture('benign',label='Benign',predicted=0)
        result=diagnosis.analyze_saved([bad,benign],[pbad,pbenign],[benign])
        self.assertEqual(result['outcomes'],dict(FN=1,TN=1))
        self.assertEqual(len(result['mixed_label_vectors']),1)
        self.assertEqual(result['mixed_label_vectors'][0]['original_label_counts'],dict(Malicious=1,Benign=1))
        self.assertEqual(result['groups']['train_seen']['True'],dict(FN=1,TN=1))

    def test_regions_are_observed_feature_predicates(self):
        row,_=fixture()
        self.assertEqual(diagnosis.feature_region(row),'positive_duration_bidirectional_payload')
        row['feature_values'][2]=0
        self.assertEqual(diagnosis.feature_region(row),'forward_only_multipacket')

    def test_port_summary_accounts_for_every_row(self):
        records=[]
        for port in range(25):
            row,_=fixture(str(port));row['network_context']['destination']['port']=port
            records.append(row)
        result=diagnosis.port_counts(records,'destination')
        self.assertEqual(result['unique_ports'],25)
        self.assertEqual(sum(result['top_20_counts'].values())+result['other_rows'],25)
        self.assertEqual(result['other_rows'],5)

    def test_representatives_preserve_original_evidence(self):
        row,pred=fixture()
        result=diagnosis.analyze_saved([row],[pred],[])
        case=next(iter(result['representatives'].values()))
        self.assertEqual(case['annotation_record'],row['annotation_record'])
        self.assertEqual(case['packet_ranges'],row['packet_ranges'])
        self.assertEqual(case['source_record'],row['source_record'])
        self.assertEqual(case['original_official_det_label'],'C&C')

    @unittest.skipUnless((diagnosis.ROOT/diagnosis.OUTPUT/'model.joblib').exists(),'Local frozen model not installed')
    def test_real_diagnosis_cannot_fit_or_predict(self):
        with patch.object(RandomForestClassifier,'fit',side_effect=AssertionError('No fitting')), \
             patch.object(RandomForestClassifier,'predict',side_effect=AssertionError('No new predictions')), \
             patch.object(RandomForestClassifier,'predict_proba',side_effect=AssertionError('No new scores')):
            result=diagnosis.diagnose()
        self.assertEqual(result['final_test_saved_behavior']['outcomes'],dict(TN=836,FP=33,FN=1397,TP=218))
        self.assertEqual(result['source_artifact_replay']['new_final_test_predictions'],0)
        report=diagnosis.read_json(diagnosis.ROOT/'documentation/integration_model/integration_rf_generalization_diagnosis.json')
        # Recompute the complete core from the pinned artifacts, never new
        # model predictions. Extra report sections document prior audits and
        # the recommendation; every computed core field must match exactly.
        for key,value in result.items():
            self.assertEqual(report[key],value,key)
        self.assertEqual(result['final_test_saved_behavior']['groups']['publisher_detail']['C&C']['FN'],1397)
        self.assertEqual(result['final_test_saved_behavior']['groups']['feature_region']
                         ['positive_duration_bidirectional_payload']['FN'],1395)
        self.assertEqual(len(result['model_structure']['training_malicious_vectors']),2)
        self.assertEqual(result['conditional_feature_regions']['training']['Malicious'].get(
            'positive_duration_bidirectional_payload',0),0)


if __name__=='__main__':
    unittest.main()
