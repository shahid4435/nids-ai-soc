"""Controlled semantic counterexamples and fail-closed PCAP gating."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd
from cicflowmeter.utils import get_statistics
from ml.preprocessing import audit_historical_compatibility as audit
from ml.preprocessing import convert_features_checked as adapter
from ml.preprocessing.resolve_feature_semantics import controlled_probes
from ml.inference.compatibility import ASSESSMENT_PATH,pcap_compatibility_status,require_pcap_inference_allowed
from ml.inference.predict import InferenceEngine,CompatibilityError,FeatureContractError,CONTRACT_PATH


class SemanticDispositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probes={p['check']:p for p in controlled_probes()}
        cls.report=json.loads(ASSESSMENT_PATH.read_bytes())
        cls.engine=InferenceEngine()
        cls.batch=cls.engine.load_benchmark_batch(limit=2)

    def test_every_required_feature_has_explicit_disposition_in_order(self):
        contract=json.loads(CONTRACT_PATH.read_bytes())
        self.assertEqual([r['feature'] for r in self.report['features']],contract['feature_names'])
        self.assertEqual(len(self.report['features']),78)
        self.assertEqual({r['final_status'] for r in self.report['features']},{'unresolved'})
        for row in self.report['features']:
            for key in ('python_export_formula','expected_unit','intended_historical_definition',
                        'directionality','packet_inclusion','empty_singleton_aggregation','reason'):
                self.assertTrue(row[key])
        self.assertIsNone(self.report['feature_contract_version'])

    def test_all_new_probes_reproduce_recorded_local_behavior(self):
        self.assertEqual(list(self.probes.values()),self.report['controlled_probes'])
        self.assertTrue(all(p['reproduced'] for p in self.probes.values()))

    def test_every_previous_mismatch_still_reproduced(self):
        checks={r['check']:r for r in audit.diagnostic_checks()}
        for name in ('cwr_information_loss','session_first_packet_count','two_packet_iat_total_seconds',
                     'whole_frame_bytes','population_length_std','tcp_option_header_bytes','idle_gap_seconds'):
            self.assertFalse(checks[name]['matches'],name)

    def test_cwr_cannot_be_recovered_by_a_csv_unit_transform(self):
        forward=audit.Direction.FORWARD
        cwr=audit.flow_data([(audit.packet(1,'C'),forward),(audit.packet(2),forward)])
        none=audit.flow_data([(audit.packet(1),forward),(audit.packet(2),forward)])
        self.assertEqual(cwr,none)
        self.assertEqual(cwr['cwr_flag_count'],0)

    def test_empty_singleton_and_absent_direction_are_explicit(self):
        self.assertEqual(get_statistics([]),get_statistics([2]))
        for name in ('empty_session_flow_count','absent_direction_count','absent_direction_std','zero_duration'):
            self.assertEqual(self.probes[name]['observed'],0)
        self.assertEqual(self.probes['one_packet_direct_count']['observed'],1)

    def test_real_pcap_constructor_and_session_packet_inclusion(self):
        self.assertEqual(self.probes['pcap_first_packet_duplicate']['observed'],2)
        self.assertEqual(self.probes['opening_syn_duplicate']['observed'],2)
        self.assertEqual(self.report['real_capture']['eligible_packets'],606)
        self.assertEqual(self.report['real_capture']['exported_packet_total'],636)

    def test_headers_and_population_std_are_not_approximate_substitutes(self):
        self.assertEqual(self.probes['ipv4_not_tcp_option_headers']['observed'],40)
        self.assertEqual(self.probes['frame_byte_sum']['observed'],118)
        self.assertEqual(self.probes['population_length_std']['observed'],1)
        self.assertNotEqual(1,float(np.std([58,60],ddof=1)))

    def test_subflows_and_active_idle_are_unresolved(self):
        for name in ('subflow_packets_copy_flow','subflow_bytes_copy_flow','idle_gap_missing','active_gap_missing'):
            self.assertTrue(self.probes[name]['reproduced'])
        families={r['family'] for r in self.report['features'] if r['final_status']=='unresolved'}
        self.assertTrue({'subflows','active_idle','bulk','initial_windows'}<=families)
        self.assertEqual(self.probes['initial_zero_window_overwritten']['observed'],4096)

    def test_conditional_seconds_to_microseconds_does_not_certify_parity(self):
        raw=audit.flow_data([(audit.packet(1),audit.Direction.FORWARD),(audit.packet(3),audit.Direction.FORWARD)])
        names=[n for n,_ in adapter.FEATURE_MAP]
        converted,_,rejected=adapter.convert(pd.DataFrame([raw]),names)
        self.assertTrue(rejected.empty)
        self.assertEqual(converted.iloc[0]['Flow Duration'],2_000_000)
        self.assertEqual(converted.iloc[0]['Flow Packets/s'],1)
        self.assertEqual(converted.iloc[0]['Fwd IAT Total'],0)
        self.assertFalse(pcap_compatibility_status()['pcap_inference_allowed'])

    def test_converter_empty_missing_and_nonfinite_rows_never_become_predictions(self):
        names=[n for n,_ in adapter.FEATURE_MAP]
        raw=pd.DataFrame([audit.flow_data([(audit.packet(1),audit.Direction.FORWARD)])])
        with self.assertRaises(ValueError):adapter.convert(raw.iloc[:0],names)
        with self.assertRaises(ValueError):adapter.convert(raw.drop(columns=['tot_fwd_pkts']),names)
        raw.loc[0,'flow_duration']=np.inf
        features,_,rejected=adapter.convert(raw,names)
        self.assertTrue(features.empty);self.assertEqual(len(rejected),1)
        with self.assertRaises(CompatibilityError):require_pcap_inference_allowed()

    def test_gate_before_model_loading_and_no_labels_can_enable_it(self):
        with patch('joblib.load',side_effect=AssertionError('must not load model')):
            with self.assertRaisesRegex(CompatibilityError,'compatibility_unvalidated'):
                require_pcap_inference_allowed()
        status=pcap_compatibility_status()
        self.assertEqual(status['assessment_integrity'],'verified')
        self.assertEqual(status['unresolved_features'],78)
        self.assertEqual(status['status'],'pcap_unvalidated')

    def test_one_unresolved_requirement_is_still_blocked(self):
        # Even forged "77 resolved" labels cannot authorise an executable contract.
        forged=dict(pcap_compatibility_status(),unresolved_features=1)
        with patch('ml.inference.compatibility.pcap_compatibility_status',return_value=forged):
            with self.assertRaises(CompatibilityError):require_pcap_inference_allowed()

    def test_tampered_or_missing_assessment_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'report.json';path.write_text('{"pcap_inference_allowed":true}')
            for target in (path,path.with_name('missing.json')):
                with patch('ml.inference.compatibility.ASSESSMENT_PATH',target):
                    self.assertFalse(pcap_compatibility_status()['pcap_inference_allowed'])
                    with self.assertRaises(CompatibilityError):require_pcap_inference_allowed()

    def test_pcap_profile_never_reaches_model_predict(self):
        batch=replace(self.batch,semantics_profile='python-cicflowmeter-0.5.0')
        with patch.object(self.engine.model,'predict',side_effect=AssertionError('unvalidated prediction')):
            with self.assertRaisesRegex(CompatibilityError,'compatibility_unvalidated'):self.engine.predict(batch)

    def test_success_is_limited_to_original_validated_benchmark_input(self):
        result=self.engine.predict(self.batch)
        self.assertEqual(len(result),2)
        self.assertTrue(all(r['compatibility_status']=='benchmark_schema_only; pcap_unvalidated' for r in result))
        with self.assertRaises(FeatureContractError):
            self.engine.predict(replace(self.batch,features=self.batch.features.iloc[:,::-1]))
        damaged=self.batch.features.copy();damaged.iloc[0,0]=np.nan
        with self.assertRaises(FeatureContractError):self.engine.predict(replace(self.batch,features=damaged))


if __name__=='__main__':unittest.main()
