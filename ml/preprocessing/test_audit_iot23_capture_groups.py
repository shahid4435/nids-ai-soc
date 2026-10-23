"""Group separation is not class coverage or absence of feature collisions."""

from collections import Counter
import copy
import json
from pathlib import Path
import unittest

from ml.preprocessing.audit_iot23_capture_groups import split_coverage,feature_key,_pair,load_group,failure_category
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing import test_freeze_iot23_subset as fixtures


def group(name,time,packet,label='Benign'):
    flow={'flow_id':name+'-flow','features':dict.fromkeys(native.FEATURES,0)}
    raw=(1,packet)
    return dict(summary=dict(scenario_id=name,capture_sha256=name,first_epoch_ns=time,last_epoch_ns=time+1),
        raw_packets=Counter({raw:1}),timed_packets={(time,1,packet)},sequences=Counter({(raw,):1}),
        flows=[flow],strong_labels={flow['flow_id']:label})


class GroupAuditTests(unittest.TestCase):
    def test_sparse_source_attacks_do_not_replace_missing_strong_attacks(self):
        result=split_coverage({'training':{'Benign':869,'Malicious':1615},'validation':{'Benign':1432,'Malicious':0},'test':{'Benign':863}})
        self.assertFalse(result['both_classes_in_every_group'])
        self.assertEqual(result['missing_classes'],{'validation':['Malicious'],'test':['Malicious']})
        self.assertFalse(result['accepted_split'])

    def test_class_coverage_does_not_automatically_accept_independence(self):
        result=split_coverage({'a':{'Benign':1,'Malicious':1},'b':{'Benign':1,'Malicious':1}})
        self.assertTrue(result['both_classes_in_every_group'])
        self.assertFalse(result['accepted_split']);self.assertFalse(result['training_ready'])

    def test_packet_patterns_without_matching_time_are_not_original_packet_overlap(self):
        result=_pair(group('a',1,b'packet'),group('b',100,b'packet'))
        self.assertFalse(result['capture_time_intervals_overlap'])
        self.assertEqual(result['exact_timestamp_linktype_packet_byte_matches'],0)
        self.assertEqual(result['exact_packet_bytes_ignoring_timestamp']['unique_byte_sequences'],1)
        self.assertEqual(result['exact_accepted_flow_packet_sequences_ignoring_time']['shared_sequences'],1)

    def test_feature_collision_is_not_a_duplicate_packet_or_label_transfer(self):
        a,b=group('a',1,b'one','Malicious'),group('b',100,b'two','Benign')
        result=_pair(a,b)
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'],1)
        self.assertEqual(result['strong_nine_feature_overlap']['source_label_pair_vector_counts'],{'Malicious|Benign':1})
        self.assertEqual(result['exact_packet_bytes_ignoring_timestamp']['unique_byte_sequences'],0)
        self.assertEqual(b['strong_labels'],{'b-flow':'Benign'})

    def test_coarse_counter_screen_preserves_duration_difference(self):
        a,b=group('a',1,b'a'),group('b',100,b'b')
        b['flows'][0]['features']['duration_seconds']=3
        result=_pair(a,b)
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'],0)
        self.assertEqual(result['strong_counter_flag_overlap_without_duration']['shared_vector_count'],1)
        self.assertNotEqual(feature_key(a['flows'][0]),feature_key(b['flows'][0]))

    def test_pair_summary_deterministic(self):
        a,b=group('a',1,b'a'),group('b',100,b'b')
        self.assertEqual(_pair(a,b),_pair(copy.deepcopy(a),copy.deepcopy(b)))

    def test_counter_only_mismatch_is_not_reported_as_timing_error(self):
        link=dict(strong_one_to_one_publisher_link=False,status='unique_candidate',
            candidates=[dict(source_degree=1,checks=dict(duration_unset=False,
                packet_and_ip_byte_counts_equal=False,start_epoch_equal=True,end_epoch_equal=True))])
        self.assertEqual(failure_category(link),'unique_directional_counter_disagreement_exact_timing')

    def scenario(self):
        helper=fixtures.SubsetTests();self.addCleanup(helper.doCleanups)
        return helper.scenario()

    def test_existing_link_provenance_and_packet_inventory_reused(self):
        root=self.scenario();result=load_group(root)
        self.assertEqual(result['summary']['strong_links'],1)
        self.assertEqual(result['summary']['strong_original_labels'],{'Benign':0,'Malicious':1})
        self.assertTrue(result['summary']['evidence_chain_verified'])
        self.assertIsNone(result['summary']['independently_published_pcap_checksum_verified'])

    def test_changed_linkage_or_annotations_fail_closed(self):
        root=self.scenario()
        path=root/'validation/label-linkage-v1/flow_label_links.jsonl'
        original=path.read_bytes();path.write_bytes(original+b' ')
        with self.assertRaisesRegex(ValueError,'Linkage file integrity'):load_group(root)
        path.write_bytes(original)
        labels=root/'labels/conn.log.labeled';labels.write_bytes(labels.read_bytes()+b'#changed\n')
        with self.assertRaisesRegex(ValueError,'Original annotations changed'):load_group(root)


if __name__=='__main__':unittest.main()
