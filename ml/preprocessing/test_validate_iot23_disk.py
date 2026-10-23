"""Disk execution must retain the existing exact correspondence decisions."""

import gzip
import json
from pathlib import Path
import unittest

from ml.pipeline.store import file_sha256
from ml.preprocessing import test_validate_iot23 as fixtures
from ml.preprocessing.iot23_annotations import iter_for_linkage,read_for_linkage,validate_with_annotations
from ml.preprocessing.validate_iot23_disk import validate


class DiskLinkageTests(unittest.TestCase):
    def fixture(self,**kwargs):
        h=fixtures.Iot23Tests();h.setUp();self.addCleanup(h.doCleanups);h.prepare(**kwargs)
        return h

    def run_disk(self,h,name='disk'):
        return validate(h.pcap,h.labels,h.first,h.repeat,h.provenance,h.root/name,batch_size=1)

    def compare_existing(self,h):
        original=validate_with_annotations(h.pcap,h.labels,h.first,h.repeat,h.provenance,h.root/'original')
        disk=self.run_disk(h)
        for key in ('official_flow_count','official_label_counts','official_detail_counts',
                'official_unset_duration_count','official_zero_packet_counter_rows','official_duplicate_uid_extras',
                'native_flow_status_counts','strong_one_to_one_flows','strong_publisher_label_counts',
                'strong_publisher_detail_counts','source_rows_with_any_native_candidate',
                'source_rows_without_native_candidate','source_rows_with_multiple_native_windows',
                'native_tuple_without_any_publisher_tuple','same_tuple_but_no_temporal_candidate',
                'candidate_disagreements','empirical_edge_checks'):
            self.assertEqual(original[key],disk[key],key)
        old=(h.root/'original/flow_label_links.jsonl').read_bytes()
        with gzip.open(h.root/'disk/flow_label_links.jsonl.gz','rb') as f:new=f.read()
        self.assertEqual(old,new)
        return disk

    def test_exact_matches_equal_existing_validator(self):
        self.compare_existing(self.fixture())

    def test_existing_adapter_exposes_opt_in_disk_execution(self):
        h=self.fixture()
        result=validate_with_annotations(h.pcap,h.labels,h.first,h.repeat,h.provenance,h.root/'opt-in',execution='disk')
        self.assertEqual(result['strong_publisher_label_counts'],{'Malicious':1})
        self.assertFalse(result['training_ready'])

    def test_unknown_execution_mode_rejected(self):
        h=self.fixture()
        with self.assertRaisesRegex(ValueError,'execution'):
            validate_with_annotations(h.pcap,h.labels,h.first,h.repeat,h.provenance,h.root/'bad',execution='guess')
        self.assertFalse((h.root/'bad').exists())

    def test_unset_single_packet_equal_existing_validator(self):
        h=self.fixture(changes={'duration':'-'},packets=[(fixtures.BASE_NS,fixtures.frame())])
        self.compare_existing(h)

    def test_reversed_direction_equal_existing_validator(self):
        h=self.fixture(changes={'id.orig_h':'192.0.2.2','id.orig_p':'21','id.resp_h':'192.0.2.1','id.resp_p':'40000'})
        self.compare_existing(h)

    def test_conflicts_duplicates_unmatched_and_counter_mismatch(self):
        cases=[dict(second_row={}),dict(second_row={'label':'Benign','uid':'second'}),
            dict(changes={'ts':'1'}),dict(changes={'id.orig_p':'123'}),
            dict(changes={'orig_pkts':'0','resp_pkts':'0'}),dict(changes={'duration':'-'})]
        for args in cases:
            with self.subTest(args=args):self.compare_existing(self.fixture(**args))

    def test_mixed_adapter_original_provenance_is_identical(self):
        h=self.fixture(second_row={'uid':'other'})
        from ml.preprocessing.test_iot23_annotations import AnnotationAdapterTests
        AnnotationAdapterTests().mixed(h.labels)
        h.provenance.write_text(json.dumps(dict(publisher_pcap_sha256=file_sha256(h.pcap),publisher_labels_sha256=file_sha256(h.labels))))
        self.compare_existing(h)

    def test_duplicate_uid_across_disjoint_flows_is_not_accepted(self):
        from decimal import Decimal
        h=self.fixture(packets=[(fixtures.BASE_NS,fixtures.frame()),
            (fixtures.BASE_NS+1_000_000,fixtures.frame(port=40001))],
            second_row={'ts':str(Decimal(fixtures.BASE_NS+1_000_000)/1_000_000_000),'id.orig_p':'40001'})
        result=self.compare_existing(h)
        self.assertEqual(result['strong_one_to_one_flows'],0)
        self.assertEqual(result['failure_categories'],{'unique_duplicate_official_uid':2})

    def test_unknown_original_label_is_not_reinterpreted(self):
        result=self.compare_existing(self.fixture(changes={'label':'unknown'}))
        self.assertEqual(result['strong_one_to_one_flows'],0)
        self.assertEqual(result['failure_categories'],{'unique_unsupported_original_label':1})

    def test_raw_replay_rejects_rehashed_false_flow_features(self):
        from ml.pipeline.schema import digest,encode
        h=self.fixture()
        flow=json.loads((h.first/'flows.jsonl').read_text());del flow['flow_id']
        flow['features']['fwd_payload_bytes']+=1
        flow['flow_id']='flow:'+digest(flow)
        for directory in (h.first,h.repeat):
            (directory/'flows.jsonl').write_bytes(encode(flow)+b'\n')
            manifest=json.loads((directory/'manifest.json').read_bytes())
            manifest['files']['flows.jsonl']=file_sha256(directory/'flows.jsonl')
            (directory/'manifest.json').write_bytes(encode(manifest))
        with self.assertRaisesRegex(ValueError,'Raw packet'):
            self.run_disk(h)

    def test_streaming_batches_preserve_comments_offsets_and_values(self):
        h=self.fixture(second_row={'uid':'second','label':'Benign'})
        data=h.labels.read_bytes().splitlines(keepends=True)
        h.labels.write_bytes(b''.join(data[:-1])+b'#intermediate comment\n'+data[-1])
        expected=read_for_linkage(h.labels)[0]
        for size in (1,2,3):
            rows=list(iter_for_linkage(h.labels,size))
            self.assertEqual(expected,rows)

    def test_streaming_rejects_schema_changes_at_batch_boundary(self):
        h=self.fixture(second_row={'uid':'second'})
        lines=h.labels.read_bytes().splitlines(keepends=True)
        h.labels.write_bytes(b''.join(lines[:-1])+lines[1]+lines[-1])
        with self.assertRaisesRegex(ValueError,'redefinition'):list(iter_for_linkage(h.labels,1))

    def test_malformed_late_record_fails_validation(self):
        h=self.fixture(second_row={'uid':'second'})
        h.labels.write_bytes(h.labels.read_bytes()+b'not a valid annotation\n')
        with self.assertRaises(ValueError):list(iter_for_linkage(h.labels,1))

    def test_original_digest_required_and_output_not_overwritten(self):
        h=self.fixture(wrong_digest=True)
        with self.assertRaisesRegex(ValueError,'digest'):self.run_disk(h)
        self.assertFalse((h.root/'disk').exists())
        h=self.fixture();self.run_disk(h)
        with self.assertRaises(FileExistsError):self.run_disk(h)

    def test_compressed_results_repeat_byte_identically(self):
        h=self.fixture();a=self.run_disk(h);b=self.run_disk(h,'repeat_disk')
        self.assertEqual(a,b)
        for name in ('flow_label_links.jsonl.gz','validation.json'):
            self.assertEqual((h.root/'disk'/name).read_bytes(),(h.root/'repeat_disk'/name).read_bytes())

    def test_corrupted_features_fail_before_acceptance(self):
        h=self.fixture();data=json.loads((h.first/'flows.jsonl').read_text())
        data['features']['fwd_payload_bytes']+=1
        (h.first/'flows.jsonl').write_text(json.dumps(data)+'\n')
        with self.assertRaises(ValueError):self.run_disk(h)

    def test_bounded_reference_comparisons_equal_existing_group_auditor(self):
        from ml.preprocessing.test_freeze_iot23_subset import SubsetTests
        from ml.preprocessing.audit_iot23_capture_groups import load_group,_pair
        helper=SubsetTests();self.addCleanup(helper.doCleanups)
        root=helper.scenario();reference=load_group(root)
        expected=_pair(reference,reference)
        result=validate(next((root/'pcap').glob('*.pcap')),root/'labels/conn.log.labeled',
            root/'validation/native-integration-flows-v1',root/'validation/native-integration-flows-v1',
            root/'metadata/provenance.json',root/'disk',reference=reference)['pairwise_independence']
        for key in ('capture_sha256_equal','capture_time_intervals_overlap',
                'exact_timestamp_linktype_packet_byte_matches','exact_packet_bytes_ignoring_timestamp',
                'exact_accepted_flow_packet_sequences_ignoring_time'):
            self.assertEqual(expected[key],result[key],key)
        for key in ('strong_nine_feature_overlap','strong_counter_flag_overlap_without_duration'):
            self.assertEqual({k:v for k,v in expected[key].items() if k!='examples'},
                {k:v for k,v in result[key].items() if k!='examples'})


if __name__=='__main__':unittest.main()
