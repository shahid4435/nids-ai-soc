"""Forensic accounting tests; synthetic annotations never become dataset labels."""

import copy
import json
import shutil
import unittest

from ml.preprocessing.forensic_iot23 import analyze, category, checksum_valid, fragment_first, packet_checksums
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame
from ml.preprocessing import test_validate_iot23 as fixtures


class ForensicTests(unittest.TestCase):
    def scenario(self, **kwargs):
        helper = fixtures.Iot23Tests()
        helper.setUp()
        self.addCleanup(helper.doCleanups)
        helper.prepare(**kwargs)
        root = helper.root/'scenario'
        (root/'pcap').mkdir(parents=True)
        (root/'labels').mkdir()
        (root/'metadata').mkdir()
        (root/'validation').mkdir()
        shutil.copyfile(helper.pcap,root/'pcap/2018-12-21-15-50-14-192.168.1.195.pcap')
        shutil.copyfile(helper.labels,root/'labels/conn.log.labeled')
        shutil.copyfile(helper.provenance,root/'metadata/provenance.json')
        shutil.copytree(helper.first,root/'validation/native-integration-flows-v1')
        helper.run_validation()
        shutil.copytree(helper.root/'result',root/'validation/label-linkage-v1')
        return root

    def test_existing_strong_subset_revalidated_without_new_labels(self):
        root = self.scenario()
        before = {str(p):p.read_bytes() for p in root.rglob('*') if p.is_file()}
        result = analyze(root)
        self.assertEqual(result['categories'], {'strong':1})
        self.assertEqual(result['strong_labels'], {'Malicious':1})
        self.assertTrue(result['saved_links_revalidated_byte_identical'])
        self.assertFalse(result['labels_created'])
        self.assertFalse(result['training_ready'])
        self.assertEqual(before,{str(p):p.read_bytes() for p in root.rglob('*') if p.is_file()})
        self.assertEqual(result,analyze(root))

    def test_duplicate_candidates_are_not_merged_despite_equal_labels(self):
        result = analyze(self.scenario(second_row={'uid':'other_uid'}))
        self.assertEqual(result['categories'],{'ambiguous_two_known_intervals':1})
        self.assertEqual(result['strong_links'],0)
        self.assertEqual(result['official_graph']['same_tuple_known_interval_overlapping_pairs'],1)
        self.assertEqual(result['official_graph']['duplicate_full_record_excluding_uid_extras'],1)
        self.assertEqual(len(result['failure_flow_ids']['ambiguous_two_known_intervals']),1)

    def test_unknown_duration_zero_counters_preserved(self):
        result = analyze(self.scenario(changes={'duration':'-','orig_pkts':'0','resp_pkts':'0',
                                              'orig_ip_bytes':'0','resp_ip_bytes':'0'}))
        name='unique_unknown_duration_not_verified_single_packet'
        self.assertEqual(result['categories'],{name:1})
        example=result['examples'][name+':6']
        self.assertEqual(example['publisher_records'][0]['original_fields']['orig_pkts'],'0')
        self.assertIsNone(example['publisher_records'][0]['checks']['end_delta_ns'])
        self.assertEqual(result['strong_links'],0)

    def test_saved_checks_cannot_be_trusted_without_revalidation(self):
        root=self.scenario()
        path=root/'validation/label-linkage-v1/flow_label_links.jsonl'
        data=json.loads(path.read_text())
        data['packet_facts_verified']=False
        path.write_text(json.dumps(data)+'\n')
        with self.assertRaisesRegex(ValueError,'Saved associations differ'):
            analyze(root)

    def test_changed_capture_fails_closed(self):
        root=self.scenario()
        path=root/'pcap/2018-12-21-15-50-14-192.168.1.195.pcap'
        path.write_bytes(path.read_bytes()+b'x')
        with self.assertRaises(ValueError):
            analyze(root)

    def test_checksum_detects_payload_corruption(self):
        packet=frame()
        self.assertTrue(packet_checksums(packet,14)['transport_checksum_valid'])
        corrupt=packet[:-1]+bytes([packet[-1]^1])
        self.assertFalse(packet_checksums(corrupt,14)['transport_checksum_valid'])
        self.assertTrue(packet_checksums(corrupt,14)['ip_checksum_valid'])
        self.assertTrue(checksum_valid(bytes.fromhex('ffff')))
        self.assertFalse(checksum_valid(bytes.fromhex('fffe')))
        result=analyze(self.scenario(
            changes={'duration':'-','orig_pkts':'0','resp_pkts':'0','orig_ip_bytes':'0','resp_ip_bytes':'0'},
            packets=[(BASE_NS,corrupt)]))
        name='unique_unknown_duration_not_verified_single_packet'
        self.assertEqual(result['strong_links'],0)
        self.assertEqual(result['category_evidence_tags'][name]['counter_shortfall_equals_invalid_checksum_packets'],1)
        self.assertNotIn('official_history_checksum_marker',result['category_evidence_tags'][name])

    def test_fragments_do_not_fabricate_ports_for_noninitial_fragment(self):
        packet=bytearray(frame())
        packet[20:22]=bytes.fromhex('2000')
        self.assertEqual(fragment_first(bytes(packet),1)[0][0],6)
        packet[20:22]=bytes.fromhex('2001')
        self.assertIsNone(fragment_first(bytes(packet),1))
        self.assertIsNone(fragment_first(frame(),1))

    def test_graph_ambiguity_takes_precedence_over_perfect_edge(self):
        root=self.scenario()
        row=json.loads((root/'validation/label-linkage-v1/flow_label_links.jsonl').read_text())
        row['strong_one_to_one_publisher_link']=False
        row['candidates'][0]['source_degree']=2
        self.assertEqual(category(row),'unique_publisher_connection_spans_native_windows')
        row['candidates'].append(copy.deepcopy(row['candidates'][0]))
        row['status']='ambiguous'
        self.assertEqual(category(row),'ambiguous_many_to_many')


if __name__=='__main__':
    unittest.main()
