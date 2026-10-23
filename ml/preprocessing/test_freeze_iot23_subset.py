"""Release membership and provenance tests using existing packet/label fixtures."""

import json
from decimal import Decimal
import unittest

from ml.preprocessing.freeze_iot23_subset import freeze_subset,verify_subset
from ml.preprocessing import test_forensic_iot23 as fixtures
from ml.preprocessing.validate_iot23 import validate
from ml.preprocessing.test_deterministic_flows import BASE_NS,frame


class SubsetTests(unittest.TestCase):
    def scenario(self, **kwargs):
        helper=fixtures.ForensicTests()
        self.addCleanup(helper.doCleanups)
        root=helper.scenario(**kwargs)
        provenance=root/'metadata/provenance.json'
        data=json.loads(provenance.read_bytes());data['scenario']='synthetic-scenario'
        provenance.write_text(json.dumps(data))
        # Scenario provenance is hashed by the validator, so regenerate this
        # synthetic fixture's saved validation before freezing it.
        result=root.parent/'validation-with-identity'
        validate(next((root/'pcap').glob('*.pcap')),root/'labels/conn.log.labeled',
            root/'validation/native-integration-flows-v1',root/'validation/native-integration-flows-v1',provenance,result)
        for name in ('validation.json','flow_label_links.jsonl'):
            (root/'validation/label-linkage-v1'/name).write_bytes((result/name).read_bytes())
        return root

    def freeze(self,root,name='release',**kwargs):
        return freeze_subset(root,root.parent/name,release_version='fixture-v1',**kwargs)

    def test_exact_membership_raw_labels_and_complete_packet_chain(self):
        root=self.scenario()
        meta=self.freeze(root,expected_label_counts={'Malicious':1})
        self.assertEqual(meta['records']['count'],1)
        self.assertEqual(meta['split_policy']['group_count'],1)
        self.assertFalse(meta['training_ready'])
        self.assertIsNone(meta['split_policy']['partition'])
        row=json.loads((root.parent/'release/records.jsonl').read_text())
        self.assertEqual(row['original_official_label'],row['official_source']['raw_fields']['label'])
        self.assertEqual(row['official_flow_id'],'fixture_uid')
        self.assertTrue(row['native_flow']['packet_ranges'])
        self.assertIn(meta['official_labels_sha256'],row['official_source']['reference'])
        self.assertEqual(meta,verify_subset(root,root.parent/'release'))

    def test_nonaccepted_rows_excluded_without_relabel(self):
        root=self.scenario(second_row={'uid':'other','ts':'1455755000'})
        # Additional official record is outside the capture; it is never emitted.
        result=self.freeze(root)
        self.assertEqual(result['records']['count'],1)
        self.assertNotIn('other',(root.parent/'release/records.jsonl').read_text())

    def test_ambiguous_only_input_cannot_create_release(self):
        root=self.scenario(second_row={'uid':'other'})
        with self.assertRaisesRegex(ValueError,'Empty/duplicate'):
            self.freeze(root)
        self.assertFalse((root.parent/'release').exists())

    def test_unique_nonstrong_row_is_excluded_from_mixed_input(self):
        root=self.scenario(packets=[(BASE_NS,frame()),(BASE_NS+1_000_000,frame(port=40001))],
            second_row={'uid':'nonstrong','ts':str(Decimal(BASE_NS+1_000_000)/1_000_000_000),
                'id.orig_p':'40001','duration':'-','orig_pkts':'0','orig_ip_bytes':'0'})
        result=self.freeze(root)
        self.assertEqual(result['records']['count'],1)
        self.assertEqual(result['excluded']['nonstrong_unique'],1)
        self.assertNotIn('nonstrong',(root.parent/'release/records.jsonl').read_text())

    def test_expected_counts_fail_before_writing(self):
        root=self.scenario()
        with self.assertRaisesRegex(ValueError,'Expected frozen class counts'):
            self.freeze(root,expected_label_counts={'Benign':869,'Malicious':1615})
        self.assertFalse((root.parent/'release').exists())

    def test_byte_reproducibility_and_no_overwrite(self):
        root=self.scenario()
        self.freeze(root,'one');self.freeze(root,'two')
        for name in ('manifest.json','records.jsonl'):
            self.assertEqual((root.parent/'one'/name).read_bytes(),(root.parent/'two'/name).read_bytes())
        with self.assertRaises(FileExistsError):self.freeze(root,'one')

    def test_changed_saved_acceptance_flag_rejected(self):
        root=self.scenario()
        path=root/'validation/label-linkage-v1/flow_label_links.jsonl'
        row=json.loads(path.read_bytes());row['strong_one_to_one_publisher_link']=False
        path.write_text(json.dumps(row)+'\n')
        with self.assertRaisesRegex(ValueError,'Saved validation differs'):
            self.freeze(root)

    def test_tampered_release_label_rejected_on_reload(self):
        root=self.scenario();self.freeze(root)
        path=root.parent/'release/records.jsonl'
        row=json.loads(path.read_bytes());row['original_official_label']='Benign'
        path.write_text(json.dumps(row)+'\n')
        with self.assertRaisesRegex(ValueError,'does not reproduce'):
            verify_subset(root,root.parent/'release')

    def test_changed_source_provenance_rejected(self):
        root=self.scenario();self.freeze(root)
        path=root/'metadata/provenance.json'
        row=json.loads(path.read_bytes());row['scenario']='different';path.write_text(json.dumps(row))
        with self.assertRaises(ValueError):verify_subset(root,root.parent/'release')


if __name__=='__main__':unittest.main()
