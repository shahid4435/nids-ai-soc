"""Overlap checks reuse completed synthetic validations, never real labels/models."""

from decimal import Decimal
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import compare_iot23_validated_groups as audit
from ml.preprocessing.audit_iot23_capture_groups import _pair, load_group
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame
from ml.preprocessing import test_freeze_iot23_subset as legacy_fixtures
from ml.preprocessing import test_freeze_iot23_validated_subset as disk_fixtures


class ValidatedGroupComparisonTests(unittest.TestCase):
    def disk_group(self, **kwargs):
        helper = disk_fixtures.ValidatedSubsetTests()
        self.addCleanup(helper.doCleanups)
        with redirect_stdout(io.StringIO()):
            return helper.fixture(**kwargs)

    def legacy_group(self, **kwargs):
        helper = legacy_fixtures.SubsetTests()
        self.addCleanup(helper.doCleanups)
        with redirect_stdout(io.StringIO()):
            return helper.scenario(**kwargs)

    def compare(self, left, right):
        with redirect_stdout(io.StringIO()):
            return audit.compare_groups(left, right)

    def frozen_pins(self, root):
        # A tiny synthetic release header tests the consumer's pin checks; the
        # independent freezer suite verifies real release construction itself.
        group = audit._load(root)
        release = root.parent/'frozen-release'
        release.mkdir()
        manifest = dict(schema_version='nids-validated-labelled-flow-subset-v1', manifest_version='fixture-v1',
            capture_id=group['manifest']['capture_id'], capture_sha256=group['manifest']['capture_sha256'],
            official_labels_sha256=group['report']['official_label_file_sha256'],
            original_label_counts=group['report']['strong_publisher_label_counts'],
            records=dict(count=group['report']['strong_one_to_one_flows']),
            source_artifacts={name: dict(sha256=sha, bytes=(root/name).stat().st_size)
                              for name, sha in group['files'].items()})
        manifest['manifest_id'] = 'subset:sha256:'+digest(manifest)
        (release/'manifest.json').write_bytes(encode(manifest))
        return release

    def test_equal_legacy_sources_reproduce_existing_comparison_counts(self):
        root = self.legacy_group()
        expected = _pair(load_group(root), load_group(root))
        result = self.compare(root, root)
        for key in ('capture_sha256_equal', 'capture_time_intervals_overlap',
                    'exact_timestamp_linktype_packet_byte_matches', 'exact_packet_bytes_ignoring_timestamp'):
            self.assertEqual(result[key], expected[key], key)
        for key in ('strong_nine_feature_overlap', 'strong_counter_flag_overlap_without_duration'):
            self.assertEqual({k: v for k, v in result[key].items() if k != 'examples'},
                             {k: v for k, v in expected[key].items() if k != 'examples'})
        self.assertFalse(result['exact_accepted_flow_packet_sequences_ignoring_time']['performed'])

    def test_disk_and_legacy_completed_layouts_can_be_compared(self):
        result = self.compare(self.disk_group(), self.legacy_group())
        self.assertEqual(result['exact_packet_bytes_ignoring_timestamp']['unique_byte_sequences'], 2)
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'], 1)
        self.assertEqual(result['groups'][0]['strong_original_labels'], {'Malicious': 1})

    def test_disjoint_packet_epochs_preserve_time_agnostic_identity(self):
        left = self.disk_group()
        right = self.disk_group(packets=[(BASE_NS+10_000_000_000, frame()),
            (BASE_NS+10_100_000_000, frame(reverse=True))])
        result = self.compare(left, right)
        self.assertFalse(result['capture_sha256_equal'])
        self.assertFalse(result['capture_time_intervals_overlap'])
        self.assertEqual(result['exact_timestamp_linktype_packet_byte_matches'], 0)
        self.assertEqual(result['exact_packet_bytes_ignoring_timestamp']['unique_byte_sequences'], 2)
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'], 1)

    def test_cross_label_vector_collision_does_not_transfer_or_reinterpret_labels(self):
        left = self.disk_group(changes={'label': 'Benign', 'det_label': 'DDoS'})
        right = self.disk_group()
        result = self.compare(left, right)
        self.assertEqual(result['strong_nine_feature_overlap']['source_label_pair_vector_counts'], {'Benign|Malicious': 1})
        self.assertEqual(result['groups'][0]['strong_original_labels'], {'Benign': 1})
        self.assertFalse(result['labels_created'])
        self.assertFalse(result['model_trained'])
        self.assertFalse(result['split_created'])
        self.assertFalse(result['statistical_independence_established'])

    def test_coarse_vector_overlap_preserves_duration_difference(self):
        left = self.disk_group()
        right = self.disk_group(packets=[(BASE_NS, frame()), (BASE_NS+200_000_000, frame(reverse=True))])
        result = self.compare(left, right)
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'], 0)
        self.assertEqual(result['strong_counter_flag_overlap_without_duration']['shared_vector_count'], 1)

    def test_only_saved_strong_associations_contribute_feature_vectors(self):
        left = self.disk_group(changes={'duration': '-'})
        result = self.compare(left, self.disk_group())
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'], 0)
        # Observed raw bytes remain observations even when labels cannot link.
        self.assertEqual(result['exact_packet_bytes_ignoring_timestamp']['unique_byte_sequences'], 2)

    def test_conflicting_associations_do_not_contribute_feature_vectors(self):
        left = self.disk_group(second_row={'uid': 'other', 'label': 'Benign'})
        result = self.compare(left, self.disk_group())
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'], 0)
        self.assertEqual(result['groups'][0]['strong_original_labels'], {})

    def test_aggregation_counts_flows_without_multiplying_label_pair_counts(self):
        left = self.disk_group(packets=[(BASE_NS, frame()), (BASE_NS+1_000_000, frame(port=40001))],
            second_row={'uid': 'second', 'ts': str(Decimal(BASE_NS+1_000_000)/1_000_000_000), 'id.orig_p': '40001'})
        right = self.disk_group(packets=[(BASE_NS, frame())])
        result = self.compare(left, right)
        values = result['strong_nine_feature_overlap']
        self.assertEqual(values['shared_vector_count'], 1)
        self.assertEqual((values['left_flows'], values['right_flows']), (2, 1))
        self.assertEqual(values['source_label_pair_vector_counts'], {'Malicious|Malicious': 1})

    def test_packet_digest_collision_still_requires_exact_bytes(self):
        left = self.disk_group()
        right = self.disk_group(packets=[(BASE_NS, frame(payload=b'xyz')),
            (BASE_NS+100_000_000, frame(reverse=True, payload=b'xyz'))])
        with patch.object(audit, '_packet_key', return_value=b'forced collision'):
            result = self.compare(left, right)
        self.assertEqual(result['exact_packet_bytes_ignoring_timestamp']['unique_byte_sequences'], 0)
        self.assertEqual(result['exact_timestamp_linktype_packet_byte_matches'], 0)
        self.assertEqual(result['strong_nine_feature_overlap']['shared_vector_count'], 1)

    def test_repeat_is_identical_and_sources_remain_unchanged(self):
        left, right = self.disk_group(), self.legacy_group()
        before = {str(p): p.read_bytes() for root in (left, right) for p in root.rglob('*') if p.is_file()}
        first, repeated = self.compare(left, right), self.compare(left, right)
        self.assertEqual(encode(first), encode(repeated))
        self.assertEqual(before, {str(p): p.read_bytes() for root in (left, right) for p in root.rglob('*') if p.is_file()})
        for group in first['groups']:
            for name, sha in group['source_files_sha256'].items():
                root = left if group is first['groups'][0] else right
                self.assertEqual(file_sha256(root/name), sha)

    def test_changed_source_annotation_rejected_before_comparison(self):
        root = self.disk_group()
        with (root/'labels/conn.log.labeled').open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'fingerprint'):
            self.compare(root, root)

    def test_changed_native_or_linkage_fingerprint_rejected(self):
        for relative in ('validation/native-integration-flows-v1/flows.jsonl',
                         'validation/label-linkage-disk-v1/flow_label_links.jsonl.gz'):
            with self.subTest(relative=relative):
                root = self.disk_group()
                with (root/relative).open('ab') as stream:
                    stream.write(b'changed')
                with self.assertRaisesRegex(ValueError, 'integrity|fingerprint'):
                    self.compare(root, root)

    def test_missing_completion_report_is_not_a_validated_source(self):
        root = self.disk_group()
        (root/'validation/label-linkage-disk-v1/validation.json').unlink()
        with self.assertRaisesRegex(ValueError, 'Completed'):
            self.compare(root, root)

    def test_disagreed_completed_strong_counts_fail_closed(self):
        root = self.disk_group()
        path = root/'validation/label-linkage-disk-v1/validation.json'
        report = json.loads(path.read_bytes())
        report['strong_one_to_one_flows'] += 1
        path.write_bytes(encode(report))
        with self.assertRaisesRegex(ValueError, 'membership/counts'):
            self.compare(root, root)

    def test_source_code_fingerprint_is_checked(self):
        root = self.disk_group()
        path = root/'validation/label-linkage-disk-v1/validation.json'
        report = json.loads(path.read_bytes())
        report['source_sha256']['native'] = '0'*64
        path.write_bytes(encode(report))
        with self.assertRaisesRegex(ValueError, 'source code fingerprint'):
            self.compare(root, root)

    def test_cli_refuses_output_overwrite_before_reading_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)/'already-exists.json'
            output.write_text('preserve')
            args = ['compare', '--left', 'absent', '--right', 'absent', '--output', str(output)]
            with patch.object(sys, 'argv', args), patch.object(audit, 'compare_groups', side_effect=AssertionError('must not run')):
                with self.assertRaises(FileExistsError):
                    audit.main()
            self.assertEqual(output.read_text(), 'preserve')

    def test_optional_frozen_manifest_pins_original_evidence_without_reading_release_rows(self):
        root = self.disk_group()
        release = self.frozen_pins(root)
        # This audit uses original, manifest-pinned evidence; it need not scan a
        # second multi-gigabyte record copy to repeat the same comparison.
        self.assertFalse((release/'records.jsonl.gz').exists())
        with redirect_stdout(io.StringIO()):
            result = audit.compare_groups(root, root, left_subset=release)
        frozen = result['groups'][0]['frozen_release']
        self.assertEqual(frozen['manifest_version'], 'fixture-v1')
        self.assertFalse(frozen['records_file_consumed'])

    def test_frozen_fast_path_retains_full_comparison_results(self):
        root = self.disk_group()
        expected = self.compare(root, root)
        release = self.frozen_pins(root)
        with patch.object(audit, '_check_flow', side_effect=AssertionError('immutable flow already validated')):
            with redirect_stdout(io.StringIO()):
                actual = audit.compare_groups(root, root, left_subset=release, right_subset=release)
        for key in ('capture_sha256_equal', 'capture_time_intervals_overlap',
                    'exact_timestamp_linktype_packet_byte_matches', 'exact_packet_bytes_ignoring_timestamp',
                    'strong_nine_feature_overlap', 'strong_counter_flag_overlap_without_duration'):
            self.assertEqual(actual[key], expected[key], key)

    def test_unfrozen_sources_keep_full_per_record_validation(self):
        root = self.disk_group()
        with patch.object(audit, '_check_flow', wraps=audit._check_flow) as checked:
            self.compare(root, root)
        self.assertEqual(checked.call_count, 2)

    def test_frozen_fast_path_never_bypasses_source_hash_mismatch(self):
        root = self.disk_group()
        release = self.frozen_pins(root)
        with (root/'validation/native-integration-flows-v1/flows.jsonl').open('ab') as stream:
            stream.write(b'changed')
        with patch.object(audit, '_check_flow', side_effect=AssertionError('must reject before rows')):
            with self.assertRaisesRegex(ValueError, 'integrity|fingerprint'):
                with redirect_stdout(io.StringIO()):
                    audit.compare_groups(root, root, left_subset=release, right_subset=release)

    def test_rehashed_frozen_manifest_with_wrong_source_pin_is_rejected(self):
        root = self.disk_group()
        release = self.frozen_pins(root)
        path = release/'manifest.json'
        report = json.loads(path.read_bytes())
        report['source_artifacts']['validation/label-linkage-disk-v1/validation.json']['sha256'] = '0'*64
        del report['manifest_id']
        report['manifest_id'] = 'subset:sha256:'+digest(report)
        path.write_bytes(encode(report))
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, 'Frozen release'):
            audit.compare_groups(root, root, left_subset=release)


if __name__ == '__main__':
    unittest.main()
