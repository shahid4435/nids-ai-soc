"""Capture-local release metadata; reuse the existing packet-backed fixtures."""
import gzip
import json
import unittest
from unittest.mock import patch

from ml.pipeline.schema import digest
from ml.pipeline.store import file_sha256
from ml.preprocessing import freeze_iot23_group_subset as group
from ml.preprocessing import test_freeze_iot23_validated_subset as fixtures


class GroupSubsetTests(unittest.TestCase):
    def fixture(self):
        helper = fixtures.ValidatedSubsetTests()
        self.addCleanup(helper.doCleanups)
        root = helper.fixture()
        return root, helper.counts

    def freeze(self, root, counts, name='group-release'):
        return group.freeze_group_subset(root, root.parent/name,
            release_version='fixture-strong-v1', expected_label_counts=counts)

    def test_only_planning_metadata_changes_and_original_release_is_untouched(self):
        root, counts = self.fixture()
        old = root.parent/'original-release'
        original = group.upstream.freeze_validated_subset(root, old,
            release_version='fixture-strong-v1', expected_label_counts=counts)
        before = {p: file_sha256(p) for folder in (root, old)
                  for p in folder.rglob('*') if p.is_file()}
        manifest = self.freeze(root, counts)
        release = root.parent/'group-release'
        self.assertEqual((release/'records.jsonl.gz').read_bytes(), (old/'records.jsonl.gz').read_bytes())
        self.assertEqual(before, {p: file_sha256(p) for p in before})
        self.assertEqual(manifest['schema_version'], original['schema_version'])
        self.assertEqual(manifest['records'], original['records'])
        self.assertEqual(manifest['source_artifacts'], original['source_artifacts'])
        self.assertEqual(manifest['extraction_contract'], original['extraction_contract'])
        self.assertEqual(manifest['source_code_sha256']['validated'], original['source_code_sha256']['validated'])
        self.assertEqual(manifest['source_code_sha256']['upstream_freezer'], file_sha256(group.upstream.__file__))
        self.assertEqual(manifest['source_code_sha256']['freezer'], file_sha256(group.__file__))
        self.assertEqual(manifest['upstream_freezer'], dict(version=group.upstream.VERSION,
                                                         manifest_id=original['manifest_id']))
        self.assertEqual(manifest['freezer_version'], group.VERSION)
        for key in set(original)-{'manifest_id', 'limitations', 'freezer_version', 'source_code_sha256'}:
            self.assertEqual(manifest[key], original[key], key)
        self.assertNotIn(group.OLD_LIMITATION, manifest['limitations'])
        self.assertIn(group.CAPTURE_LIMITATION, manifest['limitations'])
        self.assertEqual(manifest['limitations'],
                         [group.LIMITATION_REPLACEMENTS.get(x, x) for x in original['limitations']])
        report = json.loads((root/(group.upstream.LINKS+'/validation.json')).read_bytes())
        summary = manifest['source_validation_summary']
        self.assertEqual(summary, dict(source_reference=group.upstream.LINKS+'/validation.json',
            source_sha256=file_sha256(root/(group.upstream.LINKS+'/validation.json')),
            official_record_count=report['official_flow_count'], official_label_counts=report['official_label_counts'],
            native_flow_count=report['native_extraction']['flow_count'],
            retained_record_count=report['strong_one_to_one_flows'],
            retained_label_counts=report['strong_publisher_label_counts'],
            strong_native_coverage_percent=report['strong_coverage_percent'],
            native_windows_with_invalid_transport_checksum=report['native_windows_with_invalid_transport_checksum'],
            strong_windows_with_invalid_transport_checksum=report['strong_windows_with_invalid_transport_checksum']))
        self.assertEqual(summary['official_record_count'], 1)
        self.assertEqual(summary['native_flow_count'], 1)
        self.assertEqual(summary['retained_record_count'], 1)
        self.assertEqual(summary['strong_native_coverage_percent'], 100)
        self.assertEqual(summary['native_windows_with_invalid_transport_checksum'], 0)
        self.assertEqual(summary['strong_windows_with_invalid_transport_checksum'], 0)
        self.assertFalse(manifest['training_ready'])
        self.assertFalse(manifest['labels_reinterpreted'])
        self.assertIsNone(manifest['split_policy']['partition'])
        self.assertFalse(manifest['split_policy']['random_row_split_permitted'])
        with gzip.open(release/'records.jsonl.gz', 'rt') as stream:
            row, = [json.loads(line) for line in stream]
        self.assertEqual(row['original_official_label'], 'Malicious')
        self.assertIsNone(row['partition'])
        reloaded = json.loads((release/'manifest.json').read_bytes())
        identifier = reloaded.pop('manifest_id')
        self.assertEqual(identifier, 'subset:sha256:'+digest(reloaded))

    def test_repeated_builds_are_byte_identical(self):
        root, counts = self.fixture()
        self.freeze(root, counts, 'group-first')
        self.freeze(root, counts, 'group-repeat')
        for name in ('records.jsonl.gz', 'manifest.json'):
            self.assertEqual((root.parent/'group-first'/name).read_bytes(),
                             (root.parent/'group-repeat'/name).read_bytes())

    def test_existing_output_is_not_overwritten_or_revalidated(self):
        root, counts = self.fixture()
        release = root.parent/'group-release'
        release.mkdir()
        marker = release/'existing'
        marker.write_bytes(b'preserve')
        with patch.object(group.upstream, 'freeze_validated_subset',
                          side_effect=AssertionError('must refuse before rebuilding')):
            with self.assertRaises(FileExistsError): self.freeze(root, counts)
        self.assertEqual(marker.read_bytes(), b'preserve')

    def test_source_failure_has_no_completion_manifest(self):
        root, counts = self.fixture()
        with (root/'labels/conn.log.labeled').open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'fingerprint'):
            self.freeze(root, counts)
        self.assertFalse((root.parent/'group-release/manifest.json').exists())
        self.assertEqual(list(root.parent.glob('.iot23-group-freeze-*')), [])

    def test_unexpected_upstream_manifest_is_not_published(self):
        root, counts = self.fixture()
        with patch.object(group.upstream, 'freeze_validated_subset', return_value={'manifest_id': 'invalid'}):
            with self.assertRaisesRegex(ValueError, 'Unexpected upstream'):
                self.freeze(root, counts)
        self.assertEqual(list((root.parent/'group-release').iterdir()), [])

    def test_record_publication_failure_has_no_completion_manifest(self):
        root, counts = self.fixture()
        with patch.object(group.os, 'link', side_effect=OSError('publication failed')):
            with self.assertRaisesRegex(OSError, 'publication failed'):
                self.freeze(root, counts)
        self.assertFalse((root.parent/'group-release/manifest.json').exists())
        self.assertEqual(list(root.parent.glob('.iot23-group-freeze-*')), [])

    def test_changed_source_report_is_not_copied_into_release_metadata(self):
        root, counts = self.fixture()
        build = group.upstream.freeze_validated_subset
        def changed(*args, **kwargs):
            result = build(*args, **kwargs)
            with (root/(group.upstream.LINKS+'/validation.json')).open('ab') as stream:
                stream.write(b' ')
            return result
        with patch.object(group.upstream, 'freeze_validated_subset', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'Pinned source validation report differs'):
                self.freeze(root, counts)
        self.assertFalse((root.parent/'group-release/manifest.json').exists())


if __name__ == '__main__':
    unittest.main()
