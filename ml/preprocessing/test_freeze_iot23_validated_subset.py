"""Streaming release tests; packet fixtures use existing extraction and validation."""
from decimal import Decimal
import gzip
import json
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import freeze_iot23_validated_subset as freezer
from ml.preprocessing import test_validate_iot23 as fixtures
from ml.preprocessing.validate_iot23_disk import validate


class ValidatedSubsetTests(unittest.TestCase):
    def fixture(self, **kwargs):
        helper = fixtures.Iot23Tests(); helper.setUp(); self.addCleanup(helper.doCleanups)
        helper.prepare(**kwargs)
        root = helper.root/'fixture-scenario'
        for part in ('pcap', 'labels', 'metadata', 'validation'):
            (root/part).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(helper.pcap, root/'pcap/original.pcap')
        shutil.copyfile(helper.labels, root/'labels/conn.log.labeled')
        provenance = json.loads(helper.provenance.read_bytes())
        provenance.update(scenario=root.name, source_urls={'scenario': 'https://example.invalid/fixture'},
                          acquired_on='fixture; not a real dataset')
        (root/'metadata/provenance.json').write_bytes(encode(provenance))
        for source, name in ((helper.first, 'native-integration-flows-v1'),
                             (helper.repeat, 'native-integration-flows-v1-repeat')):
            shutil.copytree(source, root/'validation'/name)
        report = validate(root/'pcap/original.pcap', root/'labels/conn.log.labeled',
            root/freezer.NATIVE, root/'validation/native-integration-flows-v1-repeat',
            root/'metadata/provenance.json', root/freezer.LINKS)
        shutil.copytree(root/freezer.LINKS, root/'validation/label-linkage-disk-v1-repeat')
        checks = []
        for relative in (freezer.NATIVE+'/flows.jsonl', freezer.NATIVE+'/features.csv',
                         freezer.NATIVE+'/manifest.json', freezer.LINKS+'/flow_label_links.jsonl.gz',
                         freezer.LINKS+'/validation.json'):
            folder, name = relative.rsplit('/', 1)
            repeat = folder+'-repeat/'+name
            sha = file_sha256(root/relative)
            checks.append(dict(canonical_path=str(Path(root.name)/relative),
                repeat_path=str(Path(root.name)/repeat), first_sha256=sha, repeat_sha256=sha, byte_identical=True))
        (root/'validation/reproducibility.json').write_bytes(encode(dict(checks=checks)))
        self.counts = report['strong_publisher_label_counts']
        return root

    def freeze(self, root, name='release', **kwargs):
        return freezer.freeze_validated_subset(root, root.parent/name, release_version='fixture-strong-v1',
            expected_label_counts=kwargs.get('counts', self.counts))

    def records(self, root, name='release'):
        with gzip.open(root.parent/name/'records.jsonl.gz', 'rt') as stream:
            return [json.loads(line) for line in stream]

    def test_complete_provenance_original_labels_features_and_counts(self):
        root = self.fixture()
        manifest = self.freeze(root)
        row, = self.records(root)
        self.assertEqual(manifest['records']['count'], 1)
        self.assertEqual(manifest['original_label_counts'], {'Malicious': 1})
        self.assertEqual(row['original_official_label'], row['official_source']['original_fields']['label'])
        self.assertEqual(row['official_flow_id'], 'fixture_uid')
        self.assertIn(manifest['official_labels_sha256'], row['official_source']['source_reference'])
        self.assertEqual(row['capture_id'], 'capture:sha256:'+manifest['capture_sha256'])
        self.assertTrue(row['native_flow']['packet_ranges'])
        self.assertEqual(len(row['native_flow']['features']), 9)
        self.assertIsNone(row['partition'])
        self.assertFalse(manifest['training_ready'])
        self.assertEqual(manifest['linkage_version'], freezer.linkage.VERSION)
        self.assertEqual(file_sha256(root.parent/'release/records.jsonl.gz'), manifest['records']['sha256'])

    def test_two_releases_are_byte_identical_without_running_validation(self):
        root = self.fixture()
        with patch.object(freezer.linkage, 'validate', side_effect=AssertionError('must reuse saved artifacts')):
            self.freeze(root, 'one'); self.freeze(root, 'two')
        for name in ('manifest.json', 'records.jsonl.gz'):
            self.assertEqual((root.parent/'one'/name).read_bytes(), (root.parent/'two'/name).read_bytes())

    def test_refuses_overwrite(self):
        root = self.fixture(); self.freeze(root)
        with self.assertRaises(FileExistsError): self.freeze(root)

    def test_count_discrepancy_stops_before_creating_release(self):
        root = self.fixture()
        with self.assertRaisesRegex(ValueError, 'counts differ'):
            self.freeze(root, counts={'Benign': 16542, 'Malicious': 6355282})
        self.assertFalse((root.parent/'release').exists())

    def test_source_annotation_tampering_rejected(self):
        root = self.fixture()
        with (root/'labels/conn.log.labeled').open('ab') as stream: stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'fingerprint'): self.freeze(root)

    def test_saved_link_tampering_rejected(self):
        root = self.fixture()
        with (root/freezer.LINKS/'flow_label_links.jsonl.gz').open('ab') as stream: stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'fingerprint'): self.freeze(root)

    def test_independent_repeat_tampering_rejected(self):
        root = self.fixture()
        with (root/'validation/native-integration-flows-v1-repeat/flows.jsonl').open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'Repeat artifact fingerprint'): self.freeze(root)

    def test_missing_completion_manifest_rejected(self):
        root = self.fixture(); (root/freezer.LINKS/'validation.json').unlink()
        with self.assertRaises(FileNotFoundError): self.freeze(root)

    def test_nonstrong_and_conflicting_records_never_emitted(self):
        for kwargs in ({'changes': {'duration': '-'}},
                       {'second_row': {'uid': 'other', 'label': 'Benign'}}):
            with self.subTest(kwargs=kwargs):
                root = self.fixture(**kwargs)
                # Empty releases are rejected by the explicit source-label gate.
                with self.assertRaisesRegex(ValueError, 'explicit publisher labels'):
                    self.freeze(root)

    def test_no_category_derived_label(self):
        root = self.fixture(changes={'label': 'Benign', 'det_label': 'DDoS'})
        self.freeze(root)
        row, = self.records(root)
        self.assertEqual(row['original_official_label'], 'Benign')
        self.assertEqual(row['original_official_det_label'], 'DDoS')

    def test_raw_annotation_offset_and_bytes_checked(self):
        root = self.fixture()
        with gzip.open(root/freezer.LINKS/'flow_label_links.jsonl.gz', 'rt') as stream:
            link = json.loads(stream.readline())
        flow = json.loads((root/freezer.NATIVE/'flows.jsonl').read_bytes())
        link['candidates'][0]['annotation_provenance']['byte_offset'] += 1
        raw = (root/'labels/conn.log.labeled').read_bytes()
        with self.assertRaisesRegex(ValueError, 'range invalid|bytes differ'):
            freezer._record(flow, link, raw, file_sha256(root/'labels/conn.log.labeled'), root.name, 'v1', 1)

    def test_mixed_input_excludes_unique_nonstrong_without_relabel(self):
        from ml.preprocessing.test_deterministic_flows import BASE_NS, frame
        root = self.fixture(packets=[(BASE_NS, frame()), (BASE_NS+1_000_000, frame(port=40001))],
            second_row={'uid': 'unaccepted', 'ts': str(Decimal(BASE_NS+1_000_000)/1_000_000_000),
                        'id.orig_p': '40001', 'duration': '-', 'orig_pkts': '0', 'orig_ip_bytes': '0'})
        manifest = self.freeze(root)
        self.assertEqual(manifest['records']['count'], 1)
        self.assertEqual(manifest['excluded']['nonstrong_unique'], 1)
        self.assertEqual([r['official_flow_id'] for r in self.records(root)], ['fixture_uid'])

    def test_global_uniqueness_failure_has_no_completion_manifest(self):
        from ml.preprocessing.test_deterministic_flows import BASE_NS, frame
        root = self.fixture(packets=[(BASE_NS, frame()), (BASE_NS+1_000_000, frame(port=40001))],
            second_row={'uid': 'second', 'ts': str(Decimal(BASE_NS+1_000_000)/1_000_000_000),
                        'id.orig_p': '40001'})
        self.assertEqual(self.counts, {'Malicious': 2})
        original = freezer._record
        def duplicate(*args):
            row = original(*args)
            row['official_flow_id'] = 'duplicate'
            return row
        with patch.object(freezer, '_record', side_effect=duplicate):
            with self.assertRaisesRegex(ValueError, 'Duplicate native/official'):
                self.freeze(root)
        self.assertFalse((root.parent/'release/manifest.json').exists())

    def test_strong_flag_cannot_bypass_inconsistent_labels(self):
        root = self.fixture()
        with gzip.open(root/freezer.LINKS/'flow_label_links.jsonl.gz', 'rt') as stream:
            link = json.loads(stream.readline())
        flow = json.loads((root/freezer.NATIVE/'flows.jsonl').read_bytes())
        link['linked_publisher_label'] = 'Benign'
        with self.assertRaisesRegex(ValueError, 'identity/label/checks'):
            freezer._record(flow, link, (root/'labels/conn.log.labeled').read_bytes(),
                file_sha256(root/'labels/conn.log.labeled'), root.name, 'v1', 1)


if __name__ == '__main__':
    unittest.main()
