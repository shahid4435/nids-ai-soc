"""Partition tests use tiny explicit synthetic annotations, never real fitting."""

from collections import Counter
from contextlib import redirect_stdout
from decimal import Decimal
import copy
import gzip
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from ml.pipeline.schema import digest, encode
from ml.preprocessing import materialize_iot23_partitions as subject
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing import freeze_iot23_validated_subset as freezer
from ml.preprocessing.freeze_iot23_subset import freeze_subset
from ml.preprocessing.test_deterministic_flows import BASE_NS, frame, write_capture
from ml.preprocessing.test_validate_iot23 import FIELDS
from ml.preprocessing.validate_iot23 import validate as legacy_validate
from ml.preprocessing.validate_iot23_disk import validate as disk_validate


class PartitionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='partition-fixture-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.plan = copy.deepcopy(subject._read(subject.DEFAULT_STRATEGY))
        self.plan['pairwise_source_evidence'] = []
        self.plan['sources'] = {}
        with redirect_stdout(io.StringIO()):
            for index, (group, role) in enumerate((('9', 'training'), ('3', 'validation'), ('34', 'test'))):
                self.make_group(group, role, index)
        self.plan['proposed_selection']['training']['unselected_eligible_counts'] = {'Benign': 0, 'Malicious': 2}
        strategy_file=self.root/subject.DEFAULT_STRATEGY
        strategy_file.parent.mkdir(parents=True)
        strategy_file.write_bytes(encode(self.plan)+b'\n')
        self.strategy = dict(path=subject.DEFAULT_STRATEGY,**subject._pin(strategy_file))

    def make_group(self, group, role, index):
        scenario = self.root/'data/external/iot23'/f'CTU-IoT-Malware-Capture-{group}-1'
        for folder in ('pcap', 'labels', 'metadata', 'validation'):
            (scenario/folder).mkdir(parents=True)
        pcap = scenario/'pcap/original.pcap'
        number = 5 if role == 'training' else 2
        write_capture(pcap, [(BASE_NS+index*100_000_000_000+i*1_000_000, frame(port=40000+i)) for i in range(number)])
        extraction_path = scenario/'validation/native-integration-flows-v1'
        extraction = native.extract_capture(pcap, extraction_path)
        flows = [json.loads(raw) for raw in (extraction_path/'flows.jsonl').read_bytes().splitlines()]
        labels = scenario/'labels/conn.log.labeled'
        with labels.open('w') as stream:
            stream.write('#separator \\x09\n#fields\t'+'\t'.join(FIELDS)+'\n#types\t'+'\t'.join(['string']*len(FIELDS))+'\n')
            for i, flow in enumerate(flows):
                row = dict.fromkeys(FIELDS, '-')
                row.update(ts=str(Decimal(flow['start_epoch_ns'])/1_000_000_000), uid=f'fixture-{group}-{i}',
                    proto='tcp', duration='0', orig_pkts='1', resp_pkts='0', orig_ip_bytes='43', resp_ip_bytes='0',
                    label='Benign' if i == 0 else 'Malicious', det_label='synthetic fixture context')
                row.update({'id.orig_h':'192.0.2.1', 'id.orig_p':str(40000+i), 'id.resp_h':'192.0.2.2','id.resp_p':'21'})
                stream.write('\t'.join(row[name] for name in FIELDS)+'\n')
        provenance = scenario/'metadata/provenance.json'
        provenance.write_bytes(encode(dict(publisher_pcap_sha256=subject.file_sha256(pcap),
            publisher_labels_sha256=subject.file_sha256(labels), scenario=scenario.name,
            source_urls={'scenario':'https://example.invalid/synthetic-fixture'})))
        release = self.root/'data/external/iot23/subsets'/f'fixture-{group}'
        if group == '34':
            destination = scenario/'validation/label-linkage-v1'
            legacy_validate(pcap, labels, extraction_path, extraction_path, provenance, destination)
            manifest = freeze_subset(scenario, release, release_version='fixture-34')
        else:
            destination = scenario/'validation/label-linkage-disk-v1'
            report = disk_validate(pcap, labels, extraction_path, extraction_path, provenance, destination)
            with gzip.open(destination/'flow_label_links.jsonl.gz', 'rb') as stream:
                links = list(map(json.loads, stream))
            release.mkdir(parents=True)
            rows = [freezer._record(flow, link, labels.read_bytes(), subject.file_sha256(labels),
                scenario.name, 'fixture-'+group, ordinal) for ordinal, (flow, link) in enumerate(zip(flows,links),1)]
            subject._write_rows(release/'records.jsonl.gz', rows)
            artifact_names = ['pcap/original.pcap', 'labels/conn.log.labeled', 'metadata/provenance.json',
                'validation/native-integration-flows-v1/manifest.json']
            manifest = dict(schema_version=freezer.SCHEMA, manifest_version='fixture-'+group,
                manifest_id='', capture_id=extraction['capture_id'], capture_sha256=extraction['capture_sha256'],
                official_labels_sha256=subject.file_sha256(labels), scenario_id=scenario.name,
                original_label_counts=dict(Counter(r['original_official_label'] for r in rows)),
                original_det_label_counts=dict(Counter(r['original_official_det_label'] for r in rows)),
                source_artifacts={name:subject._pin(scenario/name) for name in artifact_names},
                records=dict(path='records.jsonl.gz', **subject._pin(release/'records.jsonl.gz'),count=len(rows)),
                split_policy={'partition':None}, training_ready=False, extraction_contract=extraction)
            manifest.pop('manifest_id')
            manifest['manifest_id'] = 'subset:sha256:'+digest(manifest)
            (release/'manifest.json').write_bytes(encode(manifest)+b'\n')
        relative = lambda p:str(p.relative_to(self.root))
        self.plan['sources'][group] = dict(manifest_file=dict(path=relative(release/'manifest.json'),**subject._pin(release/'manifest.json')),
            manifest_id=manifest['manifest_id'], capture_id=manifest['capture_id'], capture_sha256=manifest['capture_sha256'],
            annotation_sha256=manifest['official_labels_sha256'], release_version=manifest['manifest_version'],
            record_schema_version=manifest['schema_version'], scenario_id=scenario.name,
            available_count=manifest['records']['count'], original_label_counts=manifest['original_label_counts'],
            original_detailed_label_counts=manifest['original_det_label_counts'],
            records_file=dict(path=relative(release/manifest['records']['path']),**subject._pin(release/manifest['records']['path'])),
            validation_report=dict(path=relative(destination/'validation.json'),**subject._pin(destination/'validation.json')))
        labels_count = {'Benign':1, 'Malicious':2 if role == 'training' else 1}
        self.plan['proposed_selection'][role].update(source=group,count=sum(labels_count.values()),original_label_counts=labels_count)

    def build(self, name='one'):
        with redirect_stdout(io.StringIO()):
            return subject._build(self.root, self.plan, self.root/name, self.strategy)

    def rows(self, name, role):
        with gzip.open(self.root/name/(role+'.jsonl.gz'), 'rb') as stream:
            return list(map(json.loads, stream))

    def verify(self, name='one'):
        with patch.object(subject, 'load_strategy', return_value=self.plan), redirect_stdout(io.StringIO()):
            return subject.verify(self.root, self.root/name)

    def source_rows(self, group='9'):
        path = self.root/self.plan['sources'][group]['records_file']['path']
        with subject._open_rows(path) as stream:
            return list(map(json.loads, stream))

    def test_exact_counts_and_all_exclusions_recorded(self):
        manifest = self.build()
        self.assertEqual(manifest['partitions']['training']['original_label_counts'],{'Benign':1,'Malicious':2})
        self.assertEqual(len(self.rows('one','validation')),2)
        self.assertEqual(len(self.rows('one','test')),2)
        excluded = self.rows('one','training_not_selected')
        self.assertEqual(len(excluded),2)
        self.assertEqual({r['reason'] for r in excluded},{'training_budget_not_selected'})

    def test_sha_ranking_selects_exact_lowest_without_replacement(self):
        source = self.source_rows()
        expected = sorted((r for r in source if r['original_official_label']=='Malicious'),
            key=lambda r:subject.rank_key(r,self.plan['sources']['9']['manifest_id']))[:2]
        self.build()
        got = {r['source_record']['record_id'] for r in self.rows('one','training') if r['original_official_label']=='Malicious'}
        self.assertEqual(got,{r['record_id'] for r in expected})
        self.assertEqual(expected, sorted(reversed([r for r in source if r['original_official_label']=='Malicious']),
            key=lambda r:subject.rank_key(r,self.plan['sources']['9']['manifest_id']))[:2])

    def test_rank_uses_exact_canonical_payload_and_no_newline(self):
        row=self.source_rows()[0];manifest=self.plan['sources']['9']['manifest_id']
        expected=hashlib.sha256(json.dumps(dict(policy_version=subject.POLICY,seed=42,
            source_manifest_id=manifest,record_id=row['record_id']),sort_keys=True,separators=(',',':'),
            ensure_ascii=True,allow_nan=False).encode()).hexdigest()
        self.assertEqual(subject.rank_key(row,manifest),(expected,row['native_flow_id'],row['official_flow_id'],row['record_id']))

    def test_repeated_builds_and_independent_verification_are_byte_identical(self):
        first=self.build();self.build('two')
        for name in ['manifest.json',*first['files']]:
            self.assertEqual((self.root/'one'/name).read_bytes(),(self.root/'two'/name).read_bytes())
        self.assertEqual(self.verify()['dataset_status'],'READY')

    def test_complete_provenance_and_native_feature_reference(self):
        manifest=self.build()
        for role in subject.ROLES:
            for row in self.rows('one',role):
                self.assertEqual(row['capture_id'],manifest['partitions'][role]['capture_id'])
                self.assertTrue(row['source_record']['sha256'])
                self.assertTrue(row['packet_ranges'])
                self.assertEqual(len(row['feature_values']),9)
                self.assertEqual(row['feature_schema_version'],native.SCHEMA)
                self.assertIn(manifest['sources'][role]['annotation_sha256'],row['annotation_record']['reference'])

    def test_frozen_sources_unchanged(self):
        before={str(p):p.read_bytes() for p in (self.root/'data').rglob('*') if p.is_file()}
        self.build();self.verify()
        self.assertTrue(all(Path(p).read_bytes()==raw for p,raw in before.items()))

    def test_collision_and_cross_label_patterns_are_reported_not_removed(self):
        manifest=self.build();audit=manifest['collision_audit']
        self.assertEqual(audit['within_partition']['training']['mixed_label_exact_vectors'],1)
        self.assertEqual(audit['pairwise'][0]['exact']['shared_vectors'],1)
        self.assertIn('Benign|Malicious',audit['pairwise'][0]['exact']['original_label_pair_vector_counts'])
        self.assertEqual(manifest['partitions']['training']['count'],3)

    def test_wrong_feature_order_or_dimensions_rejected(self):
        for order in (list(reversed(native.FEATURES)),list(native.FEATURES)[:-1]):
            with self.subTest(order=order):
                self.plan['native_predictor_contract']['feature_order']=order
                with self.assertRaisesRegex(ValueError,'feature contract'):self.build()

    def test_invalid_selected_numeric_schema_types_and_values_rejected(self):
        sources,_=subject._sources(self.root,self.plan)
        source=sources['training'];original=self.source_rows()[0]
        for value in (float('nan'),float('inf'),-1,True,'43',10**50):
            with self.subTest(value=value):
                row=copy.deepcopy(original);row['native_flow']['features']['fwd_ip_bytes']=value
                with self.assertRaises(ValueError):subject._project(row,source,1,'0'*64,'training',None)
        row=copy.deepcopy(original);del row['native_flow']['features']['bwd_packets']
        with self.assertRaises(ValueError):subject._project(row,source,1,'0'*64,'training',None)

    def test_unchanged_label_and_source_identity_required(self):
        sources,_=subject._sources(self.root,self.plan);row=self.source_rows()[0]
        for label in ('Malicious','Unknown'):
            changed=copy.deepcopy(row);changed['original_official_label']=label
            with self.assertRaises(ValueError):subject._membership(changed,sources['training'])

    def test_duplicate_record_identity_fails_without_completion(self):
        original=subject._identifier
        def collide(value,prefix):
            return b'x'*32 if prefix=='subset-row:sha256:' else original(value,prefix)
        with patch.object(subject,'_identifier',side_effect=collide):
            with self.assertRaises(sqlite3.IntegrityError):self.build()
        self.assertFalse((self.root/'one/manifest.json').exists())

    def test_duplicate_native_identity_fails_without_completion(self):
        original=subject._identifier
        def collide(value,prefix):
            return b'x'*32 if prefix=='flow:' else original(value,prefix)
        with patch.object(subject,'_identifier',side_effect=collide):
            with self.assertRaises(sqlite3.IntegrityError):self.build()
        self.assertFalse((self.root/'one/manifest.json').exists())

    def test_cross_partition_record_identity_fails_without_completion(self):
        original=subject._identifier
        train=self.source_rows('9')[0]['record_id'];val=self.source_rows('3')[0]['record_id']
        def collide(value,prefix):
            return original(train,prefix) if value==val else original(value,prefix)
        with patch.object(subject,'_identifier',side_effect=collide):
            with self.assertRaises(sqlite3.IntegrityError):self.build()
        self.assertFalse((self.root/'one/manifest.json').exists())

    def test_equal_rank_digests_use_approved_identity_tiebreaks(self):
        def equal_digest(row,manifest):return ('0'*64,*(row[k] for k in subject.ORDER))
        with patch.object(subject,'rank_key',side_effect=equal_digest):self.build()
        expected=sorted((r for r in self.source_rows() if r['original_official_label']=='Malicious'),
            key=lambda r:tuple(r[k] for k in subject.ORDER))[:2]
        actual=[r['native_flow_id'] for r in self.rows('one','training') if r['original_official_label']=='Malicious']
        self.assertEqual(actual,[r['native_flow_id'] for r in expected])

    def test_original_official_uid_duplicates_rejected(self):
        original=subject._membership
        def duplicate(row,source):
            if source['group']=='9':
                row['official_flow_id']='duplicate-fixture-uid'
                source_row=row['official_source']
                source_row['uid']='duplicate-fixture-uid'
                source_row['original_fields']['uid']='duplicate-fixture-uid'
                source_row['normalized_fields']['uid']='duplicate-fixture-uid'
            return original(row,source)
        with patch.object(subject,'_membership',side_effect=duplicate):
            with self.assertRaises(sqlite3.IntegrityError):self.build()
        self.assertFalse((self.root/'one/manifest.json').exists())

    def test_same_capture_in_two_partitions_rejected(self):
        self.plan['proposed_selection']['validation']['source']='9'
        with self.assertRaisesRegex(ValueError,'capture leakage'):self.build()

    def test_source_tampering_fails_before_publication(self):
        path=self.root/self.plan['sources']['9']['records_file']['path']
        with path.open('ab') as stream:stream.write(b'changed')
        with self.assertRaisesRegex(ValueError,'fingerprint'):self.build()
        self.assertFalse((self.root/'one').exists())

    def test_manifest_content_identity_checked(self):
        source=self.plan['sources']['9'];path=self.root/source['manifest_file']['path']
        manifest=subject._read(path);manifest['training_ready']=True
        path.write_bytes(encode(manifest));source['manifest_file'].update(subject._pin(path))
        with self.assertRaisesRegex(ValueError,'identity/counts'):self.build()

    def test_partition_tampering_detected_by_independent_source_rebuild(self):
        self.build()
        with (self.root/'one/training.jsonl.gz').open('ab') as stream:stream.write(b'changed')
        with self.assertRaisesRegex(ValueError,'does not reproduce'):self.verify()
        self.assertFalse((self.root/'one/verification.json').exists())

    def test_build_and_verification_refuse_overwrite(self):
        self.build()
        with self.assertRaises(FileExistsError):self.build()
        self.verify()
        with self.assertRaises(FileExistsError):self.verify()

    def test_approved_public_policy_rejects_redesigned_counts(self):
        self.root.joinpath('strategy.json').write_bytes(encode(self.plan))
        with self.assertRaisesRegex(ValueError,'assignment/counts'):subject.load_strategy(self.root,'strategy.json')

    def test_root_escape_rejected(self):
        with self.assertRaises(ValueError):subject._path(self.root,'../outside')

    def test_no_publication_inside_frozen_directory(self):
        source=self.root/self.plan['sources']['9']['manifest_file']['path']
        with self.assertRaisesRegex(ValueError,'inside a frozen'):
            subject._build(self.root,self.plan,source.parent/'new-output',self.strategy)


if __name__=='__main__':
    unittest.main()
