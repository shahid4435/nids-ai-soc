"""Lossless lexical/schema tests and reuse of existing strict linkage semantics."""

import base64
from collections import Counter
import copy
import json
from pathlib import Path
import tempfile
import unittest

from ml.pipeline.store import file_sha256
from ml.preprocessing import test_validate_iot23 as fixtures
from ml.preprocessing.iot23_annotations import (parse_annotations,normalized_bytes,
    read_for_linkage,reconstruct,export_annotations,validate_with_annotations)


class AnnotationAdapterTests(unittest.TestCase):
    def fixture(self,**changes):
        helper=fixtures.Iot23Tests();helper.setUp();self.addCleanup(helper.doCleanups)
        helper.prepare(changes=changes)
        return helper

    def mixed(self,path):
        converted=[]
        for raw in path.read_text().splitlines():
            if raw.startswith(('#fields\t','#types\t')) or not raw.startswith('#'):
                values=raw.split('\t')
                if raw.startswith('#fields\t'):values[-1]='detailed-label'
                if raw.startswith('#types\t'):values[-3:]=['set[string]','string','string']
                raw='\t'.join(values[:-3]+['   '.join(values[-3:])])
            converted.append(raw)
        path.write_text('\n'.join(converted)+'\n')

    def test_standard_tabs_delegate_to_original_typed_parser(self):
        h=self.fixture()
        old,fields,types=fixtures.read_labels(h.labels)
        rows,normalized,source_types=read_for_linkage(h.labels)
        self.assertEqual(fields,normalized);self.assertEqual(types,source_types)
        self.assertEqual(old,[{k:v for k,v in r.items() if k!='annotation_provenance'} for r in rows])

    def test_mixed_fields_alias_names_only_and_preserve_label(self):
        h=self.fixture(label='Benign',det_label='DDoS');self.mixed(h.labels)
        doc=parse_annotations(h.labels)
        self.assertEqual(doc['source_fields'][-1],'detailed-label')
        self.assertEqual(doc['normalized_fields'][-1],'det_label')
        self.assertEqual(doc['records'][0]['source_values'],doc['records'][0]['normalized_values'])
        rows,_,_=read_for_linkage(h.labels)
        self.assertEqual(rows[0]['raw']['label'],'Benign')
        self.assertEqual(rows[0]['raw']['det_label'],'DDoS')
        self.assertEqual(reconstruct(doc),h.labels.read_bytes())

    def test_empty_fields_preserved_at_start_middle_and_end(self):
        for tail in ('   Benign   -','-      -','-   Benign   '):
            h=self.fixture();self.mixed(h.labels)
            lines=h.labels.read_text().splitlines();parts=lines[-1].split('\t');parts[-1]=tail
            parts[7]='';lines[-1]='\t'.join(parts);h.labels.write_text('\n'.join(lines)+'\n')
            doc=parse_annotations(h.labels)
            self.assertTrue(doc['valid'])
            self.assertEqual(doc['records'][0]['source_values'][-3:],tail.split('   '))
            self.assertEqual(read_for_linkage(h.labels)[0][0]['raw']['service'],'')

    def test_hex_escaped_delimiters_remain_literal(self):
        h=self.fixture(service=r'http\x09value\x20\x20\x20suffix',det_label=r'a\x09b')
        self.mixed(h.labels)
        rows,_,_=read_for_linkage(h.labels)
        self.assertEqual(rows[0]['raw']['service'],r'http\x09value\x20\x20\x20suffix')
        self.assertEqual(rows[0]['raw']['det_label'],r'a\x09b')

    def test_literal_quotes_are_not_csv_unquoted(self):
        h=self.fixture(service='"literal"',det_label='"quoted value"');self.mixed(h.labels)
        self.assertEqual(read_for_linkage(h.labels)[0][0]['raw']['det_label'],'"quoted value"')

    def test_quoted_literal_delimiter_is_ambiguous_not_guessed(self):
        h=self.fixture(det_label='"value   with spaces"');self.mixed(h.labels)
        doc=parse_annotations(h.labels)
        self.assertFalse(doc['valid']);self.assertEqual(doc['issues'][0]['code'],'ambiguous_quoted_delimiter')
        self.assertEqual(reconstruct(doc),h.labels.read_bytes())
        with self.assertRaises(ValueError):read_for_linkage(h.labels)

    def test_four_space_separator_rejected_without_strip(self):
        h=self.fixture();self.mixed(h.labels)
        h.labels.write_bytes(h.labels.read_bytes().replace(b'-   Malicious',b'-    Malicious'))
        doc=parse_annotations(h.labels)
        self.assertEqual(doc['issues'][0]['code'],'ambiguous_tail_spacing')

    def test_wrong_tab_width_has_source_location_and_original_bytes(self):
        h=self.fixture();self.mixed(h.labels)
        h.labels.write_bytes(h.labels.read_bytes().replace(b'fixture_uid\t',b'fixture_uid\textra\t'))
        doc=parse_annotations(h.labels);error=doc['issues'][0]
        self.assertEqual(error['code'],'record_width')
        self.assertEqual(error['data_row'],1)
        self.assertIn(b'fixture_uid',base64.b64decode(error['raw_record_base64']))
        self.assertGreater(error['byte_offset'],0)

    def test_invalid_utf8_is_retained_and_next_record_keeps_ordinal(self):
        h=self.fixture()
        data=h.labels.read_bytes();header,record=data.rsplit(b'\n',2)[:2]
        h.labels.write_bytes(header+b'\n\xff\n'+record+b'\n')
        doc=parse_annotations(h.labels)
        self.assertFalse(doc['valid']);self.assertEqual(doc['issues'][0]['data_row'],1)
        self.assertEqual(doc['records'][0]['data_row'],2)
        self.assertEqual(reconstruct(doc),h.labels.read_bytes())

    def test_comments_line_endings_and_no_final_newline_roundtrip(self):
        h=self.fixture();self.mixed(h.labels)
        data=h.labels.read_bytes().replace(b'\n',b'\r\n').rstrip(b'\r\n')
        h.labels.write_bytes(data)
        doc=parse_annotations(h.labels)
        self.assertTrue(doc['valid']);self.assertEqual(reconstruct(doc),data)

    def test_redeclared_schema_fails_closed(self):
        h=self.fixture()
        h.labels.write_bytes(h.labels.read_bytes()+b'#fields\tts\tuid\n')
        self.assertEqual(parse_annotations(h.labels)['issues'][0]['code'],'schema_redefinition')
        with self.assertRaises(ValueError):read_for_linkage(h.labels)

    def test_alias_collision_cannot_select_one_of_two_detail_fields(self):
        h=self.fixture();lines=[]
        for line in h.labels.read_text().splitlines():
            if line.startswith('#fields\t'):line+='\tdetailed-label'
            elif line.startswith('#types\t'):line+='\tstring'
            elif not line.startswith('#'):line+='\t-'
            lines.append(line)
        h.labels.write_text('\n'.join(lines)+'\n')
        doc=parse_annotations(h.labels)
        self.assertFalse(doc['valid'])
        self.assertIn('alias collision',doc['issues'][0]['message'])

    def test_changed_normalized_values_cannot_bypass_original_record(self):
        h=self.fixture();doc=parse_annotations(h.labels)
        changed=copy.deepcopy(doc);changed['records'][0]['source_values'][-2]='Benign'
        changed['records'][0]['normalized_values'][-2]='Benign'
        with self.assertRaises(ValueError):normalized_bytes(changed)

    def test_export_repeatability_and_no_overwrite(self):
        h=self.fixture();self.mixed(h.labels)
        a,b=h.root/'a',h.root/'b'
        export_annotations(h.labels,a);export_annotations(h.labels,b)
        for name in ('annotations.json','normalized.tsv'):
            self.assertEqual((a/name).read_bytes(),(b/name).read_bytes())
        with self.assertRaises(FileExistsError):export_annotations(h.labels,a)

    def test_semantic_failure_reports_original_record_and_writes_no_tsv(self):
        h=self.fixture(**{'id.orig_h':'not-an-ip'});self.mixed(h.labels)
        doc=export_annotations(h.labels,h.root/'failed')
        self.assertFalse(doc['linkage_parse_ready'])
        self.assertIn('source_reference',doc['typed_validation_error'])
        self.assertFalse((h.root/'failed/normalized.tsv').exists())

    def test_structural_failure_export_retains_valid_and_invalid_rows(self):
        h=self.fixture();self.mixed(h.labels)
        h.labels.write_bytes(h.labels.read_bytes()+b'malformed\n')
        doc=export_annotations(h.labels,h.root/'failed')
        self.assertEqual(len(doc['records']),1);self.assertEqual(len(doc['issues']),1)
        self.assertFalse((h.root/'failed/normalized.tsv').exists())
        self.assertEqual(reconstruct(doc),h.labels.read_bytes())

    def test_real_publisher_excerpts_preserve_all_fields_and_counts(self):
        root=Path(__file__).parent/'fixtures/iot23_annotations_v1'
        for item in json.loads((root/'provenance.json').read_bytes()):
            path=root/item['fixture']
            self.assertEqual(file_sha256(path),item['fixture_sha256'])
            doc=parse_annotations(path);rows,_,_=read_for_linkage(path)
            self.assertEqual(len(rows),3);self.assertTrue(doc['valid'])
            self.assertEqual(reconstruct(doc),path.read_bytes())
            self.assertEqual(set(Counter(r['raw']['label'] for r in rows)),{'Benign','Malicious'})
            for row,source in zip(rows,doc['records'],strict=True):
                self.assertEqual(list(row['raw'].values()),source['source_values'])

    def test_bridge_reuses_strict_linkage_and_restores_raw_provenance(self):
        h=self.fixture();self.mixed(h.labels)
        provenance=json.loads(h.provenance.read_bytes());provenance['publisher_labels_sha256']=file_sha256(h.labels)
        h.provenance.write_text(json.dumps(provenance))
        result=validate_with_annotations(h.pcap,h.labels,h.first,h.repeat,h.provenance,h.root/'adapted')
        self.assertEqual(result['strong_one_to_one_flows'],1)
        self.assertFalse(result['training_ready']);self.assertEqual(result['group_acceptance'],'not_assessed')
        link=json.loads((h.root/'adapted/flow_label_links.jsonl').read_bytes());candidate=link['candidates'][0]
        self.assertIn(file_sha256(h.labels),candidate['source_reference'])
        self.assertEqual(candidate['original_fields']['detailed-label'],'fixture detailed label')
        self.assertNotIn('det_label',candidate['original_fields'])
        self.assertEqual(candidate['normalized_fields']['det_label'],'fixture detailed label')
        self.assertNotEqual(result['official_label_file_sha256'],result['annotation_adapter']['normalized_sha256'])

    def test_bridge_rejects_unverified_original_digest(self):
        h=self.fixture();self.mixed(h.labels)
        with self.assertRaisesRegex(ValueError,'Original publisher annotation digest mismatch'):
            validate_with_annotations(h.pcap,h.labels,h.first,h.repeat,h.provenance,h.root/'out')
        self.assertFalse((h.root/'out').exists())


if __name__=='__main__':unittest.main()
