"""Explicit publisher metadata tails are inspected, never used to infer labels."""

from pathlib import Path
import tempfile
import unittest

from ml.preprocessing.audit_iot23_annotations import audit_annotations
from ml.preprocessing import test_validate_iot23 as fixtures


class AnnotationAuditTests(unittest.TestCase):
    def sample(self,tail='-   Benign   DDoS'):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        path=Path(tmp.name)/'labels'
        fields=fixtures.FIELDS[:-3]+['tunnel_parents   label   detailed-label']
        values=['-']*len(fields)
        for key,value in dict(ts='1.000001',uid='u1',proto='tcp',duration='-').items():values[fields.index(key)]=value
        values[-1]=tail
        path.write_text('#separator \\x09\n#fields\t'+'\t'.join(fields)+'\n#types\t'+'\t'.join(['string']*(len(fields)-1)+['set[string]   string   string'])+'\n'+'\t'.join(values)+'\n')
        return path

    def test_explicit_label_not_inferred_from_attack_detail(self):
        result=audit_annotations(self.sample())
        self.assertEqual(result['original_label_counts'],{'Benign':1})
        self.assertEqual(result['original_detail_counts'],{'DDoS':1})
        self.assertFalse(result['strict_linkage_parser_compatible'])
        self.assertIsNone(result['defensibly_linked_native_flows'])

    def test_unknown_label_preserved_not_mapped(self):
        self.assertEqual(audit_annotations(self.sample('-   Unknown   -'))['original_label_counts'],{'Unknown':1})

    def test_wrong_tail_delimiter_rejected(self):
        with self.assertRaises(ValueError):audit_annotations(self.sample('- Benign -'))


if __name__=='__main__':unittest.main()
