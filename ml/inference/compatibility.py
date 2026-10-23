"""Fail-closed historical PCAP compatibility assessment; not a feature contract.

No caller-supplied flags or feature-status labels can authorise PCAP inference.
A future enabled path requires a separately reviewed executable contract/version.
"""

import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
ASSESSMENT_PATH=ROOT/'documentation/compatibility/disposition-v1/report.json'
ASSESSMENT_SHA256='5b91ed0bf537af926742bbb203e8ec92a12b55c04fe366fc90af0b8158175760'


def _sha(path):
    h=hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda:source.read(1024*1024),b''):h.update(block)
    return h.hexdigest()


def pcap_compatibility_status():
    status=dict(status='pcap_unvalidated',reason='compatibility_unvalidated',pcap_inference_allowed=False,
                model_version='historical-rf-standalone-v1',assessment_version='historical-pcap-disposition-v1',
                assessment_sha256=ASSESSMENT_SHA256,feature_contract_version=None,
                extractor_version=None,historical_schema_version=None,
                assessment_integrity='unavailable',unresolved_features=None)
    try:
        if _sha(ASSESSMENT_PATH)!=ASSESSMENT_SHA256:
            raise ValueError('assessment_digest_mismatch')
        report=json.loads(ASSESSMENT_PATH.read_bytes())
        contract=json.loads((ROOT/'ml/inference/historical_rf_contract.json').read_bytes())
        if ([f['feature'] for f in report['features']]!=contract['feature_names']
                or report['model_sha256']!=contract['model_sha256']
                or report['schema_version']!='nids-feature-semantics-disposition-v1'
                or report['assessment_version']!=status['assessment_version']):
            raise ValueError('assessment_schema_or_model_mismatch')
        if any(_sha(ROOT/path)!=value for path,value in report['source_sha256'].items()):
            raise ValueError('assessment_source_changed')
        status.update(assessment_integrity='verified',unresolved_features=sum(f['final_status']=='unresolved' for f in report['features']),
                      extractor_version=report['extractor_version'],historical_schema_version=contract['schema_version'])
    except (OSError,ValueError,KeyError,TypeError):
        status['assessment_error']='assessment_unavailable_or_stale'
        # Do not treat an unreadable/stale report as permission or rerun research.
    return status


def require_pcap_inference_allowed():
    from .predict import CompatibilityError
    status=pcap_compatibility_status()
    raise CompatibilityError('PCAP inference blocked: compatibility_unvalidated; pcap_unvalidated. '
                             'No fully verified executable PCAP-to-historical-RF feature contract exists. '
                             f"Assessment: {status['assessment_integrity']}.")
