"""Publish a capture-local manifest using the unchanged validated-subset freezer.

The original record bytes and validated extraction/linkage contracts are retained.
Capture-local limitations and a pinned validation summary replace inherited
capture-specific planning claims; no records or acceptance rules are changed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import freeze_iot23_validated_subset as upstream

VERSION = 'iot23-group-subset-freezer-v1'
OLD_LIMITATION = 'One capture group; no split accepted; third attack-bearing group still required'
CAPTURE_LIMITATION = 'One capture group; no train/validation/test split accepted'
LIMITATION_REPLACEMENTS = {
    OLD_LIMITATION: CAPTURE_LIMITATION,
    'Extreme class imbalance and repeated scanning patterns; rows are not independent attack instances':
        'Assess source versus retained class prevalence, selection bias and repeated patterns; rows are not independent attack instances',
    'Shared laboratory dependencies and cross-label feature collisions remain':
        'Shared laboratory dependencies remain; cross-group feature collisions and label consistency require assessment',
}


def freeze_group_subset(scenario, output, *, release_version, expected_label_counts):
    """Reuse the complete upstream integrity gate and publish completion last.

    The reserved output directory is incomplete until manifest.json exists.
    Staging shares its filesystem, allowing publication without copying records.
    """
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='.iot23-group-freeze-', dir=output.parent) as tmp:
        staging = Path(tmp)/'upstream'
        manifest = upstream.freeze_validated_subset(scenario, staging,
            release_version=release_version, expected_label_counts=expected_label_counts)
        original_id = manifest.pop('manifest_id')
        if (original_id != 'subset:sha256:'+digest(manifest)
                or manifest['schema_version'] != upstream.SCHEMA
                or manifest['freezer_version'] != upstream.VERSION
                or any(manifest['limitations'].count(item) != 1 for item in LIMITATION_REPLACEMENTS)):
            raise ValueError('Unexpected upstream release manifest')
        relative = upstream.LINKS+'/validation.json'
        pinned = manifest['source_artifacts'][relative]
        report_bytes = (Path(scenario)/relative).read_bytes()
        if (len(report_bytes) != pinned['bytes']
                or hashlib.sha256(report_bytes).hexdigest() != pinned['sha256']):
            raise ValueError('Pinned source validation report differs')
        report = json.loads(report_bytes)
        manifest['source_validation_summary'] = dict(source_reference=relative,
            source_sha256=pinned['sha256'], official_record_count=report['official_flow_count'],
            official_label_counts=report['official_label_counts'],
            native_flow_count=report['native_extraction']['flow_count'],
            retained_record_count=report['strong_one_to_one_flows'],
            retained_label_counts=report['strong_publisher_label_counts'],
            strong_native_coverage_percent=report['strong_coverage_percent'],
            native_windows_with_invalid_transport_checksum=report['native_windows_with_invalid_transport_checksum'],
            strong_windows_with_invalid_transport_checksum=report['strong_windows_with_invalid_transport_checksum'])
        manifest['limitations'] = [LIMITATION_REPLACEMENTS.get(item, item)
                                   for item in manifest['limitations']]
        manifest['upstream_freezer'] = dict(version=upstream.VERSION, manifest_id=original_id)
        manifest['freezer_version'] = VERSION
        manifest['source_code_sha256']['upstream_freezer'] = manifest['source_code_sha256']['freezer']
        manifest['source_code_sha256']['freezer'] = file_sha256(__file__)
        manifest['manifest_id'] = 'subset:sha256:'+digest(manifest)
        # Hard links preserve bytes and fail if a destination unexpectedly exists.
        os.link(staging/'records.jsonl.gz', output/'records.jsonl.gz')
        with (output/'manifest.json').open('xb') as stream:
            stream.write(encode(manifest)+b'\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--release-version', required=True)
    parser.add_argument('--expected-benign', type=int, required=True)
    parser.add_argument('--expected-malicious', type=int, required=True)
    args = parser.parse_args()
    manifest = freeze_group_subset(args.scenario, args.output,
        release_version=args.release_version,
        expected_label_counts={'Benign': args.expected_benign, 'Malicious': args.expected_malicious})
    print(encode({key: manifest[key] for key in
                 ('manifest_id', 'records', 'original_label_counts')}).decode())


if __name__ == '__main__':
    main()
