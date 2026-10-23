"""Freeze existing strong publisher associations; no label mapping or fitting.

Output is a provenance manifest, not a train/validation/test split. Rebuilding
replays the PCAP using the unchanged linkage validator before selecting rows.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing import validate_iot23 as linkage

SCHEMA = 'nids-labelled-flow-subset-v1'
VERSION = 'iot23-strong-subset-freezer-v1'


def build_subset(scenario, *, release_version, expected_label_counts=None):
    """Return canonical bytes derived only from revalidated, unique strong links."""
    if not isinstance(release_version,str) or not release_version.strip():
        raise ValueError('Nonempty manifest version required')
    scenario = Path(scenario)
    provenance = scenario/'metadata/provenance.json'
    metadata = json.loads(provenance.read_bytes())
    scenario_id = metadata.get('scenario')
    if not isinstance(scenario_id, str) or not scenario_id:
        raise ValueError('Explicit provenance scenario identity required')
    pcaps = sorted((scenario/'pcap').glob('*.pcap'))
    if len(pcaps) != 1:
        raise ValueError('Exactly one original PCAP required per subset group')
    pcap = pcaps[0]
    labels = scenario/'labels/conn.log.labeled'
    extraction = scenario/'validation/native-integration-flows-v1'
    saved = scenario/'validation/label-linkage-v1'
    inputs = [pcap, labels, provenance, extraction/'manifest.json', extraction/'flows.jsonl',
              extraction/'features.csv', saved/'validation.json', saved/'flow_label_links.jsonl']
    sources = {str(p.relative_to(scenario)):dict(sha256=file_sha256(p),bytes=p.stat().st_size) for p in inputs}
    with tempfile.TemporaryDirectory(prefix='iot23-subset-') as tmp:
        fresh = Path(tmp)/'revalidated'
        report = linkage.validate(pcap, labels, extraction, extraction, provenance, fresh)
        for name in ('flow_label_links.jsonl', 'validation.json'):
            if file_sha256(fresh/name) != file_sha256(saved/name):
                raise ValueError('Saved validation differs from current evidence/validator')
    if not report['publisher_pcap_digest_verified'] or not report['publisher_labels_digest_verified']:
        raise ValueError('Publisher evidence digests must be verified')
    with (extraction/'flows.jsonl').open() as stream:
        flows = {row['flow_id']:row for row in map(json.loads,stream)}
    official, _, _ = linkage.read_labels(labels)
    by_uid = {r['raw']['uid']:r for r in official}
    selected, labels_count, details_count = [], Counter(), Counter()
    seen_uid = set()
    with (saved/'flow_label_links.jsonl').open() as stream:
        for link in map(json.loads,stream):
            if not link['strong_one_to_one_publisher_link']:
                continue
            if link['status']!='unique_candidate' or len(link['candidates'])!=1 or not link['packet_facts_verified']:
                raise ValueError('Strong link violates unique verified membership')
            candidate = link['candidates'][0]
            uid = candidate['uid']
            if uid in seen_uid or candidate['source_degree']!=1 or not candidate['checks']['strong']:
                raise ValueError('Publisher record reused or not strongly linked')
            seen_uid.add(uid)
            flow = flows[link['flow_id']]
            row = by_uid[uid]
            if candidate['original_fields']!=row['raw'] or link['linked_publisher_label']!=row['raw']['label']:
                raise ValueError('Official labels/fields must remain unchanged')
            labels_count[row['raw']['label']] += 1
            details_count[row['raw']['det_label']] += 1
            record = dict(schema_version=SCHEMA, manifest_version=release_version,
                dataset='IoT-23', scenario_id=scenario_id, capture_id=flow['capture_id'],
                native_flow_id=flow['flow_id'], official_flow_id=uid,
                original_official_label=row['raw']['label'], original_official_det_label=row['raw']['det_label'],
                official_source=dict(reference=candidate['source_reference'],data_row=row['data_row'],
                    line_number=row['line_number'],raw_fields=row['raw'],
                    start_epoch_ns=row['start'],end_epoch_ns=row['end'],
                    timing_basis='publisher duration retained; unset remains unknown'),
                native_flow={k:flow[k] for k in ('source','destination','protocol','start_epoch_ns','end_epoch_ns',
                    'start_utc','end_utc','packet_ranges','end_basis','boundary_completeness')},
                extraction=dict(extractor_version=native.VERSION,feature_schema_version=native.SCHEMA,
                    source_flow_reference='validation/native-integration-flows-v1/flows.jsonl#'+flow['flow_id']),
                correspondence=dict(direction=candidate['direction'],checks=candidate['checks'],
                    source_degree=1,packet_facts_verified=True),
                partition=None)
            record['record_id']='subset-row:sha256:'+digest(record)
            selected.append(record)
    if dict(labels_count)!=report['strong_publisher_label_counts'] or len(selected)!=report['strong_one_to_one_flows']:
        raise ValueError('Subset differs from validated strong inventory')
    if expected_label_counts is not None and dict(labels_count)!=expected_label_counts:
        raise ValueError('Expected frozen class counts differ')
    if not selected or len({r['native_flow_id'] for r in selected})!=len(selected):
        raise ValueError('Empty/duplicate subset')
    records = b''.join(encode(r)+b'\n' for r in sorted(selected,key=lambda r:r['native_flow_id']))
    manifest = dict(schema_version=SCHEMA,manifest_version=release_version,freezer_version=VERSION,
        dataset='IoT-23',scenario_id=scenario_id,capture_id=report['native_extraction']['capture_id'],
        capture_sha256=report['native_extraction']['capture_sha256'],
        official_labels_sha256=report['official_label_file_sha256'],
        source_artifacts=sources,source_urls=metadata.get('source_urls',{}),
        source_code_sha256=dict(freezer=file_sha256(__file__),validator=file_sha256(linkage.__file__),
            extractor=file_sha256(native.__file__)),
        extraction_contract={k:report['native_extraction'][k] for k in ('extractor_version','schema_version',
            'feature_order','feature_semantics','segmentation','timing_basis')},
        records=dict(path='records.jsonl',sha256=hashlib.sha256(records).hexdigest(),count=len(selected)),
        original_label_counts=dict(labels_count),original_det_label_counts=dict(details_count),
        selection='existing strong_one_to_one_publisher_link == true; no additional acceptance',
        excluded=dict(ambiguous=report['native_flow_status_counts']['ambiguous'],
            nonstrong_unique=report['native_flow_status_counts']['unique_candidate']-len(selected),
            unmatched=report['native_flow_status_counts']['unmatched'],conflicting=report['native_flow_status_counts']['conflicting']),
        split_policy=dict(group_id=report['native_extraction']['capture_id'],group_count=1,
            partition=None,random_row_split_permitted=False),
        labels_reinterpreted=False,training_ready=False,historical_pcap_ml_status='pcap_unvalidated',
        historical_model_separation='no historical model/dataset dependency; separate integration dataset namespace',
        limitations=['selected subset; excludes unresolved connections and fragmented traffic',
            'one capture/scenario group; independent evaluation groups not established',
            'publisher annotations preserved; not independent guarantees of malicious intent'])
    manifest['manifest_id']='subset:sha256:'+digest(manifest)
    if any(file_sha256(scenario/path)!=item['sha256'] for path,item in sources.items()):
        raise ValueError('Inputs changed while freezing')
    return encode(manifest)+b'\n',records


def freeze_subset(scenario, output, *, release_version, expected_label_counts=None):
    output = Path(output)
    if output.exists():
        raise FileExistsError(output)
    manifest, records = build_subset(scenario,release_version=release_version,expected_label_counts=expected_label_counts)
    output.mkdir(parents=True,exist_ok=False)
    (output/'records.jsonl').write_bytes(records)
    # Manifest is written last: a partial directory is not a completed release.
    (output/'manifest.json').write_bytes(manifest)
    return json.loads(manifest)


def verify_subset(scenario, output):
    """Reload and reconstruct against raw evidence, detecting coherent relabelling too."""
    output = Path(output)
    stored = json.loads((output/'manifest.json').read_bytes())
    expected, records = build_subset(scenario,release_version=stored['manifest_version'])
    if expected!=(output/'manifest.json').read_bytes() or records!=(output/'records.jsonl').read_bytes():
        raise ValueError('Frozen subset does not reproduce from original evidence')
    return stored


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--release-version',required=True)
    parser.add_argument('--expected-benign',type=int,required=True)
    parser.add_argument('--expected-malicious',type=int,required=True)
    args=parser.parse_args()
    result=freeze_subset(args.scenario,args.output,release_version=args.release_version,
        expected_label_counts={'Benign':args.expected_benign,'Malicious':args.expected_malicious})
    print(json.dumps({k:result[k] for k in ('manifest_id','records','original_label_counts','training_ready')},indent=2))


if __name__=='__main__':
    main()
