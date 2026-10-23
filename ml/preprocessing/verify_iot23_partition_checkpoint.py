"""Resume partition verification from a complete source-validated SQLite stage.

Does not restart the existing materializer or parse millions of frozen JSON rows
again. The checkpoint is captured from its completed identity/selection stage,
sealed by hashes, and checked against the successful build and frozen inputs.
Every majority-class rank is recalculated and all five outputs are regenerated.
"""

import argparse
from collections import Counter
from contextlib import closing
import copy
import hashlib
import json
import math
from pathlib import Path
import platform
import sqlite3
import tempfile
import zlib

from ml.pipeline.schema import digest, encode
from ml.preprocessing import materialize_iot23_partitions as materializer

VERSION = 'iot23-partition-checkpoint-verification-v1'


def _readonly(path):
    db=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=ro', uri=True, timeout=1)
    db.execute('PRAGMA cache_size=-262144')
    return db


def _counts(db):
    sources = {}
    selected = {}
    source_groups={role:Counter() for role in materializer.ROLES}
    selected_groups={role:Counter() for role in materializer.ROLES}
    for role,label,count in db.execute('SELECT role,label,COUNT(*) FROM identities NOT INDEXED GROUP BY role,label'):
        source_groups[role][label]=count
    for role,label,count in db.execute('''SELECT s.role,i.label,COUNT(*) FROM selected s
            CROSS JOIN identities i ON i.native=s.native GROUP BY s.role,i.label'''):
        selected_groups[role][label]=count
    for role in materializer.ROLES:
        counts = dict(source_groups[role])
        sources[role] = dict(count=sum(counts.values()), original_label_counts=counts)
        selected[role] = dict(selected_groups[role])
    return sources, selected


def _check_counts(plan, sources, selected):
    for role in materializer.ROLES:
        requested = plan['proposed_selection'][role]
        source = plan['sources'][requested['source']]
        if (sources[role]['count'] != source['available_count']
                or sources[role]['original_label_counts'] != source['original_label_counts']
                or selected[role] != requested['original_label_counts']):
            raise ValueError('Checkpoint source/selection counts differ from frozen/approved counts')


def capture(root, index, checkpoint, plan=None, strategy=materializer.DEFAULT_STRATEGY):
    """Capture only after all three roles are committed; never change live DB."""
    root, checkpoint = Path(root), Path(checkpoint)
    plan = materializer.load_strategy(root, strategy) if plan is None else plan
    if checkpoint.exists():
        raise FileExistsError(checkpoint)
    with closing(_readonly(index)) as source:
        source.execute('BEGIN')
        if source.execute("SELECT 1 FROM selected WHERE role='test' LIMIT 1").fetchone() is None:
            raise ValueError('Source index is not complete')
        counts, selected = _counts(source)
        _check_counts(plan, counts, selected)
        checkpoint.mkdir(parents=True, exist_ok=False)
        with closing(sqlite3.connect(checkpoint/'source-index.sqlite')) as target:
            source.backup(target)
        source.rollback()
    body = dict(schema_version=VERSION, stage='complete source identity and selection stage; await successful build manifest',
        index=materializer._pin(checkpoint/'source-index.sqlite'),
        strategy=dict(path=str(strategy), **materializer._pin(materializer._path(root, strategy))),
        strategy_canonical_sha256=digest(plan), source_counts=counts, selected_label_counts=selected,
        selector_source_sha256=materializer.file_sha256(materializer.__file__),
        source_manifest_ids={role:plan['sources'][plan['proposed_selection'][role]['source']]['manifest_id'] for role in materializer.ROLES})
    (checkpoint/'checkpoint.json').write_bytes(encode(body)+b'\n')
    return body


def _check_payload(row, source, item, role):
    native_id, record, uid, label, ordinal, rowsha, official_row, rank = item
    m = source['manifest']
    if (row['schema_version'] != materializer.ROW_SCHEMA or row['partition'] != role
            or row['source_subset_id'] != m['manifest_id'] or row['source_subset_version'] != m['manifest_version']
            or row['capture_id'] != m['capture_id'] or row['native_flow_id'] != 'flow:'+native_id.hex()
            or row['official_flow_id'] != uid or row['original_official_label'] != label
            or row['source_record'] != dict(record_id='subset-row:sha256:'+record.hex(), line_number=ordinal, sha256=rowsha.hex())
            or row['annotation_record']['data_row'] != official_row
            or row['annotation_record']['reference'] != f"zeek:sha256:{m['official_labels_sha256']}#data-row={official_row}"
            or row['selection_rank_sha256'] != (None if rank is None else rank.hex())
            or row['extractor_version'] != materializer.native.VERSION
            or row['feature_schema_version'] != materializer.native.SCHEMA):
        raise ValueError('Checkpoint payload identity/label/provenance differs')
    values = row['feature_values']
    if (type(values) is not list or len(values) != len(materializer.native.FEATURES)
            or any(type(v) not in (int,float) or not math.isfinite(v) or v<0 or v>3.4028234663852886e38 for v in values)
            or any(type(v) is not int for v in values[1:]) or max(values[-2:])>255):
        raise ValueError('Checkpoint feature schema/type/numeric integrity failed')
    start,end=row['start_epoch_ns'],row['end_epoch_ns']
    if (type(start) is not int or type(end) is not int or start<0 or end<start
            or values[0] != (end-start)/1_000_000_000):
        raise ValueError('Checkpoint timing/duration differs')
    previous=packets=0
    for span in row['packet_ranges']:
        if (len(span)!=2 or any(type(n) is not int for n in span)
                or not previous<span[0]<=span[1]<=source['extraction']['packets_read']):
            raise ValueError('Checkpoint packet lineage differs')
        packets+=span[1]-span[0]+1;previous=span[1]
    if not packets or packets!=values[1]+values[2] or row['network_context']['protocol'] not in (6,17):
        raise ValueError('Checkpoint packet count/protocol differs')


def _run(root, output, checkpoint, strategy=materializer.DEFAULT_STRATEGY, *, finish=False):
    root,output,checkpoint=Path(root),Path(output),Path(checkpoint)
    if finish and output.exists() and any(output.iterdir()):
        raise FileExistsError(output)
    if (output/'verification.json').exists():
        raise FileExistsError(output/'verification.json')
    plan=materializer.load_strategy(root,strategy)
    stored=None if finish else materializer._read(output/'manifest.json')
    seal=materializer._read(checkpoint/'checkpoint.json')
    strategy_pin=dict(path=str(strategy),**materializer._pin(materializer._path(root,strategy)))
    if (seal['schema_version']!=VERSION or seal['strategy']!=strategy_pin
            or seal['strategy_canonical_sha256']!=digest(plan)
            or seal['selector_source_sha256']!=materializer.file_sha256(materializer.__file__)
            or (stored is not None and (stored['selector_source_sha256']!=seal['selector_source_sha256']
            or stored['strategy']!=strategy_pin or stored['strategy_canonical_sha256']!=digest(plan)
            or stored['manifest_id']!='partitions:sha256:'+digest({k:v for k,v in stored.items() if k!='manifest_id'})))):
        raise ValueError('Checkpoint/build/approved policy or implementation identity differs')
    index=checkpoint/'source-index.sqlite'
    if materializer._pin(index)!=seal['index']:
        raise ValueError('Checkpoint index fingerprint differs')
    sources,pins=materializer._sources(root,plan)
    if finish and any(output.resolve().is_relative_to(materializer._path(root,s['source']['manifest_file']['path']).parent.resolve())
            for s in sources.values()):
        raise ValueError('Cannot publish inside a frozen source subset')
    if seal['source_manifest_ids']!={role:sources[role]['manifest']['manifest_id'] for role in materializer.ROLES}:
        raise ValueError('Checkpoint source subset identities differ')
    if stored is None:
        stored=dict(schema_version='nids-integration-partition-manifest-v1',version=materializer.VERSION,
            policy_version=materializer.POLICY,strategy=strategy_pin,strategy_canonical_sha256=digest(plan),
            selector_source_sha256=materializer.file_sha256(materializer.__file__),source_pins=pins,
            sources={role:sources[role]['source'] for role in materializer.ROLES},source_counts={},partitions={},files={},collision_audit={},
            feature_contract=plan['native_predictor_contract'],selection=plan['proposed_selection'],
            integrity=dict(duplicate_native_flow_ids=0,duplicate_record_ids=0,
                duplicate_official_references_within_source=0,cross_partition_record_identity_overlap=0,
                source_capture_intersections=0,labels_unchanged=True,selected_feature_checks_passed=True,
                heap_selection_equals_complete_sql_order=True,source_hashes_verified_before_and_after=True),
            limitations=plan['limitations'],capture3_limits=plan['capture3_limits'],
            historical_pcap_ml_status='pcap_unvalidated',model_trained=False,
            readiness='Requires successful independent rebuild in verification.json before training',
            encoding='canonical JSONL + LF; gzip level=1, empty filename, mtime=0; rows sorted by native/official/record IDs',
            runtime=dict(python=platform.python_version(),zlib=zlib.ZLIB_RUNTIME_VERSION),
            resumed_source_stage=dict(checkpoint_sha256=materializer.file_sha256(checkpoint/'checkpoint.json'),
                index_sha256=seal['index']['sha256'],emitter_source_sha256=materializer.file_sha256(__file__),
                frozen_record_parsing_repeated=False))
    if 'resumed_source_stage' in stored and (stored['resumed_source_stage']['checkpoint_sha256']!=materializer.file_sha256(checkpoint/'checkpoint.json')
            or stored['resumed_source_stage']['index_sha256']!=seal['index']['sha256']
            or stored['resumed_source_stage']['emitter_source_sha256']!=materializer.file_sha256(__file__)):
        raise ValueError('Resumed source-stage provenance differs')
    if stored['source_pins']!=pins:
        raise ValueError('Completed build source fingerprints differ')
    with closing(_readonly(index)) as db, tempfile.TemporaryDirectory(prefix='partition-checkpoint-repeat-',dir=output.parent) as tmp:
        if db.execute('PRAGMA quick_check').fetchall()!=[('ok',)]:
            raise ValueError('Checkpoint SQLite integrity failed')
        source_counts,selected_counts=_counts(db)
        _check_counts(plan,source_counts,selected_counts)
        if source_counts!=seal['source_counts'] or selected_counts!=seal['selected_label_counts']:
            raise ValueError('Sealed checkpoint counts differ')
        # Recompute every majority-class hash from immutable source identity.
        group=sources['training']['manifest']['manifest_id'];rank_count=0
        for native_id,record,uid,rank in db.execute("SELECT native,record,official,rank FROM identities NOT INDEXED WHERE role='training' AND label='Malicious'"):
            identity=dict(record_id='subset-row:sha256:'+record.hex(),native_flow_id='flow:'+native_id.hex(),official_flow_id=uid)
            fresh=materializer.rank_key(identity,group)[0]
            if rank is None or fresh!=rank.hex():
                raise ValueError('Recomputed SHA-256 rank differs')
            rank_count+=1
            if rank_count%500000==0:print(f'Independently verified {rank_count:,} majority-class ranks',flush=True)
        limit=plan['proposed_selection']['training']['original_label_counts']['Malicious']
        expected={r[0] for r in db.execute("SELECT native FROM identities NOT INDEXED WHERE role='training' AND label='Malicious' ORDER BY rank,native,official,record LIMIT ?",(limit,))}
        actual={r[0] for r in db.execute("SELECT i.native FROM selected s CROSS JOIN identities i ON i.native=s.native WHERE i.role='training' AND label='Malicious'")}
        if expected!=actual:
            raise ValueError('Selected majority records differ from complete approved ranking')
        repeated=Path(tmp);files={};partitions={};seen_records=set();seen_native=set();payload_count=0
        for role in materializer.ROLES:
            counts=Counter()
            def rows():
                nonlocal payload_count
                query='''SELECT s.payload,i.native,i.record,i.official,i.label,i.ordinal,i.rowsha,i.official_row,i.rank
                         FROM selected s CROSS JOIN identities i ON i.native=s.native WHERE s.role=? ORDER BY s.native'''
                for payload,*item in db.execute(query,(role,)):
                    row=json.loads(payload);_check_payload(row,sources[role],item,role)
                    if item[0] in seen_native or item[1] in seen_records:
                        raise ValueError('Duplicate/cross-partition native or record identity')
                    seen_native.add(item[0]);seen_records.add(item[1]);counts[item[3]]+=1;payload_count+=1
                    yield row
            files[role+'.jsonl.gz']=materializer._write_rows(repeated/(role+'.jsonl.gz'),rows())
            if dict(counts)!=plan['proposed_selection'][role]['original_label_counts']:
                raise ValueError('Regenerated partition label/count discrepancy')
            partitions[role]=dict(count=sum(counts.values()),original_label_counts=dict(counts),capture_id=sources[role]['manifest']['capture_id'])
        def exclusions():
            for native_id,record,role,uid,label,ordinal,rowsha,rank in db.execute('''
                    SELECT i.native,i.record,i.role,i.official,i.label,i.ordinal,i.rowsha,i.rank
                    FROM identities i LEFT JOIN selected s USING(native) WHERE s.native IS NULL ORDER BY i.native'''):
                if role!='training' or label!='Malicious':raise ValueError('Unexpected exclusion')
                m=sources[role]['manifest']
                yield dict(schema_version=materializer.ROW_SCHEMA,partition=role,disposition='not_selected',
                    reason='training_budget_not_selected',source_subset_id=m['manifest_id'],source_subset_version=m['manifest_version'],
                    capture_id=m['capture_id'],native_flow_id='flow:'+native_id.hex(),official_flow_id=uid,
                    record_id='subset-row:sha256:'+record.hex(),original_official_label=label,
                    source_record=dict(record_id='subset-row:sha256:'+record.hex(),line_number=ordinal,sha256=rowsha.hex()),
                    selection_rank_sha256=rank.hex())
        print('Regenerating the complete approved exclusion ledger from the verified source index',flush=True)
        files['training_not_selected.jsonl.gz']=materializer._write_rows(repeated/'training_not_selected.jsonl.gz',exclusions())
        if files['training_not_selected.jsonl.gz']['count']!=sum(plan['proposed_selection']['training']['unselected_eligible_counts'].values()):
            raise ValueError('Regenerated exclusion count differs')
        fresh=copy.deepcopy(stored);fresh.pop('manifest_id',None)
        fresh.update(files=files,partitions=partitions,source_counts=source_counts,collision_audit=materializer._collision_report(db))
        if (fresh['feature_contract']!=plan['native_predictor_contract'] or fresh['selection']!=plan['proposed_selection']
                or fresh['sources']!={role:sources[role]['source'] for role in materializer.ROLES}):
            raise ValueError('Completed manifest feature/source/selection contract differs')
        fresh['manifest_id']='partitions:sha256:'+digest(fresh)
        (repeated/'manifest.json').write_bytes(encode(fresh)+b'\n')
        checks=[]
        if finish:
            if materializer._pin(index)!=seal['index']:raise ValueError('Checkpoint changed during continuation')
            for name,pin in pins.items():
                if materializer._pin(materializer._path(root,name))!=pin:raise ValueError('Source changed during continuation')
            repeated.rename(output)
        else:
            for name in ['manifest.json',*files]:
                a,b=materializer._pin(output/name),materializer._pin(repeated/name)
                if a!=b:raise ValueError('Checkpoint regeneration is not byte-identical: '+name)
                checks.append(dict(path=name,**a,byte_identical=True))
    if finish:
        return fresh
    if materializer._pin(index)!=seal['index']:raise ValueError('Checkpoint changed during verification')
    for name,pin in pins.items():
        if materializer._pin(materializer._path(root,name))!=pin:raise ValueError('Source changed during verification')
    result=dict(schema_version='nids-integration-partition-verification-v1',version=VERSION,dataset_status='READY',
        model_trained=False,historical_pcap_ml_status='pcap_unvalidated',manifest_id=stored['manifest_id'],
        manifest_sha256=materializer.file_sha256(output/'manifest.json'),checks=checks,partitions=partitions,integrity=stored['integrity'],
        method='Independent full rank recalculation, selected provenance/numeric checks and five-artifact regeneration from sealed completed source-validation index; frozen sources rehashed; no repeated frozen JSON parsing',
        checkpoint=dict(path=str(checkpoint.relative_to(root)) if checkpoint.is_relative_to(root) else checkpoint.name,
            index=seal['index'],manifest=materializer._pin(checkpoint/'checkpoint.json')),
        verifier_source_sha256=materializer.file_sha256(__file__),
        rank_records_recomputed=rank_count,selected_payloads_verified=payload_count,
        frozen_record_parsing_repeated=False,limitations=stored['limitations'],runtime=stored['runtime'])
    (output/'verification.json').write_bytes(encode(result)+b'\n')
    return result


def finish(root,output,checkpoint,strategy=materializer.DEFAULT_STRATEGY):
    """Continue from the complete captured source stage, never parse it again."""
    return _run(root,output,checkpoint,strategy,finish=True)


def verify(root,output,checkpoint,strategy=materializer.DEFAULT_STRATEGY):
    return _run(root,output,checkpoint,strategy)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('capture','finish','verify'))
    parser.add_argument('--root',type=Path,default=Path('.'))
    parser.add_argument('--index',type=Path)
    parser.add_argument('--checkpoint',type=Path,required=True)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    try:
        if args.action=='capture':result=capture(args.root,args.index,args.checkpoint)
        elif args.action=='finish':result=finish(args.root,args.output,args.checkpoint)
        else:result=verify(args.root,args.output,args.checkpoint)
    except (ValueError,KeyError,OSError,sqlite3.Error) as exc:
        parser.exit(1,'Checkpoint verification STOPPED; dataset NOT READY: '+str(exc)+'\n')
    print(json.dumps({k:result[k] for k in ('dataset_status','manifest_id') if k in result},indent=2))


if __name__=='__main__':main()
