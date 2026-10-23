"""Materialize the approved IoT-23 partitions; never import training code.

Frozen JSONL is streamed once per build. SQLite enforces source-wide identity
uniqueness, and a bounded max-heap keeps exactly the smallest approved hashes.
Verification independently rebuilds from the frozen sources, not a cached split.
"""

import argparse
from collections import Counter
from contextlib import closing
import gzip
import hashlib
import heapq
import json
import math
from pathlib import Path
import platform
import sqlite3
import tempfile
import zlib

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.compare_iot23_validated_groups import _vector
from ml.preprocessing.validate_unsw_capture import _check_flow

VERSION = 'iot23-approved-partitions-v1'
POLICY = 'peelsight-integration-rf-strategy-v1'
ROW_SCHEMA = 'nids-integration-partition-row-v1'
DEFAULT_STRATEGY = 'documentation/integration_model/train_validation_test_strategy.json'
ROLES = ('training', 'validation', 'test')
EXPECTED = {'training': ('9', 16542, 83458), 'validation': ('3', 2898, 1227),
            'test': ('34', 869, 1615)}
ORDER = ('native_flow_id', 'official_flow_id', 'record_id')


def _read(path):
    return json.loads(Path(path).read_bytes())


def _pin(path):
    path = Path(path)
    return dict(sha256=file_sha256(path), bytes=path.stat().st_size)


def _path(root, relative):
    path = Path(relative)
    if path.is_absolute() or '..' in path.parts:
        raise ValueError('Only repository-relative source paths permitted')
    result = root/path
    if not result.resolve().is_relative_to(root.resolve()):
        raise ValueError('Source symlink escapes repository')
    return result


def load_strategy(root, strategy=DEFAULT_STRATEGY):
    """Public entry point is deliberately limited to the approved policy."""
    plan = _read(_path(Path(root), strategy))
    if plan['policy_version'] != POLICY or plan['schema_version'] != 'nids-integration-rf-evaluation-strategy-v1':
        raise ValueError('Unsupported approved strategy')
    for role, (group, benign, malicious) in EXPECTED.items():
        s = plan['proposed_selection'][role]
        if (plan['recommendation'][role] != [group] or s['source'] != group
                or s['original_label_counts'] != {'Benign': benign, 'Malicious': malicious}
                or s['count'] != benign+malicious):
            raise ValueError('Approved assignment/counts changed')
    rank = plan['proposed_selection']['rank']
    if (rank['payload_fields'] != dict(policy_version=POLICY, seed=42,
            source_manifest_id=plan['sources']['9']['manifest_id'], record_id='row.record_id')
            or rank['ascending_order'] != ['lowercase_sha256_hex', *ORDER]
            or plan['proposed_selection']['training']['unselected_eligible_counts'] !=
               {'Benign': 0, 'Malicious': 6271824}):
        raise ValueError('Approved hash-ranking/budget policy changed')
    return plan


def rank_key(record, manifest_id):
    rank = hashlib.sha256(encode(dict(policy_version=POLICY, seed=42,
        source_manifest_id=manifest_id, record_id=record['record_id']))).hexdigest()
    return (rank, *(record[name] for name in ORDER))


class _Maximum:
    def __init__(self, key):
        self.key = key

    def __lt__(self, other):
        return self.key > other.key


def _identifier(value, prefix):
    if (not isinstance(value, str) or not value.startswith(prefix)
            or len(value) != len(prefix)+64 or value != value.lower()):
        raise ValueError('Invalid immutable record/flow identity')
    try:
        return bytes.fromhex(value[len(prefix):])
    except ValueError as exc:
        raise ValueError('Invalid immutable record/flow identity') from exc


def _contract(plan):
    c = plan['native_predictor_contract']
    if (c['extractor_version'] != native.VERSION or c['schema_version'] != native.SCHEMA
            or c['extractor_source_sha256'] != file_sha256(native.__file__)
            or c['feature_count'] != len(native.FEATURES)
            or c['feature_order'] != list(native.FEATURES)
            or c['feature_semantics'] != native.FEATURES
            or c['segmentation'] != dict(active_ns=native.ACTIVE_NS, idle_ns=native.IDLE_NS,
                direction='first_observed', closure='timeouts/eof; FIN/RST retained as flags, not session proof')):
        raise ValueError('Approved native feature contract differs')
    return c


def _sources(root, plan):
    contract = _contract(plan)
    sources, pins = {}, {}

    def check(relative, expected):
        actual = _pin(_path(root, relative))
        if actual['sha256'] != expected['sha256'] or ('bytes' in expected and actual['bytes'] != expected['bytes']):
            raise ValueError('Source fingerprint differs: '+str(relative))
        pins[str(relative)] = actual

    for role in ROLES:
        group = plan['proposed_selection'][role]['source']
        source = plan['sources'][group]
        check(source['manifest_file']['path'], source['manifest_file'])
        m = _read(_path(root, source['manifest_file']['path']))
        body = {k: v for k, v in m.items() if k != 'manifest_id'}
        if (m['manifest_id'] != source['manifest_id'] or m['manifest_id'] != 'subset:sha256:'+digest(body)
                or m['capture_id'] != source['capture_id']
                or m['capture_sha256'] != source['capture_sha256']
                or m['official_labels_sha256'] != source['annotation_sha256']
                or m['manifest_version'] != source['release_version']
                or m['schema_version'] != source['record_schema_version']
                or m['scenario_id'] != source['scenario_id']
                or m['records']['count'] != source['available_count']
                or m['original_label_counts'] != source['original_label_counts']
                or m['original_det_label_counts'] != source['original_detailed_label_counts']
                or m['split_policy']['partition'] is not None or m['training_ready']):
            raise ValueError('Frozen source identity/counts differ')
        for field in ('extractor_version', 'schema_version', 'feature_order', 'feature_semantics', 'segmentation'):
            if m['extraction_contract'][field] != contract[field]:
                raise ValueError('Frozen native feature schema/order/semantics differ')
        records = Path(source['manifest_file']['path']).parent/m['records']['path']
        if str(records) != source['records_file']['path'] or m['records']['sha256'] != source['records_file']['sha256']:
            raise ValueError('Frozen record path/digest differs')
        check(str(records), source['records_file'])
        scenario = Path('data/external/iot23')/m['scenario_id']
        # Hash only consumed evidence; do not reread massive unconsumed linkage or
        # native files whose verified features are embedded in the frozen rows.
        pcaps = [name for name in m['source_artifacts'] if name.startswith('pcap/')]
        if len(pcaps) != 1:
            raise ValueError('Exactly one pinned original capture required')
        names = [pcaps[0], 'labels/conn.log.labeled', 'metadata/provenance.json',
                 'validation/native-integration-flows-v1/manifest.json']
        for name in names:
            check(str(scenario/name), m['source_artifacts'][name])
        extraction = _read(_path(root, scenario/names[-1]))
        if (extraction['capture_id'] != m['capture_id']
                or extraction['capture_sha256'] != m['capture_sha256']
                or extraction['feature_order'] != contract['feature_order']
                or extraction['feature_semantics'] != contract['feature_semantics']
                or extraction['extractor_source_sha256'] != contract['extractor_source_sha256']):
            raise ValueError('Pinned native manifest differs')
        if (m['source_artifacts'][pcaps[0]]['sha256'] != m['capture_sha256']
                or m['source_artifacts']['labels/conn.log.labeled']['sha256'] != m['official_labels_sha256']):
            raise ValueError('Capture/annotation provenance hash differs')
        check(source['validation_report']['path'], source['validation_report'])
        legacy = None
        if m['schema_version'] == 'nids-labelled-flow-subset-v1':
            name = 'validation/native-integration-flows-v1/flows.jsonl'
            check(str(scenario/name), m['source_artifacts'][name])
            legacy = {}
            with _path(root, scenario/name).open('rb') as stream:
                for raw in stream:
                    flow = json.loads(raw)
                    _check_flow(flow, extraction)
                    if flow['flow_id'] in legacy:
                        raise ValueError('Duplicate legacy native flow')
                    legacy[flow['flow_id']] = flow
        elif m['schema_version'] != 'nids-validated-labelled-flow-subset-v1':
            raise ValueError('Unsupported frozen record schema')
        sources[role] = dict(group=group, source=source, manifest=m, records=records,
                             extraction=extraction, legacy=legacy)
    if len({s['manifest']['capture_id'] for s in sources.values()}) != len(ROLES):
        raise ValueError('Source capture leakage across partitions')
    for audit in plan['pairwise_source_evidence']:
        check(audit['evidence']['path'], audit['evidence'])
        if audit['capture_sha256_equal'] or audit['capture_time_overlap'] or audit['identical_packet_byte_sequences']:
            raise ValueError('Existing distinct-origin leakage evidence failed')
    return sources, pins


def _membership(row, source):
    m = source['manifest']
    if (row['partition'] is not None or row['manifest_version'] != m['manifest_version']
            or row['schema_version'] != m['schema_version'] or row['capture_id'] != m['capture_id']
            or row['scenario_id'] != m['scenario_id']
            or row['original_official_label'] not in ('Benign', 'Malicious')):
        raise ValueError('Frozen row schema/membership/label differs')
    official = row['official_source']
    if source['legacy'] is None:
        fields = official['original_fields']
        reference = official['source_reference']
        checks = official
        if (official['normalized_fields']['label'] != row['original_official_label']
                or official['publisher_label'] != row['original_official_label']
                or official['publisher_det_label'] != row['original_official_det_label']
                or official['normalized_fields']['det_label'] != row['original_official_det_label']
                or official['uid'] != row['official_flow_id']
                or not official['checks']['strong']):
            raise ValueError('Original official label/identity differs')
        annotation = official['annotation_provenance']
        if annotation['source_reference'] != reference:
            raise ValueError('Official annotation provenance differs')
        flow = row['native_flow']
    else:
        fields = official['raw_fields']
        reference = official['reference']
        checks = row['correspondence']
        if not checks['packet_facts_verified'] or not checks['checks']['strong']:
            raise ValueError('Legacy strong membership differs')
        annotation = official
        flow = source['legacy'][row['native_flow_id']]
        if any(flow[k] != v for k, v in row['native_flow'].items()):
            raise ValueError('Frozen legacy flow/reference differs')
    if (fields['label'] != row['original_official_label'] or fields['uid'] != row['official_flow_id']
            or fields.get('det_label', fields.get('detailed-label')) != row['original_official_det_label']
            or checks['source_degree'] != 1 or not row['official_flow_id']
            or flow['flow_id'] != row['native_flow_id'] or flow['capture_id'] != m['capture_id']
            or reference != f"zeek:sha256:{m['official_labels_sha256']}#data-row={annotation['data_row']}"
            or type(annotation['data_row']) is not int or annotation['data_row'] < 1):
        raise ValueError('Source label/flow/annotation provenance differs')
    return flow, reference, annotation


def _project(row, source, line_number, raw_sha, role, rank):
    flow, reference, annotation = _membership(row, source)
    _check_flow(flow, source['extraction'])
    values = [flow['features'][name] for name in native.FEATURES]
    if any(not math.isfinite(v) or abs(v) > 3.4028234663852886e38 for v in values):
        raise ValueError('Non-finite or float32-overflow native features')
    annotation_ref = dict(reference=reference, data_row=annotation['data_row'])
    for name in ('line_number', 'byte_offset', 'byte_length', 'record_sha256'):
        if name in annotation:
            annotation_ref[name] = annotation[name]
    return dict(schema_version=ROW_SCHEMA, partition=role,
        source_subset_id=source['manifest']['manifest_id'],
        source_subset_version=source['manifest']['manifest_version'],
        source_record=dict(record_id=row['record_id'], line_number=line_number, sha256=raw_sha),
        capture_id=row['capture_id'], native_flow_id=row['native_flow_id'],
        official_flow_id=row['official_flow_id'], original_official_label=row['original_official_label'],
        original_official_det_label=row['original_official_det_label'], annotation_record=annotation_ref,
        packet_ranges=flow['packet_ranges'], start_epoch_ns=flow['start_epoch_ns'], end_epoch_ns=flow['end_epoch_ns'],
        network_context={k: flow[k] for k in ('source', 'destination', 'protocol')},
        extractor_version=native.VERSION, feature_schema_version=native.SCHEMA,
        feature_values=values, selection_rank_sha256=rank)


def _open_rows(path):
    return gzip.open(path, 'rb') if path.suffix == '.gz' else path.open('rb')


def _write_rows(path, rows):
    count = 0
    with path.open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0, compresslevel=1) as stream:
        for row in rows:
            stream.write(row if isinstance(row, bytes) else encode(row)+b'\n')
            count += 1
    return dict(**_pin(path), count=count)


def _collision_report(db):
    exact, coarse = {}, {}
    summaries = {}
    for role in ROLES:
        exact[role], coarse[role] = {}, {}
        for (payload,) in db.execute('SELECT payload FROM selected WHERE role=?', (role,)):
            row = json.loads(payload)
            flow = {'features': dict(zip(native.FEATURES, row['feature_values']))}
            label = row['original_official_label']
            for table, reduced in ((exact, False), (coarse, True)):
                key = _vector(flow, reduced)
                table[role].setdefault(key, Counter())[label] += 1
        summaries[role] = dict(unique_exact_vectors=len(exact[role]),
            repeated_exact_vector_rows=sum(sum(c.values())-1 for c in exact[role].values()),
            mixed_label_exact_vectors=sum(len(c)>1 for c in exact[role].values()))
    comparisons = []
    for left, right in (('training', 'validation'), ('training', 'test'), ('validation', 'test')):
        pair = dict(left=left, right=right)
        for name, table in (('exact', exact), ('duration_omitted', coarse)):
            shared = table[left].keys() & table[right].keys()
            label_pairs = Counter()
            for vector in shared:
                for a in table[left][vector]:
                    for b in table[right][vector]:
                        label_pairs[a+'|'+b] += 1
            pair[name] = dict(shared_vectors=len(shared),
                left_rows=sum(sum(table[left][v].values()) for v in shared),
                right_rows=sum(sum(table[right][v].values()) for v in shared),
                original_label_pair_vector_counts=dict(label_pairs))
        comparisons.append(pair)
    strata = {}
    for role in ('validation', 'test'):
        seen, unseen, validation_seen = Counter(), Counter(), Counter()
        for vector, counts in exact[role].items():
            (seen if vector in exact['training'] else unseen).update(counts)
            if role == 'test' and vector in exact['validation']:
                validation_seen.update(counts)
        strata[role] = dict(train_seen=dict(seen), train_unseen=dict(unseen))
        if role == 'test':
            strata[role]['seen_in_validation'] = dict(validation_seen)
    return dict(within_partition=summaries, pairwise=comparisons, holdout_strata=strata,
        policy='Distinct-origin predictor collisions retained; original labels unchanged. No collision-based filtering.',
        semantic_replay_independence='not established; reuse pinned packet-origin audits and documented laboratory limitations')


def _build(root, plan, output, strategy_pin):
    """Internal builder also accepts tiny fixture plans; public API locks counts."""
    root, output = Path(root), Path(output)
    if output.exists():
        raise FileExistsError(output)
    sources, pins = _sources(root, plan)
    if any(output.resolve().is_relative_to(_path(root, s['source']['manifest_file']['path']).parent.resolve())
           for s in sources.values()):
        raise ValueError('Cannot publish inside a frozen source subset')
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='partition-index-', dir=output.parent) as temporary:
        with closing(sqlite3.connect(str(Path(temporary)/'identities.sqlite'))) as db:
            db.executescript('''PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-262144;
                CREATE TABLE identities(native BLOB PRIMARY KEY, record BLOB UNIQUE, role TEXT,
                    official TEXT, label TEXT, ordinal INTEGER, rowsha BLOB, official_row INTEGER, rank BLOB,
                    UNIQUE(role,official), UNIQUE(role,official_row)) WITHOUT ROWID;
                CREATE TABLE selected(native BLOB PRIMARY KEY, role TEXT, payload BLOB) WITHOUT ROWID;''')
            source_counts = {}
            for role in ROLES:
                source = sources[role]
                requested = plan['proposed_selection'][role]
                heap, pending, counts, details = [], [], Counter(), Counter()
                malicious_limit = requested['original_label_counts']['Malicious']
                print('Reading frozen '+source['manifest']['manifest_version'], flush=True)
                with _open_rows(_path(root, source['records'])) as stream:
                    for number, raw in enumerate(stream, 1):
                        row = json.loads(raw)
                        _, _, annotation = _membership(row, source)
                        native_id = _identifier(row['native_flow_id'], 'flow:')
                        record_id = _identifier(row['record_id'], 'subset-row:sha256:')
                        label = row['original_official_label']
                        counts[label] += 1
                        details[row['original_official_det_label']] += 1
                        key = rank_key(row, source['manifest']['manifest_id']) if role == 'training' and label == 'Malicious' else None
                        raw_sha = hashlib.sha256(raw).hexdigest()
                        pending.append((native_id, record_id, role, row['official_flow_id'], label,
                                        number, bytes.fromhex(raw_sha), annotation['data_row'], None if key is None else bytes.fromhex(key[0])))
                        keep = key is None or len(heap) < malicious_limit or key < heap[0].key
                        if keep:
                            projected = _project(row, source, number, raw_sha, role, None if key is None else key[0])
                            if key is not None:
                                item = _Maximum(key)
                                if len(heap) == malicious_limit:
                                    removed = heapq.heapreplace(heap, item)
                                    db.execute('DELETE FROM selected WHERE native=?', (_identifier(removed.key[1], 'flow:'),))
                                else:
                                    heapq.heappush(heap, item)
                            db.execute('INSERT INTO selected VALUES(?,?,?)', (native_id, role, encode(projected)+b'\n'))
                        if len(pending) >= 5000:
                            db.executemany('INSERT INTO identities VALUES(?,?,?,?,?,?,?,?,?)', pending)
                            pending.clear()
                        if number % 250000 == 0:
                            db.commit()
                            print(f'{role}: checked {number:,} frozen rows', flush=True)
                    db.executemany('INSERT INTO identities VALUES(?,?,?,?,?,?,?,?,?)', pending)
                if (dict(counts) != source['manifest']['original_label_counts']
                        or dict(details) != source['manifest']['original_det_label_counts']
                        or sum(counts.values()) != source['manifest']['records']['count']):
                    raise ValueError('Frozen source record/class counts differ')
                source_counts[role] = dict(count=sum(counts.values()), original_label_counts=dict(counts))
            db.commit()
            # Independently confirm heap selection with SQL's complete source
            # ranking, including all tie-break keys (native IDs are unique).
            selected_malicious = {r[0] for r in db.execute("SELECT i.native FROM identities i JOIN selected s USING(native) WHERE i.role='training' AND label='Malicious'")}
            limit = plan['proposed_selection']['training']['original_label_counts']['Malicious']
            expected = {r[0] for r in db.execute("SELECT native FROM identities WHERE role='training' AND label='Malicious' ORDER BY rank,native,official,record LIMIT ?", (limit,))}
            if selected_malicious != expected:
                raise ValueError('Heap selection differs from independent complete SQL ranking')
            files, counts = {}, {}
            for role in ROLES:
                observed = dict(db.execute('SELECT label,COUNT(*) FROM identities JOIN selected USING(native) WHERE identities.role=? GROUP BY label', (role,)))
                if observed != plan['proposed_selection'][role]['original_label_counts']:
                    raise ValueError('Materialized partition class counts differ')
                counts[role] = dict(count=sum(observed.values()), original_label_counts=observed,
                                   capture_id=sources[role]['manifest']['capture_id'])
                files[role+'.jsonl.gz'] = _write_rows(output/(role+'.jsonl.gz'),
                    (payload for (payload,) in db.execute('SELECT payload FROM selected WHERE role=? ORDER BY native', (role,))))

            def unselected():
                for native_id, record_id, role, uid, label, ordinal, rowsha, rank in db.execute('''
                        SELECT i.native,i.record,i.role,i.official,i.label,i.ordinal,i.rowsha,i.rank
                        FROM identities i LEFT JOIN selected s USING(native) WHERE s.native IS NULL ORDER BY i.native'''):
                    if role != 'training' or label != 'Malicious':
                        raise ValueError('Unexpected exclusion outside approved training budget')
                    m = sources[role]['manifest']
                    yield dict(schema_version=ROW_SCHEMA, partition=role, disposition='not_selected',
                        reason='training_budget_not_selected', source_subset_id=m['manifest_id'],
                        source_subset_version=m['manifest_version'], capture_id=m['capture_id'],
                        native_flow_id='flow:'+native_id.hex(), official_flow_id=uid,
                        record_id='subset-row:sha256:'+record_id.hex(), original_official_label=label,
                        source_record=dict(record_id='subset-row:sha256:'+record_id.hex(), line_number=ordinal, sha256=rowsha.hex()),
                        selection_rank_sha256=rank.hex())
            files['training_not_selected.jsonl.gz'] = _write_rows(output/'training_not_selected.jsonl.gz', unselected())
            expected_unselected = sum(plan['proposed_selection']['training']['unselected_eligible_counts'].values())
            if files['training_not_selected.jsonl.gz']['count'] != expected_unselected:
                raise ValueError('Unselected source accounting differs')
            collision = _collision_report(db)
    # Rehash consumed files, including all three frozen streams, after scanning.
    for name, pin in pins.items():
        if _pin(_path(root, name)) != pin:
            raise ValueError('Source changed during materialization: '+name)
    manifest = dict(schema_version='nids-integration-partition-manifest-v1', version=VERSION,
        policy_version=POLICY, strategy=strategy_pin, strategy_canonical_sha256=digest(plan),
        selector_source_sha256=file_sha256(__file__), source_pins=pins,
        sources={role: sources[role]['source'] for role in ROLES}, source_counts=source_counts,
        partitions=counts, files=files, collision_audit=collision,
        feature_contract=plan['native_predictor_contract'], selection=plan['proposed_selection'],
        integrity=dict(duplicate_native_flow_ids=0, duplicate_record_ids=0,
            duplicate_official_references_within_source=0, cross_partition_record_identity_overlap=0,
            source_capture_intersections=0, labels_unchanged=True, selected_feature_checks_passed=True,
            heap_selection_equals_complete_sql_order=True, source_hashes_verified_before_and_after=True),
        limitations=plan['limitations'], capture3_limits=plan['capture3_limits'],
        historical_pcap_ml_status='pcap_unvalidated', model_trained=False,
        readiness='Requires successful independent rebuild in verification.json before training',
        encoding='canonical JSONL + LF; gzip level=1, empty filename, mtime=0; rows sorted by native/official/record IDs',
        runtime=dict(python=platform.python_version(), zlib=zlib.ZLIB_RUNTIME_VERSION))
    manifest['manifest_id'] = 'partitions:sha256:'+digest(manifest)
    (output/'manifest.json').write_bytes(encode(manifest)+b'\n')
    return manifest


def materialize(root, output, strategy=DEFAULT_STRATEGY):
    root = Path(root)
    return _build(root, load_strategy(root, strategy), Path(output), dict(path=str(strategy), **_pin(_path(root, strategy))))


def verify(root, output, strategy=DEFAULT_STRATEGY):
    """Independent full rebuild verifies provenance, membership and byte identity."""
    root, output = Path(root), Path(output)
    stored = _read(output/'manifest.json')
    if (output/'verification.json').exists():
        raise FileExistsError(output/'verification.json')
    with tempfile.TemporaryDirectory(prefix='partition-repeat-', dir=output.parent) as tmp:
        repeated = Path(tmp)/'release'
        fresh = materialize(root, repeated, strategy)
        names = ['manifest.json', *fresh['files']]
        checks = []
        for name in names:
            a, b = _pin(output/name), _pin(repeated/name)
            if a != b:
                raise ValueError('Partition does not reproduce from frozen sources: '+name)
            checks.append(dict(path=name, **a, byte_identical=True))
        if stored != fresh:
            raise ValueError('Stored manifest differs from independently rebuilt manifest')
    result = dict(schema_version='nids-integration-partition-verification-v1',
        version=VERSION, dataset_status='READY', model_trained=False,
        historical_pcap_ml_status='pcap_unvalidated', manifest_id=fresh['manifest_id'],
        manifest_sha256=file_sha256(output/'manifest.json'), checks=checks,
        method='Independent full frozen-source materialization; complete heap/SQL selection and all artifact byte hashes compared',
        partitions=fresh['partitions'], integrity=fresh['integrity'],
        limitations=fresh['limitations'], runtime=fresh['runtime'])
    (output/'verification.json').write_bytes(encode(result)+b'\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('build', 'verify'))
    parser.add_argument('--root', type=Path, default=Path('.'))
    parser.add_argument('--strategy', default=DEFAULT_STRATEGY)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = (materialize if args.action == 'build' else verify)(args.root, args.output, args.strategy)
    except (ValueError, KeyError, OSError, sqlite3.IntegrityError) as exc:
        parser.exit(1, 'Partition validation STOPPED; dataset NOT READY: '+str(exc)+'\n')
    print(json.dumps({k: result[k] for k in ('manifest_id', 'partitions')}, indent=2))


if __name__ == '__main__':
    main()
