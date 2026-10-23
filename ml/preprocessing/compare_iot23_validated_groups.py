"""Bounded, read-only overlap audit of completed IoT-23 validations.

Reuse saved native flows and strict associations; never build a linkage graph,
extract new flows, merge records, infer labels, or assign dataset partitions.
SQLite bulk loads keep both large sources out of Python memory. Hash indexes
accelerate packet joins, but actual link type and packet bytes must also equal.
"""

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import gzip
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import sqlite3
import struct
import tempfile

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing import iot23_annotations as annotations
from ml.preprocessing import validate_iot23 as legacy
from ml.preprocessing import validate_iot23_disk as disk
from ml.preprocessing.validate_unsw_capture import _check_flow, _manifest

VERSION = 'nids-iot23-validated-group-overlap-v1'
NATIVE = Path('validation/native-integration-flows-v1')
LAYOUTS = (
    ('label-linkage-disk-v1', 'flow_label_links.jsonl.gz', disk.VERSION),
    ('label-linkage-adapted-v1', 'flow_label_links.jsonl', 'nids-iot23-adapted-linkage-validation-v1'),
    ('label-linkage-v1', 'flow_label_links.jsonl', 'nids-iot23-linkage-validation-v1'),
)


def _read(path):
    return json.loads(path.read_bytes())


def _load(root, subset=None):
    root = Path(root)
    pcaps = sorted((root/'pcap').glob('*.pcap'))
    if len(pcaps) != 1:
        raise ValueError('Exactly one original PCAP required')
    pcap = pcaps[0]
    selected = next(((root/'validation'/folder, name, version)
                     for folder, name, version in LAYOUTS
                     if (root/'validation'/folder/'validation.json').exists()), None)
    if selected is None:
        raise ValueError('Completed supported linkage validation required')
    folder, name, version = selected
    report = _read(folder/'validation.json')
    provenance = _read(root/'metadata/provenance.json')
    if report['schema_version'] != version:
        raise ValueError('Linkage schema/version differs')
    capture_sha = file_sha256(pcap)
    manifest = _manifest(root/NATIVE, capture_sha)
    if (report['native_extraction'] != manifest
            or not report['publisher_pcap_digest_verified']
            or not report['publisher_labels_digest_verified']
            or report['binary_labels_created']
            or report['official_duplicate_uid_extras'] != 0):
        raise ValueError('Completed validation integrity/identity differs')
    if (provenance['publisher_pcap_sha256'] != capture_sha
            or provenance['publisher_labels_sha256'] != report['official_label_file_sha256']
            or not provenance.get('scenario')):
        raise ValueError('Original source provenance differs')
    paths = [pcap, root/'labels/conn.log.labeled', root/'metadata/provenance.json',
             root/NATIVE/'manifest.json', root/NATIVE/'flows.jsonl', root/NATIVE/'features.csv',
             folder/'validation.json', folder/name]
    files = {str(path.relative_to(root)): file_sha256(path) for path in paths}
    if (files['labels/conn.log.labeled'] != report['official_label_file_sha256']
            or files['metadata/provenance.json'] != report['source_sha256']['provenance']
            or files[str((folder/name).relative_to(root))] != report['files'][name]):
        raise ValueError('Validated source artifact fingerprint differs')
    sources = report['source_sha256']
    expected = {'native': native.__file__, 'validator': disk.__file__ if version == disk.VERSION else legacy.__file__}
    if version == disk.VERSION:
        expected.update(legacy_validator=legacy.__file__, annotation_adapter=annotations.__file__)
    if any(sources.get(key) != file_sha256(path) for key, path in expected.items()):
        raise ValueError('Validated source code fingerprint differs')
    if (version == 'nids-iot23-adapted-linkage-validation-v1'
            and report['annotation_adapter']['source_sha256'] != file_sha256(annotations.__file__)):
        raise ValueError('Validated annotation adapter fingerprint differs')
    frozen = None
    if subset is not None:
        release_path = Path(subset)/'manifest.json'
        release = _read(release_path)
        identity = release['manifest_id']
        body = {key: value for key, value in release.items() if key != 'manifest_id'}
        if (release['schema_version'] not in ('nids-labelled-flow-subset-v1', 'nids-validated-labelled-flow-subset-v1')
                or identity != 'subset:sha256:'+digest(body)
                or release['capture_id'] != manifest['capture_id']
                or release['capture_sha256'] != capture_sha
                or release['official_labels_sha256'] != report['official_label_file_sha256']
                or release['original_label_counts'] != report['strong_publisher_label_counts']
                or release['records']['count'] != report['strong_one_to_one_flows']
                or any(release['source_artifacts'].get(path, {}).get('sha256') != sha
                       or release['source_artifacts'].get(path, {}).get('bytes') != (root/path).stat().st_size
                       for path, sha in files.items())):
            raise ValueError('Frozen release source pins/counts/identity differ')
        # The frozen record file is not read: the comparison consumes its pinned
        # original native/association files, not a second copy of their rows.
        frozen = dict(manifest_id=identity, manifest_version=release['manifest_version'],
                      manifest_sha256=file_sha256(release_path), records_file_consumed=False)
        paths.append(release_path)
    return dict(root=root, pcap=pcap, links=folder/name, manifest=manifest, report=report,
                provenance=provenance, files=files,
                frozen=frozen, extra_files={} if frozen is None else {release_path: frozen['manifest_sha256']},
                stats={p: (p.stat().st_size, p.stat().st_mtime_ns, p.stat().st_ino) for p in paths})


def _vector(flow, coarse):
    # Native duration permits numeric zero; preserve Python feature_key equality
    # between 0 and 0.0 without changing any source value or source record.
    return encode([float(flow['features'][name]) if name == 'duration_seconds' else flow['features'][name]
                   for name in native.FEATURES if not (coarse and name == 'duration_seconds')])


def _strong_label(link, label_sha):
    if not link['strong_one_to_one_publisher_link']:
        if link['linked_publisher_label'] is not None or link['linked_publisher_det_label'] is not None:
            raise ValueError('Non-strong association contains transferred labels')
        return None
    candidates = link['candidates']
    if (link['status'] != 'unique_candidate' or len(candidates) != 1
            or not link['packet_facts_verified'] or link['binary_label'] is not None):
        raise ValueError('Invalid saved strong membership')
    candidate = candidates[0]
    raw = candidate.get('normalized_fields', candidate['original_fields'])
    label = link['linked_publisher_label']
    if (candidate['source_degree'] != 1 or not candidate['checks']['strong']
            or label not in ('Benign', 'Malicious') or label != candidate['publisher_label']
            or label != raw['label'] or candidate['uid'] != raw['uid']
            or link['linked_publisher_det_label'] != candidate['publisher_det_label']
            or candidate['publisher_det_label'] != raw['det_label']
            or not candidate['source_reference'].startswith(f'zeek:sha256:{label_sha}#data-row=')):
        raise ValueError('Strong original label/provenance/checks differ')
    return label


def _features(db, group, side):
    counts, statuses, details = Counter(), Counter(), Counter()
    pending = defaultdict(lambda: [0, None])
    report = group['report']
    native_hash = hashlib.sha256()
    total = 0

    def flush():
        db.executemany('INSERT INTO vector_items VALUES(?,?,?,?,?,?)',
            ((side, coarse, key, label, value[0], value[1])
             for (coarse, key, label), value in pending.items()))
        pending.clear()

    opener = gzip.open if group['links'].suffix == '.gz' else open
    with (group['root']/NATIVE/'flows.jsonl').open('rb') as flows, opener(group['links'], 'rb') as links:
        for total, (raw_flow, raw_link) in enumerate(zip_longest(flows, links), 1):
            if raw_flow is None or raw_link is None:
                raise ValueError('Native/association row counts differ')
            native_hash.update(raw_flow)
            flow, link = json.loads(raw_flow), json.loads(raw_link)
            # Frozen pins already prove byte identity with the packet-validated
            # native records. Reuse that proof instead of recomputing millions
            # of flow digests and UTC strings. Unfrozen candidates still receive
            # the complete per-record validation.
            if group['frozen'] is None:
                _check_flow(flow, group['manifest'])
            elif (flow['capture_id'] != group['manifest']['capture_id']
                    or flow['schema_version'] != group['manifest']['schema_version']
                    or flow['extractor_version'] != group['manifest']['extractor_version']):
                raise ValueError('Frozen source record identity/schema differs')
            if flow['flow_id'] != link['flow_id'] or flow['capture_id'] != link['capture_id']:
                raise ValueError('Native/association identity differs')
            statuses[link['status']] += 1
            label = _strong_label(link, report['official_label_file_sha256'])
            if label is not None:
                counts[label] += 1
                details[link['linked_publisher_det_label']] += 1
                for coarse in (0, 1):
                    value = pending[coarse, _vector(flow, coarse), label]
                    value[0] += 1
                    value[1] = flow['flow_id'] if value[1] is None else min(value[1], flow['flow_id'])
            if total % 10000 == 0:
                flush()
            if total % 250000 == 0:
                db.commit()
                print(f'{group["provenance"]["scenario"]}: compared {total:,} saved native/link rows', flush=True)
    flush()
    if (total != group['manifest']['flow_count']
            or dict(counts) != report['strong_publisher_label_counts']
            or sum(counts.values()) != report['strong_one_to_one_flows']
            or dict(details) != report['strong_publisher_detail_counts']
            or any(statuses[key] != value for key, value in report['native_flow_status_counts'].items())
            or native_hash.hexdigest() != group['manifest']['files']['flows.jsonl']):
        raise ValueError('Saved source membership/counts/integrity differ')
    db.commit()


def _packet_key(linktype, data):
    return hashlib.sha256(struct.pack('!I', linktype)+data).digest()


def _packets(db, group, side):
    batch, buffered = [], 0
    metadata = {}
    count = 0
    first = last = None
    for count, timestamp, linktype, data, _ in native.records(group['pcap'], metadata):
        first = timestamp if first is None else first
        last = timestamp
        batch.append((side, _packet_key(linktype, data), linktype, timestamp, data))
        buffered += len(data)
        if len(batch) >= 5000 or buffered >= 4*1024*1024:
            db.executemany('INSERT INTO packet_items VALUES(?,?,?,?,?)', batch)
            batch.clear(); buffered = 0
        if count % 250000 == 0:
            db.commit()
            print(f'{group["provenance"]["scenario"]}: indexed {count:,} original packets for equality checks', flush=True)
    if batch:
        db.executemany('INSERT INTO packet_items VALUES(?,?,?,?,?)', batch)
    manifest = group['manifest']
    if (count != manifest['packets_read'] or first != manifest['first_epoch_ns']
            or last != manifest['last_epoch_ns'] or metadata != manifest['capture_metadata']):
        raise ValueError('Original packet inventory/timestamp metadata differs')
    db.commit()


def _vector_summary(db, coarse):
    match = '''FROM vectors l JOIN vectors r ON l.coarse=r.coarse AND l.k=r.k
               WHERE l.side=0 AND r.side=1 AND l.coarse=?'''
    shared = db.execute('SELECT COUNT(DISTINCT l.k) '+match, (coarse,)).fetchone()[0]
    counts = []
    for side in (0, 1):
        counts.append(db.execute('''SELECT COALESCE(SUM(n),0) FROM vectors v
          WHERE side=? AND coarse=? AND EXISTS(SELECT 1 FROM vectors other
          WHERE other.side=? AND other.coarse=v.coarse AND other.k=v.k)''',
          (side, coarse, 1-side)).fetchone()[0])
    pairs = dict(db.execute("SELECT l.label||'|'||r.label,COUNT(*) "+match+
                            ' GROUP BY l.label,r.label ORDER BY l.label,r.label', (coarse,)))
    examples = []
    for key, in db.execute('SELECT DISTINCT l.k '+match+' ORDER BY l.k LIMIT 3', (coarse,)):
        example = dict(vector=json.loads(key))
        for side, name in ((0, 'left'), (1, 'right')):
            values = db.execute('SELECT label,n,example FROM vectors WHERE side=? AND coarse=? AND k=? ORDER BY label',
                                (side, coarse, key)).fetchall()
            example[name+'_original_label_counts'] = {label: n for label, n, _ in values}
            example[name+'_flow_ids'] = [identity for _, _, identity in values]
        examples.append(example)
    return dict(shared_vector_count=shared, left_flows=counts[0], right_flows=counts[1],
                source_label_pair_vector_counts=pairs, examples=examples)


def compare_groups(left, right, *, scratch=None, left_subset=None, right_subset=None):
    """Compare existing evidence, bounded by SQLite cache and small input batches."""
    groups = [_load(left, left_subset), _load(right, right_subset)]
    overlap = not (groups[0]['manifest']['last_epoch_ns'] < groups[1]['manifest']['first_epoch_ns']
                   or groups[1]['manifest']['last_epoch_ns'] < groups[0]['manifest']['first_epoch_ns'])
    with tempfile.TemporaryDirectory(prefix='iot23-overlap-', dir=scratch) as tmp, \
            closing(sqlite3.connect(str(Path(tmp)/'comparison.sqlite'))) as db:
        db.executescript('''PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
          PRAGMA cache_size=-32768; PRAGMA temp_store=FILE;
          CREATE TABLE vector_items(side INTEGER,coarse INTEGER,k BLOB,label TEXT,n INTEGER,example TEXT);
          CREATE TABLE packet_items(side INTEGER,k BLOB,linktype INTEGER,epoch INTEGER,data BLOB);''')
        for side, group in enumerate(groups):
            print('Reading completed evidence for '+group['provenance']['scenario'], flush=True)
            _features(db, group, side)
            _packets(db, group, side)
        print('Aggregating bounded disk indexes; original evidence is unchanged', flush=True)
        db.executescript('''CREATE TABLE vectors AS
          SELECT side,coarse,k,label,SUM(n) AS n,MIN(example) AS example FROM vector_items GROUP BY side,coarse,k,label;
          CREATE UNIQUE INDEX vectors_lookup ON vectors(side,coarse,k,label);
          DROP TABLE vector_items;
          CREATE TABLE packets AS
          SELECT side,k,linktype,data,COUNT(*) AS n FROM packet_items GROUP BY side,k,linktype,data;
          CREATE INDEX packets_lookup ON packets(side,k,linktype);''')
        if overlap:
            db.executescript('''CREATE TABLE timed AS SELECT side,k,linktype,epoch,data
              FROM packet_items GROUP BY side,k,linktype,epoch,data;
              CREATE INDEX timed_lookup ON timed(side,k,linktype,epoch);''')
            timed = db.execute('''SELECT COUNT(*) FROM timed l JOIN timed r
              ON l.k=r.k AND l.linktype=r.linktype AND l.epoch=r.epoch AND l.data=r.data
              WHERE l.side=0 AND r.side=1''').fetchone()[0]
        else:
            # Original packet epoch bounds were checked, not filename dates.
            timed = 0
        db.execute('DROP TABLE packet_items')
        shared, occurrences_left, occurrences_right = db.execute('''SELECT COUNT(*),COALESCE(SUM(l.n),0),COALESCE(SUM(r.n),0)
          FROM packets l JOIN packets r ON l.k=r.k AND l.linktype=r.linktype AND l.data=r.data
          WHERE l.side=0 AND r.side=1''').fetchone()
        report = dict(schema_version=VERSION,
            left=groups[0]['provenance']['scenario'], right=groups[1]['provenance']['scenario'],
            capture_sha256_equal=groups[0]['manifest']['capture_sha256'] == groups[1]['manifest']['capture_sha256'],
            capture_time_intervals_overlap=overlap,
            exact_timestamp_linktype_packet_byte_matches=timed,
            timed_comparison_basis='exact timestamp/linktype/bytes' if overlap else 'verified disjoint original packet epoch intervals',
            exact_packet_bytes_ignoring_timestamp=dict(unique_byte_sequences=shared,
                left_packet_occurrences=occurrences_left, right_packet_occurrences=occurrences_right),
            exact_accepted_flow_packet_sequences_ignoring_time=dict(performed=False,
                reason='Not computed; exact packet equality and saved strong feature equality are bounded checks, not flow-sequence or semantic duplicate proof'),
            strong_nine_feature_overlap=_vector_summary(db, 0),
            strong_counter_flag_overlap_without_duration=_vector_summary(db, 1),
            groups=[dict(scenario_id=g['provenance']['scenario'], capture_id=g['manifest']['capture_id'],
                first_epoch_ns=g['manifest']['first_epoch_ns'], last_epoch_ns=g['manifest']['last_epoch_ns'],
                packets=g['manifest']['packets_read'], native_flows=g['manifest']['flow_count'],
                official_records=g['report']['official_flow_count'],
                strong_original_labels=g['report']['strong_publisher_label_counts'],
                source_urls=g['provenance'].get('source_urls', {}), source_files_sha256=g['files'],
                frozen_release=g['frozen']) for g in groups],
            method='SQLite bulk load then indexes; strong records only for vectors, all original packets for bytes; original labels unchanged; packet digest equality also requires actual linktype/bytes equality; frozen source per-record validation reused only after exact source-file hash pins pass',
            model_trained=False, split_created=False, labels_created=False,
            statistical_independence_established=False, historical_pcap_ml_status='pcap_unvalidated',
            limitations=['Shared laboratory, device, service and generation dependencies require metadata review',
                'Equal features can be collisions or repeated patterns, not proof of copied captures or a reason to relabel',
                'No exact whole-flow packet-sequence or semantic near-duplicate assessment performed'],
            source_sha256=file_sha256(__file__))
    # Verify pinned evidence is still intact after all reads (including same-size
    # changes). These are integrity scans, not extraction/linkage repetition.
    for group in groups:
        for path, before in group['stats'].items():
            after = path.stat()
            if (after.st_size, after.st_mtime_ns, after.st_ino) != before:
                raise ValueError('Source changed during overlap audit')
            expected = group['extra_files'].get(path)
            if expected is None:
                expected = group['files'][str(path.relative_to(group['root']))]
            if file_sha256(path) != expected:
                raise ValueError('Source fingerprint changed during overlap audit')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--left', type=Path, required=True)
    parser.add_argument('--right', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--scratch', type=Path)
    parser.add_argument('--left-subset', type=Path)
    parser.add_argument('--right-subset', type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    report = compare_groups(args.left, args.right, scratch=args.scratch,
                            left_subset=args.left_subset, right_subset=args.right_subset)
    with args.output.open('xb') as stream:
        stream.write(encode(report)+b'\n')
    print(json.dumps({key: report[key] for key in ('left', 'right',
        'exact_packet_bytes_ignoring_timestamp', 'strong_nine_feature_overlap')}, indent=2))


if __name__ == '__main__':
    main()
