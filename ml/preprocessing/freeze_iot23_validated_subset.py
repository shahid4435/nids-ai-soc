"""Stream a frozen subset from completed, fingerprint-verified disk validation.

No extraction, linkage, label mapping, fitting or partitioning is performed.
The Capture-34 release builder remains unchanged. Completion manifests are last.
"""
import argparse
import base64
from collections import Counter
import gzip
import hashlib
from itertools import zip_longest
import json
import mmap
from pathlib import Path
import sqlite3
import tempfile

from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing import iot23_annotations as annotations
from ml.preprocessing import validate_iot23 as legacy
from ml.preprocessing import validate_iot23_disk as linkage

VERSION = 'iot23-validated-subset-freezer-v1'
SCHEMA = 'nids-validated-labelled-flow-subset-v1'
NATIVE = 'validation/native-integration-flows-v1'
LINKS = 'validation/label-linkage-disk-v1'


def _read(path):
    return json.loads(path.read_bytes())


def _fingerprint(path):
    return dict(sha256=file_sha256(path), bytes=path.stat().st_size)


def _sources(scenario, expected_label_counts):
    report = _read(scenario/LINKS/'validation.json')
    extraction = _read(scenario/NATIVE/'manifest.json')
    provenance = _read(scenario/'metadata/provenance.json')
    repeat = _read(scenario/'validation/reproducibility.json')
    if report['schema_version'] != linkage.VERSION or report['native_extraction'] != extraction:
        raise ValueError('Unsupported or inconsistent completed validation')
    if (not report['packet_facts_verified'] or not report['publisher_pcap_digest_verified']
            or not report['publisher_labels_digest_verified'] or report['binary_labels_created']
            or report['official_duplicate_uid_extras'] != 0):
        raise ValueError('Completed packet/label integrity and unique official UIDs required')
    if (report['strong_publisher_label_counts'] != expected_label_counts
            or report['strong_one_to_one_flows'] != sum(expected_label_counts.values())):
        raise ValueError('Expected frozen class counts differ from validated counts')
    if not expected_label_counts or set(expected_label_counts) - {'Benign', 'Malicious'}:
        raise ValueError('Only unchanged explicit publisher labels permitted')
    if extraction['extractor_version'] != native.VERSION or extraction['schema_version'] != native.SCHEMA:
        raise ValueError('Unknown native extraction contract')
    hashes = report['source_sha256']
    for key, source in [('native', native.__file__), ('validator', linkage.__file__),
                        ('legacy_validator', legacy.__file__), ('annotation_adapter', annotations.__file__)]:
        if file_sha256(source) != hashes[key]:
            raise ValueError('Validated source code fingerprint differs: ' + key)
    pcaps = sorted((scenario/'pcap').glob('*.pcap'))
    if len(pcaps) != 1:
        raise ValueError('Exactly one source PCAP required')
    files = [pcaps[0], scenario/'labels/conn.log.labeled', scenario/'metadata/provenance.json',
             scenario/NATIVE/'manifest.json', scenario/NATIVE/'flows.jsonl', scenario/NATIVE/'features.csv',
             scenario/LINKS/'validation.json', scenario/LINKS/'flow_label_links.jsonl.gz',
             scenario/'validation/reproducibility.json']
    sources = {str(p.relative_to(scenario)): _fingerprint(p) for p in files}
    pins = {str(pcaps[0].relative_to(scenario)): extraction['capture_sha256'],
            'labels/conn.log.labeled': report['official_label_file_sha256'],
            'metadata/provenance.json': hashes['provenance'],
            NATIVE+'/flows.jsonl': extraction['files']['flows.jsonl'],
            NATIVE+'/features.csv': extraction['files']['features.csv'],
            LINKS+'/flow_label_links.jsonl.gz': report['files']['flow_label_links.jsonl.gz']}
    if any(sources[p]['sha256'] != h for p, h in pins.items()):
        raise ValueError('Validated source artifact fingerprint differs')
    if (provenance['publisher_pcap_sha256'] != extraction['capture_sha256']
            or provenance['publisher_labels_sha256'] != report['official_label_file_sha256']
            or not provenance.get('scenario')):
        raise ValueError('Source provenance identity differs')
    # Verify the five already completed independent repeat pairs, not new linkage.
    required = {NATIVE+'/flows.jsonl', NATIVE+'/features.csv', NATIVE+'/manifest.json',
                LINKS+'/flow_label_links.jsonl.gz', LINKS+'/validation.json'}
    seen = set()
    for check in repeat['checks']:
        canonical = Path(check['canonical_path'])
        repeated = Path(check['repeat_path'])
        # Stored paths are repository-relative; bind to this supplied scenario.
        def relative(path):
            parts = path.parts
            try:
                index = parts.index(scenario.name)
            except ValueError as exc:
                raise ValueError('Repeat path belongs to another scenario') from exc
            return Path(*parts[index+1:])
        a, b = relative(canonical), relative(repeated)
        if str(a) not in required or str(a) in seen:
            raise ValueError('Unexpected or duplicate repeat artifact')
        if (not check['byte_identical'] or check['first_sha256'] != check['repeat_sha256']
                or sources[str(a)]['sha256'] != check['first_sha256']):
            raise ValueError('Completed reproducibility evidence differs')
        sources[str(b)] = _fingerprint(scenario/b)
        if sources[str(b)]['sha256'] != check['repeat_sha256']:
            raise ValueError('Repeat artifact fingerprint differs')
        seen.add(str(a))
    if seen != required:
        raise ValueError('All five completed repeat artifacts required')
    return report, extraction, provenance, sources


def _record(flow, link, label_file, label_sha, scenario_id, release_version, ordinal):
    if (link['status'] != 'unique_candidate' or len(link['candidates']) != 1
            or not link['packet_facts_verified'] or link['binary_label'] is not None):
        raise ValueError('Strong membership must be unique and packet verified')
    candidate = link['candidates'][0]
    original = candidate['original_fields']
    normalized = candidate['normalized_fields']
    label = link['linked_publisher_label']
    if (candidate['source_degree'] != 1 or not candidate['checks']['strong']
            or label not in ('Benign', 'Malicious') or label != original['label']
            or label != normalized['label'] or label != candidate['publisher_label']
            or candidate['uid'] != original['uid'] or candidate['uid'] != normalized['uid']
            or link['linked_publisher_det_label'] != candidate['publisher_det_label']
            or candidate['publisher_det_label'] != normalized['det_label']):
        raise ValueError('Strong source identity/label/checks differ')
    source = candidate['annotation_provenance']
    reference = f"zeek:sha256:{label_sha}#data-row={source['data_row']}"
    if source['source_reference'] != reference or candidate['source_reference'] != reference:
        raise ValueError('Official annotation reference differs')
    begin, length = source['byte_offset'], source['byte_length']
    if begin < 0 or length <= 0 or begin + length > len(label_file):
        raise ValueError('Official annotation byte range invalid')
    raw = label_file[begin:begin+length]
    if (hashlib.sha256(raw).hexdigest() != source['record_sha256']
            or base64.b64decode(source['raw_record_base64'], validate=True) != raw):
        raise ValueError('Original annotation record bytes differ')
    # Both representations are kept; no normalization or numeric label is added.
    row = dict(schema_version=SCHEMA, manifest_version=release_version,
        scenario_id=scenario_id, capture_id=flow['capture_id'],
        native_flow_id=flow['flow_id'], native_record_ordinal=ordinal,
        official_flow_id=candidate['uid'], original_official_label=label,
        original_official_det_label=candidate['publisher_det_label'],
        native_flow=flow, official_source=candidate,
        linkage_reference=LINKS+'/flow_label_links.jsonl.gz#record='+str(ordinal),
        partition=None)
    # Identity is versioned and derives from the immutable source correspondence.
    row['record_id'] = 'subset-row:sha256:' + digest(dict(manifest_version=release_version,
        capture_id=flow['capture_id'], native_flow_id=flow['flow_id'],
        official_source_reference=reference, official_record_sha256=source['record_sha256']))
    return row


def freeze_validated_subset(scenario, output, *, release_version, expected_label_counts):
    """Reuse completed validation; refuse overwrite and write completion marker last."""
    scenario, output = Path(scenario), Path(output)
    if output.exists():
        raise FileExistsError(output)
    if not isinstance(release_version, str) or not release_version.strip():
        raise ValueError('Explicit release version required')
    print('Verifying saved source and independent-repeat fingerprints', flush=True)
    report, extraction, provenance, sources = _sources(scenario, expected_label_counts)
    # Detect mutation while reading, including same-size edits. Full hashes were
    # checked above; open streams are hashed again below for selected inputs.
    stats = {p: (scenario/p).stat() for p in sources}
    output.mkdir(parents=True, exist_ok=False)
    counts, details, statuses = Counter(), Counter(), Counter()
    selected = total = 0
    flow_hash, link_hash = hashlib.sha256(), hashlib.sha256()
    # SQLite enforces global native/official uniqueness without a RAM-sized set.
    with tempfile.TemporaryDirectory(prefix='iot23-freeze-') as tmp:
        with sqlite3.connect(str(Path(tmp)/'identity.sqlite')) as db:
            db.execute('PRAGMA journal_mode=OFF')
            db.execute('PRAGMA synchronous=OFF')
            db.execute('PRAGMA cache_size=-32768')
            db.execute('CREATE TABLE identities (native TEXT PRIMARY KEY, official TEXT UNIQUE) WITHOUT ROWID')
            with (scenario/'labels/conn.log.labeled').open('rb') as label_stream, \
                    mmap.mmap(label_stream.fileno(), 0, access=mmap.ACCESS_READ) as labels, \
                    (scenario/NATIVE/'flows.jsonl').open('rb') as flows, \
                    (scenario/LINKS/'flow_label_links.jsonl.gz').open('rb') as compressed, \
                    gzip.GzipFile(fileobj=compressed, mode='rb') as links, \
                    (output/'records.jsonl.gz').open('wb') as target, \
                    gzip.GzipFile(filename='', fileobj=target, mode='wb', mtime=0, compresslevel=1) as records:
                for total, (raw_flow, raw_link) in enumerate(zip_longest(flows, links), 1):
                    if raw_flow is None or raw_link is None:
                        raise ValueError('Native/linkage row counts differ')
                    flow_hash.update(raw_flow); link_hash.update(raw_link)
                    flow, link = json.loads(raw_flow), json.loads(raw_link)
                    if (flow['flow_id'] != link['flow_id'] or flow['capture_id'] != extraction['capture_id']
                            or link['capture_id'] != flow['capture_id']
                            or flow['extractor_version'] != extraction['extractor_version']
                            or flow['schema_version'] != extraction['schema_version']):
                        raise ValueError('Native/linkage identity or extraction schema differs')
                    statuses[link['status']] += 1
                    if link['strong_one_to_one_publisher_link']:
                        row = _record(flow, link, labels, report['official_label_file_sha256'],
                                      provenance['scenario'], release_version, total)
                        try:
                            db.execute('INSERT INTO identities VALUES (?,?)',
                                       (row['native_flow_id'], row['official_flow_id']))
                        except sqlite3.IntegrityError as exc:
                            raise ValueError('Duplicate native/official strong identity') from exc
                        records.write(encode(row)+b'\n')
                        selected += 1
                        counts[row['original_official_label']] += 1
                        details[row['original_official_det_label']] += 1
                    if total % 250000 == 0:
                        print(f'Frozen {selected:,} strong records from {total:,} saved rows', flush=True)
    if (total != extraction['flow_count'] or selected != report['strong_one_to_one_flows']
            or dict(counts) != expected_label_counts or dict(details) != report['strong_publisher_detail_counts']
            or any(statuses[k] != v for k, v in report['native_flow_status_counts'].items())):
        raise ValueError('Frozen membership/counts differ from completed validation')
    if flow_hash.hexdigest() != sources[NATIVE+'/flows.jsonl']['sha256']:
        raise ValueError('Native input changed while freezing')
    for path, before in stats.items():
        after = (scenario/path).stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError('Source changed while freezing: '+path)
    manifest = dict(schema_version=SCHEMA, manifest_version=release_version, freezer_version=VERSION,
        dataset='IoT-23', scenario_id=provenance['scenario'], capture_id=extraction['capture_id'],
        capture_sha256=extraction['capture_sha256'], official_labels_sha256=report['official_label_file_sha256'],
        source_artifacts=sources, source_urls=provenance['source_urls'], acquisition=provenance,
        source_code_sha256=dict(validated=report['source_sha256'], freezer=file_sha256(__file__)),
        linkage_version=report['schema_version'], annotation_adapter=report['annotation_adapter'],
        extraction_contract=extraction,
        selection='Only existing strong_one_to_one_publisher_link=true; unique_candidate, one candidate, source_degree=1, unique UID, strong checks, packet_facts_verified; unchanged official labels',
        source_validation_criteria='Exact oriented 5-tuple/protocol, packet/IP-byte counters and recorded epoch bounds; unset duration only for replay-verified single packet. No tolerance or label inference.',
        source_linkage_uncompressed_sha256=link_hash.hexdigest(),
        records=dict(path='records.jsonl.gz', **_fingerprint(output/'records.jsonl.gz'), count=selected,
                     encoding='canonical JSONL; gzip level=1, filename empty, mtime=0',
                     order='original validated native flow ordinal; no sorting or resegmentation'),
        original_label_counts=dict(counts), original_det_label_counts=dict(details),
        excluded=dict(ambiguous=statuses['ambiguous'], conflicting=statuses['conflicting'],
                      unmatched=statuses['unmatched'], nonstrong_unique=statuses['unique_candidate']-selected),
        split_policy=dict(group_id=extraction['capture_id'], group_count=1, partition=None,
                          random_row_split_permitted=False),
        creation=dict(basis='content-derived from pinned completed validation; no wall clock or absolute checkout paths',
                      acquired_on=provenance.get('acquired_on')),
        labels_reinterpreted=False, training_ready=False, historical_pcap_ml_status='pcap_unvalidated',
        historical_model_separation='separate integration dataset namespace; historical RF unchanged',
        limitations=['Strong selected subset; unresolved connections excluded',
            'Extreme class imbalance and repeated scanning patterns; rows are not independent attack instances',
            'One capture group; no split accepted; third attack-bearing group still required',
            'Shared laboratory dependencies and cross-label feature collisions remain',
            'Authenticated official acquisition fingerprints are not independently published checksums',
            'Deterministic compression is pinned to the recorded Python/zlib runtime'],
        runtime=_runtime())
    manifest['manifest_id'] = 'subset:sha256:'+digest(manifest)
    (output/'manifest.json').write_bytes(encode(manifest)+b'\n')
    return manifest


def _runtime():
    import platform
    import zlib
    return dict(python=platform.python_version(), zlib=zlib.ZLIB_RUNTIME_VERSION)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--release-version', required=True)
    parser.add_argument('--expected-benign', type=int, required=True)
    parser.add_argument('--expected-malicious', type=int, required=True)
    args = parser.parse_args()
    result = freeze_validated_subset(args.scenario, args.output, release_version=args.release_version,
        expected_label_counts={'Benign': args.expected_benign, 'Malicious': args.expected_malicious})
    print(json.dumps({k: result[k] for k in ('manifest_id', 'records', 'original_label_counts')}, indent=2))


if __name__ == '__main__':
    main()
