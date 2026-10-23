"""Fixed, separately versioned native RF release; no historical script imports.

One fit, then validation, then a persisted configuration lock, then one final
held-out assessment. Existing release directories are never overwritten.
"""

import argparse
from collections import Counter
from dataclasses import dataclass
import gzip
import ipaddress
import json
import math
from pathlib import Path
import platform
import sqlite3
import subprocess
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier

from ml.inference.predict import FeatureBatch, FeatureContractError
from ml.pipeline.schema import digest, encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.materialize_iot23_partitions import (
    EXPECTED, ROLES, ROW_SCHEMA, _collision_report, _contract, _path,
    load_strategy, rank_key,
)

ROOT = Path(__file__).resolve().parents[2]
MODEL_VERSION = 'iot23-native-rf-integration-v1'
VERSION = 'peelsight-integration-rf-training-v1'
PARTITIONS = 'data/external/iot23/partitions/iot23-native-rf-split-v1'
OUTPUT = 'ml/models/' + MODEL_VERSION
PARTITION_MANIFEST_SHA256 = 'cee8dcf27730203e6aa03d7fa19da0d4e4efff640ea8cd743ce0ad53521b613b'
LABELS = {'Benign': 0, 'Malicious': 1}


def read_json(path):
    return json.loads(Path(path).read_bytes())


def write_json(path, value):
    """Exclusive publication; partial runs cannot be silently overwritten."""
    with Path(path).open('xb') as stream:
        stream.write(encode(value) + b'\n')


def pin(path):
    path = Path(path)
    return dict(bytes=path.stat().st_size, sha256=file_sha256(path))


def check_pin(path, expected):
    actual = pin(path)
    if actual['sha256'] != expected['sha256'] or (
            'bytes' in expected and actual['bytes'] != expected['bytes']):
        raise FeatureContractError('Fingerprint differs: ' + str(path))
    return actual


def _sha(value):
    if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise FeatureContractError('Invalid SHA-256 provenance')


def _positive_int(value):
    return type(value) is int and value > 0


def validate_row(row, role, source):
    """Check raw JSON before pandas can coerce invalid types into valid numbers."""
    if (row['schema_version'] != ROW_SCHEMA or row['partition'] != role
            or row['source_subset_id'] != source['manifest_id']
            or row['source_subset_version'] != source['release_version']
            or row['capture_id'] != source['capture_id']
            or row['extractor_version'] != native.VERSION
            or row['feature_schema_version'] != native.SCHEMA
            or row['original_official_label'] not in LABELS
            or not isinstance(row['original_official_det_label'], str)):
        raise FeatureContractError('Partition membership/schema/label differs')
    record = row['source_record']
    for identity, prefix in ((record['record_id'], 'subset-row:sha256:'), (row['native_flow_id'], 'flow:')):
        if not isinstance(identity, str) or not identity.startswith(prefix):
            raise FeatureContractError('Invalid source identity')
        _sha(identity[len(prefix):])
    _sha(record['sha256'])
    if (not _positive_int(record['line_number']) or not isinstance(row['official_flow_id'], str)
            or not row['official_flow_id'].strip()):
        raise FeatureContractError('Missing frozen record/official identity')
    annotation = row['annotation_record']
    if (not _positive_int(annotation['data_row']) or not _positive_int(annotation['line_number'])
            or annotation['reference'] != f"zeek:sha256:{source['annotation_sha256']}#data-row={annotation['data_row']}"):
        raise FeatureContractError('Official annotation provenance differs')
    if 'record_sha256' in annotation:
        _sha(annotation['record_sha256'])
    values = row['feature_values']
    if not isinstance(values, list) or len(values) != len(native.FEATURES):
        raise FeatureContractError('Wrong native feature dimensionality')
    if any(type(v) not in (int, float) or not math.isfinite(v) or v < 0
           or v > np.finfo(np.float32).max for v in values):
        raise FeatureContractError('Features must be nonnegative finite real numbers in float32 range')
    if any(type(v) is not int for v in values[1:]) or values[1] < 1 or any(v > 255 for v in values[-2:]):
        raise FeatureContractError('Invalid packet/byte counter or flag mask')
    if values[5] > values[3] or values[6] > values[4]:
        raise FeatureContractError('Payload counters exceed IP bytes')
    start, end = row['start_epoch_ns'], row['end_epoch_ns']
    if type(start) is not int or type(end) is not int or start < 0 or end < start or values[0] != (end-start)/1e9:
        raise FeatureContractError('Duration/timestamp semantics differ')
    last, count = 0, 0
    if not row['packet_ranges']:
        raise FeatureContractError('Missing original packet references')
    for bounds in row['packet_ranges']:
        if (not isinstance(bounds, list) or len(bounds) != 2 or
                any(not _positive_int(v) for v in bounds) or bounds[0] <= last or bounds[1] < bounds[0]):
            raise FeatureContractError('Invalid packet ranges')
        count += bounds[1]-bounds[0]+1
        last = bounds[1]
    if count != values[1]+values[2]:
        raise FeatureContractError('Packet lineage/count differs')
    network = row['network_context']
    if type(network['protocol']) is not int or network['protocol'] not in (6, 17):
        raise FeatureContractError('Unsupported protocol')
    if network['protocol'] == 17 and any(values[-2:]):
        raise FeatureContractError('UDP flag semantics differ')
    for endpoint in ('source', 'destination'):
        if not isinstance(network[endpoint]['ip'], str):
            raise FeatureContractError('Endpoint address must be an explicit IPv4 string')
        ipaddress.IPv4Address(network[endpoint]['ip'])
        port = network[endpoint]['port']
        if type(port) is not int or not 0 <= port <= 65535:
            raise FeatureContractError('Invalid endpoint port')
    expected_rank = None
    if role == 'training' and row['original_official_label'] == 'Malicious':
        expected_rank = rank_key(dict(record_id=record['record_id'],
            native_flow_id=row['native_flow_id'], official_flow_id=row['official_flow_id']), source['manifest_id'])[0]
    if row['selection_rank_sha256'] != expected_rank:
        raise FeatureContractError('Approved row rank differs')


@dataclass
class Partition:
    role: str
    rows: list
    frame: pd.DataFrame
    labels: np.ndarray
    sha256: str

    def batch(self):
        return FeatureBatch(self.frame, native.SCHEMA, native.VERSION, dict(native.FEATURES),
            f'partitions:{self.role}:{self.sha256}', self.sha256,
            tuple(row['annotation_record']['reference'] + ';native=' + row['native_flow_id'] for row in self.rows))


def load_partitions(root=ROOT, relative=PARTITIONS):
    """Reuse the completed source-backed certificate; do not repeat extraction.

    Rehash all pinned consumed sources, but never reparse millions of frozen rows
    or repeat their proven SHA-ranking/materialization work.
    """
    root = Path(root)
    directory = _path(root, relative)
    check_pin(directory/'manifest.json', dict(sha256=PARTITION_MANIFEST_SHA256))
    manifest, verification = read_json(directory/'manifest.json'), read_json(directory/'verification.json')
    if (manifest['manifest_id'] != 'partitions:sha256:'+digest({k:v for k,v in manifest.items() if k != 'manifest_id'})
            or verification['manifest_id'] != manifest['manifest_id']
            or verification['manifest_sha256'] != PARTITION_MANIFEST_SHA256
            or verification['dataset_status'] != 'READY'
            or verification['integrity'] != manifest['integrity']
            or verification['selected_payloads_verified'] != 106609
            or verification['rank_records_recomputed'] != 6355282
            or len(verification['checks']) != 5
            or not all(check['byte_identical'] for check in verification['checks'])):
        raise FeatureContractError('Completed dataset verification certificate differs')
    check_pin(_path(root, manifest['strategy']['path']), manifest['strategy'])
    plan = load_strategy(root)
    if _contract(plan) != manifest['feature_contract']:
        raise FeatureContractError('Native extractor contract differs')
    certified = {item['path']: item for item in verification['checks']}
    expected_files = dict(manifest['files'], **{'manifest.json': dict(
        sha256=PARTITION_MANIFEST_SHA256, bytes=(directory/'manifest.json').stat().st_size)})
    if set(certified) != set(expected_files) or any(
            any(certified[name][key] != expected[key] for key in ('sha256', 'bytes'))
            for name, expected in expected_files.items()):
        raise FeatureContractError('Verification certificate artifact fingerprints differ')
    # Includes raw capture/annotations and frozen records, without re-extraction.
    for relative_path, expected in manifest['source_pins'].items():
        check_pin(_path(root, relative_path), expected)
    partitions, identities, native_ids = {}, set(), set()
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE selected(role TEXT,payload BLOB)')
        for role in ROLES:
            print('Verifying selected '+role+' partition', flush=True)
            name = role+'.jsonl.gz'
            check_pin(directory/name, manifest['files'][name])
            source = manifest['sources'][role]
            rows, counts, official, annotations, previous = [], Counter(), set(), set(), None
            with gzip.open(directory/name, 'rb') as stream:
                for raw in stream:
                    row = json.loads(raw)
                    validate_row(row, role, source)
                    record_id, native_id = row['source_record']['record_id'], row['native_flow_id']
                    order = (native_id, row['official_flow_id'], record_id)
                    if (record_id in identities or native_id in native_ids or row['official_flow_id'] in official
                            or row['annotation_record']['reference'] in annotations or (previous is not None and order <= previous)):
                        raise FeatureContractError('Duplicate/cross-partition identity or noncanonical ordering')
                    identities.add(record_id); native_ids.add(native_id)
                    official.add(row['official_flow_id']); annotations.add(row['annotation_record']['reference'])
                    counts[row['original_official_label']] += 1
                    previous = order
                    rows.append(row)
                    db.execute('INSERT INTO selected VALUES(?,?)', (role, encode(dict(
                        feature_values=row['feature_values'], original_official_label=row['original_official_label']))))
            _, benign, malicious = EXPECTED[role]
            if dict(counts) != dict(Benign=benign, Malicious=malicious) or len(rows) != benign+malicious:
                raise FeatureContractError('Approved partition class counts differ')
            frame = pd.DataFrame([row['feature_values'] for row in rows], columns=list(native.FEATURES))
            partitions[role] = Partition(role, rows, frame,
                np.array([LABELS[row['original_official_label']] for row in rows], dtype=np.int64), manifest['files'][name]['sha256'])
        collisions = _collision_report(db)
    if collisions != manifest['collision_audit']:
        raise FeatureContractError('Approved collision audit differs; no samples will be removed')
    if len({manifest['sources'][r]['capture_id'] for r in ROLES}) != 3:
        raise FeatureContractError('Cross-partition capture leakage')
    return partitions, manifest, verification


def new_model():
    return RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1, class_weight='balanced')


def runtime():
    return dict(python=platform.python_version(), scikit_learn=sklearn.__version__,
                numpy=np.__version__, pandas=pd.__version__, joblib=joblib.__version__)


def score_once(engine, partition):
    results = engine.predict(partition.batch())
    return np.array([r['prediction_value'] for r in results]), np.array([r['uncalibrated_attack_score'] for r in results])


def _prediction_rows(partition, predictions, scores):
    for row, pred, score in zip(partition.rows, predictions, scores):
        yield dict(schema_version='nids-integration-evaluation-prediction-v1',
            partition=partition.role, model_version=MODEL_VERSION,
            source_record=row['source_record'], native_flow_id=row['native_flow_id'],
            official_flow_id=row['official_flow_id'], capture_id=row['capture_id'],
            annotation_record=row['annotation_record'], original_official_label=row['original_official_label'],
            prediction_value=int(pred), uncalibrated_attack_score=float(score), score_is_calibrated=False)


def save_predictions(path, rows):
    with Path(path).open('xb') as raw:
        with gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0, compresslevel=1) as stream:
            for row in rows:
                stream.write(encode(row)+b'\n')


def train_release(root=ROOT, output=OUTPUT):
    """Only production entry point: fixed approved inputs, one fit, no tuning."""
    from ml.inference.integration import IntegrationInferenceEngine
    from ml.training.integration_metrics import evaluate_predictions

    root = Path(root)
    destination = _path(root, output)
    if not destination.resolve().is_relative_to((root/'ml/models').resolve()):
        raise ValueError('Integration releases must stay under ml/models, outside frozen data/historical artifacts')
    if destination.exists():
        raise FileExistsError('Refusing to overwrite/retrain/evaluate an existing release: '+str(destination))
    partitions, manifest, verification = load_partitions(root)
    model = new_model()
    code_paths = ['ml/training/train_integration_rf.py', 'ml/training/integration_metrics.py',
                  'ml/inference/integration.py', 'ml/preprocessing/deterministic_flows.py',
                  'ml/preprocessing/materialize_iot23_partitions.py', 'ml/pipeline/schema.py', 'ml/pipeline/store.py',
                  'ml/inference/predict.py', 'ml/preprocessing/compare_iot23_validated_groups.py']
    code = {name:pin(root/name) for name in code_paths}
    commit = subprocess.run(['git','rev-parse','HEAD'], cwd=root, capture_output=True, text=True, check=True).stdout.strip()
    lock = dict(schema_version='nids-integration-rf-fit-lock-v1', model_version=MODEL_VERSION,
        training_version=VERSION, training_authorization='Explicit user P0 #5 request; immutable design-stage flags retained',
        model_parameters=model.get_params(), runtime=runtime(), code=code, git_commit=commit,
        working_tree='pre-existing uncommitted work; exact consumed code digests are authoritative',
        partition_directory=PARTITIONS, partition_manifest=pin(root/PARTITIONS/'manifest.json'),
        partition_manifest_id=manifest['manifest_id'], partition_verification=pin(root/PARTITIONS/'verification.json'),
        partitions=manifest['partitions'], partition_files={r:manifest['files'][r+'.jsonl.gz'] for r in ROLES},
        feature_contract=manifest['feature_contract'], label_encoding=LABELS,
        preprocessing='none; no scaling, imputation, reordering or filtering',
        selection_policy=manifest['policy_version'], score_is_calibrated=False,
        decision_policy='model.predict; ordered classes [0,1]; ties Benign; no threshold tuning',
        evaluation_policy='One finalized fit; validation then configuration lock; final test scored once; no refit',
        collision_audit=manifest['collision_audit'], limitations=verification['limitations'])
    destination.mkdir(parents=True, exist_ok=False)
    write_json(destination/'fit_lock.json', lock)
    print('Pre-training integrity PASSED; configuration locked. Fitting one RF.', flush=True)
    started = time.perf_counter()
    model.fit(partitions['training'].frame, partitions['training'].labels)
    fit_seconds = time.perf_counter()-started
    joblib.dump(model, destination/'model.joblib', compress=3)
    contract = dict(schema_version=native.SCHEMA, contract_version='nids-native-rf-contract-v1',
        artifact_version=MODEL_VERSION, model_path='model.joblib', model_sha256=file_sha256(destination/'model.joblib'),
        semantics_profile=native.VERSION, feature_names=list(native.FEATURES), feature_units=dict(native.FEATURES),
        feature_count=len(native.FEATURES), extractor_source_sha256=file_sha256(native.__file__),
        segmentation=manifest['feature_contract']['segmentation'], supported_scope=manifest['feature_contract']['supported_scope'],
        classes=[0,1], label_encoding=LABELS, model_parameters=model.get_params(), runtime=runtime(),
        fit_lock=pin(destination/'fit_lock.json'), partition_manifest_id=manifest['manifest_id'],
        score_is_calibrated=False, operational_pcap_status='not_connected', historical_pcap_ml_status='pcap_unvalidated')
    write_json(destination/'contract.json', contract)
    engine = IntegrationInferenceEngine(destination)
    # Verify reload against the in-memory fitted model, then independent reloads.
    sample = partitions['training'].frame.iloc[:256]
    with joblib.parallel_backend('sequential'):
        if not (np.array_equal(model.predict(sample), engine.model.predict(sample))
                and np.array_equal(model.predict_proba(sample), engine.model.predict_proba(sample))):
            raise FeatureContractError('Reload changed predictions/scores')
    first = engine.predict(FeatureBatch(sample, native.SCHEMA, native.VERSION, dict(native.FEATURES),
        'training-reload-check', partitions['training'].sha256, partitions['training'].batch().evidence_references[:256]))
    second = IntegrationInferenceEngine(destination).predict(FeatureBatch(sample, native.SCHEMA, native.VERSION,
        dict(native.FEATURES), 'training-reload-check', partitions['training'].sha256,
        partitions['training'].batch().evidence_references[:256]))
    if encode(first) != encode(second):
        raise FeatureContractError('Reload predictions are not deterministic')
    print('Artifact reload/deterministic prediction PASSED; evaluating Capture-3 validation.', flush=True)
    pred, scores = score_once(engine, partitions['validation'])
    validation = evaluate_predictions(partitions['validation'].labels, pred, scores,
        partitions['validation'].frame.to_numpy(), partitions['training'].frame.to_numpy())
    write_json(destination/'validation_metrics.json', validation)
    save_predictions(destination/'validation_predictions.jsonl.gz', _prediction_rows(partitions['validation'], pred, scores))
    final_lock = dict(schema_version='nids-integration-rf-final-test-lock-v1', model_version=MODEL_VERSION,
        model=pin(destination/'model.joblib'), contract=pin(destination/'contract.json'),
        fit_lock=pin(destination/'fit_lock.json'), validation_metrics=pin(destination/'validation_metrics.json'),
        model_decision='Retain predeclared fixed configuration unchanged; no tuning/refit/threshold selection',
        final_test_assessments_authorized=1, final_test_previously_model_evaluated=False)
    write_json(destination/'final_test_lock.json', final_lock)
    # An exclusive marker is written BEFORE scoring. A crash must be audited,
    # never retried automatically against a potentially exposed final test.
    write_json(destination/'final_test_started.json', dict(model_version=MODEL_VERSION,
        final_test_lock=pin(destination/'final_test_lock.json'), evaluations_permitted=1))
    print('Model unchanged; final test locked. Evaluating Capture-34 exactly once.', flush=True)
    pred, scores = score_once(engine, partitions['test'])
    final_test = evaluate_predictions(partitions['test'].labels, pred, scores,
        partitions['test'].frame.to_numpy(), partitions['training'].frame.to_numpy(),
        validation_feature_rows=partitions['validation'].frame.to_numpy())
    write_json(destination/'final_test_metrics.json', final_test)
    save_predictions(destination/'test_predictions.jsonl.gz', _prediction_rows(partitions['test'], pred, scores))
    # Integrity after scoring; no second held-out prediction/evaluation is run.
    check_pin(destination/'model.joblib', final_lock['model'])
    check_pin(destination/'contract.json', final_lock['contract'])
    for name, expected in code.items():
        check_pin(root/name, expected)
    for role in ROLES:
        check_pin(root/PARTITIONS/(role+'.jsonl.gz'), manifest['files'][role+'.jsonl.gz'])
    artifacts = {p.name:pin(p) for p in sorted(destination.iterdir()) if p.is_file()}
    release = dict(schema_version='nids-integration-rf-release-v1', version=MODEL_VERSION,
        trained=True, validated=True, final_test_evaluated=True, final_test_assessment_count=1,
        fit_count=1, fit_seconds=fit_seconds, model_parameters=model.get_params(),
        effective_class_weights={name:len(partitions['training'].labels)/(2*manifest['partitions']['training']['original_label_counts'][name]) for name in LABELS},
        dataset=lock['partition_manifest'], partition_manifest_id=manifest['manifest_id'],
        source_subsets=manifest['sources'], feature_contract=manifest['feature_contract'],
        artifacts=artifacts, deterministic_reload=dict(training_rows_checked=256,
            predictions_byte_identical=True, scores_byte_identical=True,
            prediction_backend='joblib sequential; trained n_jobs=-1 unchanged'),
        evaluation_reproduction='Recompute metrics from saved prediction ledgers; do not rescore final test or tune this release',
        compatibility=dict(verdict='READY FOR PCAP INTEGRATION',
            scope='Next stage wiring and parity validation for pinned native extractor only; no operational deployment acceptance target',
            operational_pcap_connected=False, historical_pcap_ml_status='pcap_unvalidated'),
        limitations=verification['limitations'])
    release['manifest_id'] = 'model-release:sha256:'+digest(release)
    write_json(destination/'manifest.json', release)
    print(json.dumps(dict(model_version=MODEL_VERSION, path=str(destination),
        validation=validation['full'], final_test=final_test['full'], verdict=release['compatibility']['verdict']), indent=2))
    return release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=OUTPUT, help='New repository-relative model release directory; existing path refused')
    args = parser.parse_args()
    train_release(output=args.output)


if __name__ == '__main__':
    main()
