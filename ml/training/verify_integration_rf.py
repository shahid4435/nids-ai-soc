"""Verify a published native RF release and replay metrics, never call predict.

This is the safe reproducibility path for the locked final test. It neither fits
a model nor rescores a holdout. Source packet extraction is not repeated.
"""

import argparse
import gzip
from pathlib import Path

import numpy as np

from ml.inference.integration import IntegrationInferenceEngine
from ml.inference.predict import FeatureContractError
from ml.pipeline.schema import digest, encode
from ml.training.integration_metrics import evaluate_predictions
from ml.training.train_integration_rf import OUTPUT, PARTITIONS, ROOT, ROLES, LABELS, check_pin, read_json


def verify_release(root=ROOT, output=OUTPUT):
    root, directory = Path(root), Path(root)/output
    release = read_json(directory/'manifest.json')
    body = {k:v for k,v in release.items() if k != 'manifest_id'}
    if release['manifest_id'] != 'model-release:sha256:'+digest(body):
        raise FeatureContractError('Release manifest content identity differs')
    for name, expected in release['artifacts'].items():
        if Path(name).name != name:
            raise FeatureContractError('Release artifact path must be a basename')
        check_pin(directory/name, expected)
    lock = read_json(directory/'fit_lock.json')
    check_pin(root/PARTITIONS/'manifest.json', lock['partition_manifest'])
    check_pin(root/PARTITIONS/'verification.json', lock['partition_verification'])
    manifest = read_json(root/PARTITIONS/'manifest.json')
    # Hash/type/schema checks and joblib reload, with NO held-out prediction.
    engine = IntegrationInferenceEngine(directory)
    if engine.contract['artifact_version'] != release['version']:
        raise FeatureContractError('Release and model contract identity differ')
    vectors, rows = {}, {}
    for role in ROLES:
        name = role+'.jsonl.gz'
        check_pin(root/PARTITIONS/name, lock['partition_files'][role])
        with gzip.open(root/PARTITIONS/name, 'rt') as stream:
            import json
            rows[role] = [json.loads(line) for line in stream]
        vectors[role] = [r['feature_values'] for r in rows[role]]
    checks = {}
    for role, ledger_name, metrics_name in (
            ('validation','validation_predictions.jsonl.gz','validation_metrics.json'),
            ('test','test_predictions.jsonl.gz','final_test_metrics.json')):
        with gzip.open(directory/ledger_name, 'rt') as stream:
            predictions = [json.loads(line) for line in stream]
        if len(predictions) != len(rows[role]):
            raise FeatureContractError('Prediction ledger count differs')
        for record, prediction in zip(rows[role], predictions):
            for key in ('source_record','native_flow_id','official_flow_id','capture_id',
                        'annotation_record','original_official_label'):
                if record[key] != prediction[key]:
                    raise FeatureContractError('Prediction ledger evidence/label differs')
            if (prediction['partition'] != role or prediction['model_version'] != release['version']
                    or prediction['score_is_calibrated'] is not False):
                raise FeatureContractError('Prediction ledger model/score semantics differ')
        report = evaluate_predictions(
            np.array([LABELS[r['original_official_label']] for r in predictions]),
            np.array([r['prediction_value'] for r in predictions]),
            np.array([r['uncalibrated_attack_score'] for r in predictions]),
            vectors[role], vectors['training'],
            validation_feature_rows=vectors['validation'] if role == 'test' else None)
        if encode(report) != encode(read_json(directory/metrics_name)):
            raise FeatureContractError('Saved evaluation cannot be reproduced from the prediction ledger')
        if report['full']['count'] != manifest['partitions'][role]['count']:
            raise FeatureContractError('Saved evaluation partition count differs')
        checks[role] = dict(count=report['full']['count'], metrics_byte_identical=True)
    return dict(model_version=release['version'], model_reloaded=True,
                artifact_hashes_verified=True, metric_replay=checks,
                new_model_fits=0, new_final_test_predictions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=OUTPUT)
    args = parser.parse_args()
    import json
    print(json.dumps(verify_release(output=args.output), indent=2))


if __name__ == '__main__':
    main()
