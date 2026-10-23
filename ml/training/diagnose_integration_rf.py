"""Read-only native RF diagnosis from saved predictions; never fit or predict.

Reuses selected partitions and full-source comparison certificates. It does not
reparse millions of frozen records, reconstruct packets, or expose a new final
test assessment. Publisher detailed labels and network fields are context only.
"""

import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path

import numpy as np

from ml.inference.integration import IntegrationInferenceEngine
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.training.integration_metrics import feature_keys
from ml.training.train_integration_rf import (
    ROOT, OUTPUT, PARTITIONS, ROLES, LABELS, check_pin, read_json, validate_row,
)
from ml.training.verify_integration_rf import verify_release

VERSION = 'peelsight-native-rf-diagnosis-v1'
QUANTILES = (0, .25, .5, .75, .9, .95, .99, 1)


def read_rows(path):
    with gzip.open(path, 'rt') as stream:
        return [json.loads(line) for line in stream]


def distribution(values):
    values = np.asarray(values, dtype=np.float64)
    finite = values[np.isfinite(values)]
    return dict(count=len(values), nonfinite_count=int((~np.isfinite(values)).sum()),
        negative_count=int((finite < 0).sum()), zero_count=int((finite == 0).sum()),
        minimum=float(finite.min()) if len(finite) else None,
        maximum=float(finite.max()) if len(finite) else None,
        mean=float(finite.mean()) if len(finite) else None,
        quantiles={str(q):float(np.quantile(finite,q)) if len(finite) else None for q in QUANTILES})


def historical_psi(reference, current):
    """Exact ten-joint-equal-width variant in adaptive_retraining.py:227.

    Zero proportions become 0.0001 without renormalization. No threshold from
    historical drift experiments is applied. Joint extrema/outliers can mask
    shifts, so inspect the actual quantiles and conditional populations too.
    """
    reference, current = np.asarray(reference), np.asarray(current)
    if not len(reference) or not len(current):
        return None
    low, high = min(reference.min(),current.min()), max(reference.max(),current.max())
    if low == high:
        return 0.0
    edges = np.linspace(low,high,11)
    a = np.histogram(reference,bins=edges)[0]/len(reference)
    b = np.histogram(current,bins=edges)[0]/len(current)
    a, b = np.where(a==0,.0001,a), np.where(b==0,.0001,b)
    return float(np.sum((b-a)*np.log(b/a)))


def behavior(rows):
    """Publisher values and observed network context, never new attack labels."""
    result = {}
    for label in ('all', 'Benign', 'Malicious'):
        group = rows if label == 'all' else [r for r in rows if r['original_official_label']==label]
        result[label] = dict(count=len(group),
            publisher_detailed_labels=dict(Counter(r['original_official_det_label'] for r in group)),
            ip_protocol_counts=dict(Counter(str(r['network_context']['protocol']) for r in group)),
            destination_ports=port_counts(group,'destination'),
            source_ports=port_counts(group,'source'),
            unique_exact_vectors=len(set(feature_keys([r['feature_values'] for r in group]))),
            feature_distributions={name:distribution([r['feature_values'][i] for r in group])
                                   for i,name in enumerate(native.FEATURES)})
    return result


def port_counts(rows, endpoint):
    counts = Counter(str(r['network_context'][endpoint]['port']) for r in rows)
    top = sorted(counts.items(), key=lambda item:(-item[1], int(item[0])))[:20]
    return dict(unique_ports=len(counts), top_20_counts=dict(top),
                other_rows=sum(counts.values())-sum(count for _,count in top))


def join_predictions(rows, predictions):
    """Require a bijection and original identity/label provenance, not position."""
    indexed = {}
    for row in rows:
        key = row['source_record']['record_id']
        if key in indexed:
            raise ValueError('Duplicate partition identity')
        indexed[key] = row
    joined, seen = [], set()
    for prediction in predictions:
        key = prediction['source_record']['record_id']
        if key not in indexed or key in seen:
            raise ValueError('Unmatched or duplicate saved prediction')
        row = indexed[key]
        for field in ('source_record','native_flow_id','official_flow_id','capture_id',
                      'annotation_record','original_official_label'):
            if row[field] != prediction[field]:
                raise ValueError('Saved prediction identity/label/provenance differs')
        if (prediction['partition'] != row['partition'] or prediction['score_is_calibrated'] is not False
                or type(prediction['prediction_value']) is not int or prediction['prediction_value'] not in (0,1)
                or not np.isfinite(prediction['uncalibrated_attack_score'])
                or not 0 <= prediction['uncalibrated_attack_score'] <= 1):
            raise ValueError('Invalid saved prediction/score')
        seen.add(key)
        actual, predicted = LABELS[row['original_official_label']], prediction['prediction_value']
        outcome = ('TP' if predicted else 'FN') if actual else ('FP' if predicted else 'TN')
        joined.append((row,prediction,outcome))
    if seen != indexed.keys():
        raise ValueError('Saved prediction ledger does not cover the partition')
    return joined


def feature_region(row):
    values = row['feature_values']
    if values[0]>0 and values[2]>0 and values[5]+values[6]>0:
        return 'positive_duration_bidirectional_payload'
    if values[2]==0 and values[1]>1:
        return 'forward_only_multipacket'
    return 'other'


def analyze_saved(rows, predictions, training_rows):
    joined = join_predictions(rows,predictions)
    training_keys = set(feature_keys([r['feature_values'] for r in training_rows]))
    keys = feature_keys([r['feature_values'] for r,_,_ in joined])
    groups = {name:defaultdict(Counter) for name in (
        'publisher_detail','ip_protocol','destination_port','feature_region','train_seen')}
    scores, outcomes, representatives = Counter(), Counter(), {}
    detail_vectors, vector_labels = defaultdict(set), defaultdict(Counter)
    by_outcome = {}
    for (row,prediction,outcome),key in zip(joined,keys):
        outcomes[outcome]+=1
        score = str(prediction['uncalibrated_attack_score'])
        scores[score+'|'+outcome]+=1
        values = dict(publisher_detail=row['original_official_det_label'],
            ip_protocol=str(row['network_context']['protocol']),
            destination_port=str(row['network_context']['destination']['port']),
            feature_region=feature_region(row),train_seen=str(key in training_keys))
        for name,value in values.items():
            groups[name][value][outcome]+=1
        detail_vectors[values['publisher_detail']].add(key)
        vector_labels[key][row['original_official_label']]+=1
        representative_key = outcome+'|'+values['publisher_detail']+'|'+values['feature_region']
        if representative_key not in representatives:
            representatives[representative_key] = dict(outcome=outcome,
                original_official_label=row['original_official_label'],
                original_official_det_label=row['original_official_det_label'],
                source_record=row['source_record'],native_flow_id=row['native_flow_id'],
                official_flow_id=row['official_flow_id'],capture_id=row['capture_id'],
                annotation_record=row['annotation_record'],packet_ranges=row['packet_ranges'],
                network_context=row['network_context'],feature_values=row['feature_values'],
                start_epoch_ns=row['start_epoch_ns'],end_epoch_ns=row['end_epoch_ns'],
                uncalibrated_attack_score=prediction['uncalibrated_attack_score'])
    for outcome in sorted(outcomes):
        sample = [r for r,_,o in joined if o==outcome]
        by_outcome[outcome] = behavior(sample)['all']
    mixed = []
    for key,labels in vector_labels.items():
        if len(labels)>1:
            mixed.append(dict(feature_values=json.loads(key),original_label_counts=dict(labels),
                              seen_in_training=key in training_keys))
    return dict(outcomes=dict(outcomes),groups={name:{k:dict(v) for k,v in table.items()} for name,table in groups.items()},
        score_outcome_counts=dict(scores),by_outcome=by_outcome,
        publisher_detail_unique_vectors={k:len(v) for k,v in detail_vectors.items()},
        mixed_label_vectors=mixed,representatives=representatives)


def diagnose(root=ROOT):
    root = Path(root)
    replay = verify_release(root)
    directory = root/PARTITIONS
    manifest = read_json(directory/'manifest.json')
    plan = read_json(root/'documentation/integration_model/train_validation_test_strategy.json')
    rows = {role:read_rows(directory/(role+'.jsonl.gz')) for role in ROLES}
    for role in ROLES:
        for row in rows[role]:
            validate_row(row,role,manifest['sources'][role])
    profiles = {role:behavior(records) for role,records in rows.items()}
    shifts = {}
    for role in ('validation','test'):
        shifts[role] = {}
        for label in ('all','Benign','Malicious'):
            left = rows['training'] if label=='all' else [r for r in rows['training'] if r['original_official_label']==label]
            right = rows[role] if label=='all' else [r for r in rows[role] if r['original_official_label']==label]
            shifts[role][label] = sorted((dict(feature=name,psi=historical_psi(
                [r['feature_values'][i] for r in left],[r['feature_values'][i] for r in right]))
                for i,name in enumerate(native.FEATURES)), key=lambda item: -item['psi'])
    engine = IntegrationInferenceEngine(root/OUTPUT)
    model = engine.model
    importance = [dict(feature=name,mean_decrease_impurity=float(value))
                  for name,value in zip(native.FEATURES,model.feature_importances_)]
    importance.sort(key=lambda item:-item['mean_decrease_impurity'])
    malicious_vectors = Counter(feature_keys([r['feature_values'] for r in rows['training'] if r['original_official_label']=='Malicious']))
    regions = {role:{label:dict(Counter(feature_region(r) for r in records if r['original_official_label']==label))
                    for label in LABELS} for role,records in rows.items()}
    source_summaries, extraction = {}, {}
    for role in ROLES:
        source = manifest['sources'][role]
        subset_path = root/source['manifest_file']['path']
        check_pin(subset_path,source['manifest_file'])
        frozen = read_json(subset_path)
        extraction_path = root/'data/external/iot23'/source['scenario_id']/'validation/native-integration-flows-v1/manifest.json'
        check_pin(extraction_path,frozen['source_artifacts']['validation/native-integration-flows-v1/manifest.json'])
        extraction[role] = read_json(extraction_path)
        source_summaries[role] = dict(manifest_id=frozen['manifest_id'],
            original_label_counts=frozen['original_label_counts'],
            original_det_label_counts=frozen['original_det_label_counts'],
            extraction_contract=frozen['extraction_contract'])
    for audit in plan['pairwise_source_evidence']:
        check_pin(root/audit['evidence']['path'],audit['evidence'])
    return dict(schema_version='nids-native-rf-diagnostic-report-v1',version=VERSION,
        model_version=engine.contract['artifact_version'],model_sha256=engine.contract['model_sha256'],
        source_artifact_replay=replay,partition_manifest_id=manifest['manifest_id'],
        method='Read-only saved predictions, selected features, native manifests and cached complete-source overlap evidence; no fits/predictions/extraction/linkage/ranking',
        profiles=profiles,historical_equal_width_psi=shifts,
        psi_method=dict(source='ml/training/adaptive_retraining.py:227',source_sha256=file_sha256(root/'ml/training/adaptive_retraining.py'),
            bins=10,range='joint min/max',zero_replacement=.0001,threshold_applied=False,
            limitations='Coarse bins and outliers can hide bulk shift; values describe observed selected populations, not causal attribution'),
        model_structure=dict(feature_importances=importance,importance_basis='training impurity decrease; not causal or held-out importance',
            tree_depth_counts={str(k):v for k,v in Counter(t.tree_.max_depth for t in model.estimators_).items()},
            training_malicious_vectors=[dict(feature_values=json.loads(key),count=count) for key,count in malicious_vectors.most_common()]),
        validation_saved_behavior=analyze_saved(rows['validation'],read_rows(root/OUTPUT/'validation_predictions.jsonl.gz'),rows['training']),
        final_test_saved_behavior=analyze_saved(rows['test'],read_rows(root/OUTPUT/'test_predictions.jsonl.gz'),rows['training']),
        conditional_feature_regions=regions,full_source_summaries=source_summaries,
        native_extraction_manifests=extraction,cached_full_source_overlap=plan['pairwise_source_evidence'],
        selected_collision_audit=manifest['collision_audit'],
        training_selection=dict(approved=manifest['selection']['training'],full_source_counts=source_summaries['training']['original_label_counts'],
            retained_benign_fraction=1.0,retained_malicious_fraction=83458/6355282,
            population_histograms_recomputed=False,
            limitation='No cached complete eligible feature histogram. Unchanged holdout-pattern coverage does not establish full representativeness or isolate frequency/rare-pattern effects.'),
        source_pins={str(path.relative_to(root)):dict(sha256=file_sha256(path),bytes=path.stat().st_size)
            for path in [root/OUTPUT/'manifest.json',root/OUTPUT/'contract.json',directory/'manifest.json',directory/'verification.json']})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True,help='New diagnostic JSON path; refuses overwrite')
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    result = diagnose()
    with args.output.open('x') as stream:
        json.dump(result,stream,indent=2,sort_keys=True,allow_nan=False)
        stream.write('\n')
    print(json.dumps(dict(output=str(args.output),new_fits=0,new_predictions=0,
        outcomes=result['final_test_saved_behavior']['outcomes']),indent=2))


if __name__=='__main__':
    main()
