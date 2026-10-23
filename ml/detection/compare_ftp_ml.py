"""Read-only exploratory ML/rule comparison for a completed localhost capture run."""

import argparse
from datetime import datetime, timezone
from importlib.metadata import version
import json
from pathlib import Path
import subprocess
import sys

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preprocessing'))
import convert_features_checked as adapter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture-run', type=Path, required=True)
    args = parser.parse_args()
    if version('cicflowmeter') != '0.5.0':
        parser.error('Review the adapter before using another extractor version')
    run = json.loads((args.capture_run / 'summary.json').read_text())
    if not run['results'] or not all(r['passed'] for r in run['results']):
        parser.error('All capture controls must pass before comparison')
    model_path = Path('ml/training/random_forest_model.pkl')
    model_hash = adapter.sha256(model_path)
    model = joblib.load(model_path)
    required = adapter.validate_model(model)
    checked = adapter.check_training_duplicate(Path('ml/data/processed/network_traffic.csv'), required)
    output = Path('ml/results/ftp_ml_comparison') / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    results = []
    for control in run['results']:
        name = control['scenario']
        pcap = args.capture_run / name / 'capture.pcap'
        if adapter.sha256(pcap) != control['pcap_sha256']:
            raise ValueError(f'Capture hash changed: {name}')
        directory = output / name
        directory.mkdir()
        raw_path = directory / 'cic_flows.csv'
        with (directory / 'extractor.log').open('w') as log:
            # Installed 0.5.0 CLI passes positional arguments incorrectly.
            # Use its API, as pcap_to_cic.py does; stop wall-clock GC for offline replay.
            script = """import sys
from cicflowmeter.sniffer import create_sniffer
sniffer, session = create_sniffer(input_file=sys.argv[1], input_interface=None,
                                  output_mode='csv', output=sys.argv[2])
session._gc_stop.set()
session._gc_thread.join()
sniffer.start()
sniffer.join()
session.flush_flows()
"""
            subprocess.run([sys.executable, '-c', script, str(pcap), str(raw_path)],
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=60)
        raw = pd.read_csv(raw_path)
        features, metadata, rejected = adapter.convert(raw, required)
        features.to_csv(directory / 'features.csv', index=False)
        rejected.to_csv(directory / 'rejected_rows.csv', index=False)
        if features.empty:
            raise ValueError(f'No valid features: {name}')
        predictions = model.predict(features)
        metadata['prediction'] = predictions
        metadata.to_csv(directory / 'predictions.csv', index=False)
        result = dict(scenario=name, sessions=control['observed_sessions'],
                      flows=len(raw), rejected=len(rejected),
                      ml_benign=int((predictions == 0).sum()),
                      ml_attack=int((predictions == 1).sum()),
                      rule_alerts=control['actual_alerts'], pcap_sha256=control['pcap_sha256'])
        results.append(result)
        print(result, flush=True)
    if adapter.sha256(model_path) != model_hash:
        raise RuntimeError('Model file changed during comparison')
    report = dict(capture_run=str(args.capture_run.resolve()), model_sha256=model_hash,
                  extractor_version=version('cicflowmeter'), training_rows_checked=checked,
                  results=results, limitations=adapter.NOTES + [
                      'Flow predictions and endpoint-window rule alerts have different units.',
                      'Lab scenarios are not ground-truth malicious flow labels; no accuracy metric is computed.',
                      'No model training or model writes were performed.'])
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Saved:', output)


if __name__ == '__main__':
    main()
