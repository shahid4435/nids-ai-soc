"""Replay seven saved localhost controls against session and attempt rules.

No traffic is sent and no model is loaded. Inputs must be capture-run directories
produced by capture_localhost_ftp.py, including their original hash manifests.
"""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import ftp_attempt_rule as attempts
import ftp_login_rule as sessions
from inspect_ftp_pcap import inspect_records, read_capture


# sessions, failures, successes, session alerts, attempt alerts
EXPECTED = {
    'successful_logins': (10, 0, 10, 0, 0),
    'few_login_mistakes': (3, 3, 0, 0, 0),
    'rapid_failure_burst': (10, 10, 0, 1, 1),
    'slow_failures': (5, 5, 0, 0, 0),
    'multiple_failures_one_connection': (1, 10, 0, 0, 1),
    'two_failures_then_success': (1, 2, 1, 0, 0),
    'five_failures_then_success': (1, 5, 1, 0, 1),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--captures', type=Path, nargs='+', required=True)
    parser.add_argument('--output', type=Path, default=Path('ml/results/ftp_attempt_validation'))
    args = parser.parse_args()
    sources = {}
    for root in args.captures:
        manifest = json.loads((root / 'summary.json').read_text())
        for entry in manifest['results']:
            name = entry['scenario']
            if name not in EXPECTED:
                parser.error(f'Unknown control: {name}')
            if name in sources:
                parser.error(f'Duplicate control: {name}')
            pcap = root / name / 'capture.pcap'
            digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
            if digest != entry['pcap_sha256']:
                parser.error(f'Capture hash mismatch: {pcap}')
            sources[name] = (pcap, digest)
    if set(sources) != set(EXPECTED):
        parser.error(f'Missing controls: {sorted(set(EXPECTED) - set(sources))}')

    output = args.output / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    results = []
    for name, expected in EXPECTED.items():
        pcap, digest = sources[name]
        records = list(read_capture(pcap, Counter()))
        events, excluded, count = attempts.extract(records)
        event_alerts = attempts.evaluate(events)
        rows = inspect_records(records)
        directory = output / name
        directory.mkdir()
        csv_path = directory / 'sessions.csv'
        with csv_path.open('w', newline='') as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else ['session'])
            writer.writeheader()
            writer.writerows(rows)
        _, session_alerts = sessions.evaluate(sessions.load_sessions(csv_path))
        outcomes = Counter(e['outcome'] for e in events)
        actual = (count, outcomes['failure'], outcomes['success'],
                  len(session_alerts), len(event_alerts))
        sequence = ['failure'] * expected[1] + ['success'] * expected[2]
        passed = (actual == expected and not excluded and len(rows) == count
                  and [e['outcome'] for e in events] == sequence
                  and all(row[field] == 0 for row in rows for field in (
                      'capture_gaps', 'ambiguous_directions_excluded', 'opening_syn_missing')))
        result = dict(scenario=name, passed=passed, pcap=str(pcap.resolve()),
                      pcap_sha256=digest, sessions=count, outcomes=dict(outcomes),
                      session_alerts=len(session_alerts), attempt_alerts=len(event_alerts),
                      excluded_sessions=excluded, expected=list(expected), actual=list(actual))
        results.append(result)
        for filename, value in [('events.json', events), ('attempt_alerts.json', event_alerts),
                                ('session_alerts.json', session_alerts)]:
            (directory / filename).write_text(json.dumps(value, indent=2) + '\n')
        print(f"{'PASS' if passed else 'FAIL'} {name}: {actual}")
    report = dict(results=results, passed=sum(r['passed'] for r in results), total=len(results),
                  source_sha256={Path(module.__file__).name:
                                 hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
                                 for module in (attempts, sessions)},
                  limitations=['Controlled loopback evidence, not field precision or recall.',
                               'Five failures can also be benign mistakes; alerts require review.',
                               'Slow failures remain outside the unchanged 60-second policy.',
                               'Passing application checks does not prove packet-complete capture.'])
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Saved:', output)
    if report['passed'] != report['total']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
