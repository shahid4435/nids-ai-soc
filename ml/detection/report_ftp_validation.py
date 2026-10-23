"""Combine saved ML comparisons with replayed session and attempt rules.

Run from the project root with --comparisons DIR [DIR ...]. No training.
"""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import ftp_attempt_rule as attempt
import ftp_login_rule as session_rule
from inspect_ftp_pcap import read_capture, inspect_records


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--comparisons', nargs='+', type=Path, required=True)
    args = parser.parse_args()
    output = Path('ml/results/ftp_combined_report') / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    rows, provenance, limitations = [], [], set()
    model_hashes, seen = set(), set()
    for comparison in args.comparisons:
        source = comparison / 'summary.json'
        saved = json.loads(source.read_text())
        model_hashes.add(saved['model_sha256'])
        if len(model_hashes) != 1:
            raise ValueError('Comparisons use different model hashes')
        limitations.update(saved['limitations'])
        provenance.append(dict(path=str(source.resolve()), sha256=digest(source)))
        capture_run = Path(saved['capture_run'])
        for ml in saved['results']:
            name = ml['scenario']
            pcap = capture_run / name / 'capture.pcap'
            if digest(pcap) != ml['pcap_sha256']:
                raise ValueError(f'Capture changed: {pcap}')
            if ml['pcap_sha256'] in seen:
                raise ValueError('Duplicate capture input')
            seen.add(ml['pcap_sha256'])
            predictions = comparison / name / 'predictions.csv'
            with predictions.open() as handle:
                predicted = list(csv.DictReader(handle))
            counts = Counter(int(r['prediction']) for r in predicted)
            if (set(counts) - {0, 1} or counts[0] != ml['ml_benign']
                    or counts[1] != ml['ml_attack']
                    or len(predicted) + ml['rejected'] != ml['flows']):
                raise ValueError(f'Prediction evidence does not match summary: {name}')
            tag = f'{len(rows) + 1:02d}_{name}'
            directory = output / tag
            directory.mkdir()
            records = list(read_capture(pcap, Counter()))
            sessions = inspect_records(records)
            session_path = directory / 'sessions.csv'
            with session_path.open('w', newline='') as handle:
                writer = csv.DictWriter(handle, fieldnames=list(sessions[0]) if sessions else ['session'])
                writer.writeheader()
                writer.writerows(sessions)
            _, session_alerts = session_rule.evaluate(session_rule.load_sessions(session_path))
            if len(sessions) != ml['sessions'] or len(session_alerts) != ml['rule_alerts']:
                raise ValueError(f'Session baseline no longer matches: {name}')
            events, excluded, _ = attempt.extract(records)
            event_alerts = attempt.evaluate(events)
            outcomes = Counter(e['outcome'] for e in events)
            for filename, data in [('events.json', events), ('event_alerts.json', event_alerts),
                                   ('session_alerts.json', session_alerts), ('excluded_sessions.json', excluded)]:
                (directory / filename).write_text(json.dumps(data, indent=2) + '\n')
            row = dict(scenario=name, sessions=len(sessions), flows=ml['flows'],
                       rejected_flows=ml['rejected'], ml_benign=counts[0], ml_attack=counts[1],
                       paired_failures=outcomes['failure'], paired_successes=outcomes['success'],
                       excluded_sessions=len(excluded), session_alerts=len(session_alerts),
                       event_alerts=len(event_alerts), evidence_directory=tag,
                       pcap=str(pcap.resolve()), pcap_sha256=ml['pcap_sha256'],
                       predictions=str(predictions.resolve()), predictions_sha256=digest(predictions))
            rows.append(row)
    with (output / 'comparison.csv').open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    limitations.update([
        'Success does not reset the event failure window; one alert per endpoint pair per capture.',
        'Event pairing conservatively excludes ambiguous/incomplete sessions; timestamps are captured line-completion times.',
        'Slow-control tcpdump log reports 110 captured versus 126 received, with zero kernel drops; cause unresolved.',
        'Rule alerts require review and do not establish malicious intent. These controls do not measure field accuracy.',
    ])
    report = dict(results=rows, model_sha256=next(iter(model_hashes)), sources=provenance,
                  session_rule_sha256=digest(Path(session_rule.__file__)),
                  event_rule_sha256=digest(Path(attempt.__file__)), limitations=sorted(limitations))
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    lines = ['# Controlled FTP validation', '',
             'Frozen ML predictions and two separate offline rules. No retraining.', '',
             '| Scenario | Flows | ML benign / attack | Paired failures / successes | Session alerts | Event alerts |',
             '| --- | ---: | ---: | ---: | ---: | ---: |']
    for r in rows:
        lines.append(f"| [{r['scenario']}]({r['evidence_directory']}/events.json) | {r['flows']} | "
                     f"{r['ml_benign']} / {r['ml_attack']} | {r['paired_failures']} / {r['paired_successes']} | "
                     f"{r['session_alerts']} | {r['event_alerts']} |")
    lines += ['', 'Flow predictions and rule alerts count different things; do not add them into an accuracy score.',
              f"Rejected flows: {sum(r['rejected_flows'] for r in rows)}. Excluded event sessions: {sum(r['excluded_sessions'] for r in rows)}.",
              '', '## Evidence', '',
              'Each scenario directory contains paired events and both alert lists. '
              '[CSV](comparison.csv) and [JSON](summary.json) include source paths and hashes.',
              '', '## Limitations', '']
    lines += ['- ' + limit for limit in sorted(limitations)]
    (output / 'report.md').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines[:7 + len(rows)]))
    print('Saved:', output)


if __name__ == '__main__':
    main()
