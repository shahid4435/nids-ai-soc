"""Offline 5-failure window experiment: saved captures and synthetic events.

Synthetic benign/attack intent is an assumption, not inferred ground truth.
No network traffic, ML, or changes to the default detection policy.
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import ftp_attempt_rule as rule
from inspect_ftp_pcap import read_capture
from validate_ftp_attempts import EXPECTED


WINDOWS = (60, 120, 300)


def synthetic_cases():
    def events(failures, successes=()):
        observations = sorted([(t, 'failure') for t in failures]
                              + [(t, 'success') for t in successes])
        return [dict(event_id=f'synthetic:{i}', session=i, client_ip='192.0.2.1',
                     server_ip='192.0.2.2', server_port=21, reply_timestamp=1767225600 + t,
                     reply_time_utc=rule.utc(1767225600 + t), outcome=outcome)
                for i, (t, outcome) in enumerate(observations, 1)]

    return [
        ('slow_burst_80s', 'assumed_attack', events([0, 20, 40, 60, 80]), (0, 1, 1)),
        ('slow_burst_240s', 'assumed_attack', events([0, 60, 120, 180, 240]), (0, 0, 1)),
        ('slow_burst_360s', 'assumed_attack', events([0, 90, 180, 270, 360]), (0, 0, 0)),
        ('two_mistakes_then_recovery', 'assumed_benign', events([0, 40], [50]), (0, 0, 0)),
        ('five_slow_mistakes_then_recovery', 'assumed_benign',
         events([0, 20, 40, 60, 80], [90]), (0, 1, 1)),
        ('repeated_recovery_over_240s', 'assumed_benign',
         events([0, 60, 120, 180, 240], [10, 70, 130, 190, 250]), (0, 0, 1)),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--captures', type=Path, nargs='+', required=True)
    parser.add_argument('--output', type=Path, default=Path('ml/results/ftp_window_comparison'))
    args = parser.parse_args()
    cases, seen = [], set()
    for root in args.captures:
        for entry in json.loads((root / 'summary.json').read_text())['results']:
            name = entry['scenario']
            if name not in EXPECTED or name in seen:
                parser.error(f'Unknown or duplicate scenario: {name}')
            seen.add(name)
            pcap = root / name / 'capture.pcap'
            digest = hashlib.sha256(pcap.read_bytes()).hexdigest()
            if digest != entry['pcap_sha256']:
                parser.error(f'Capture hash mismatch: {pcap}')
            extracted, excluded, count = rule.extract(read_capture(pcap, Counter()))
            expected_sessions, failures, successes, _, baseline = EXPECTED[name]
            if (excluded or count != expected_sessions or
                    [e['outcome'] for e in extracted] != ['failure'] * failures + ['success'] * successes):
                parser.error(f'Capture extraction did not match intended control: {name}')
            expected = (0, 1, 1) if name == 'slow_failures' else (baseline,) * 3
            cases.append((name, 'saved_capture', extracted, expected,
                          dict(pcap=str(pcap.resolve()), sha256=digest)))
    if seen != set(EXPECTED):
        parser.error(f'Missing capture controls: {sorted(set(EXPECTED) - seen)}')
    cases += [(name, kind, events, expected, {})
              for name, kind, events, expected in synthetic_cases()]

    output = args.output / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    results = []
    table = ['| Scenario | Evidence | 60s | 120s | 300s |',
             '| --- | --- | ---: | ---: | ---: |']
    for name, kind, events, expected, source in cases:
        alerts = {str(window): rule.evaluate(events, window_seconds=window) for window in WINDOWS}
        counts = tuple(len(alerts[str(window)]) for window in WINDOWS)
        result = dict(scenario=name, evidence=kind, source=source, expected=expected,
                      alert_counts=counts, passed=counts == expected, alerts=alerts)
        results.append(result)
        (output / (name + '_events.json')).write_text(json.dumps(events, indent=2) + '\n')
        table.append(f'| {name} | {kind} | ' + ' | '.join(map(str, counts)) + ' |')
        print(f"{'PASS' if result['passed'] else 'FAIL'} {name}: {counts}")
    report = dict(windows_seconds=WINDOWS, failure_threshold=5,
                  passed=sum(r['passed'] for r in results), total=len(results), results=results,
                  source_sha256={path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                 for path in (Path(__file__), Path(rule.__file__))},
                  policy_decision='Keep default 5-in-60; longer windows remain experimental.',
                  limitations=['Synthetic intent labels are assumptions; no field false-positive rate.',
                               'Lab captures do not measure real-world precision or recall.',
                               'Success does not reset failures; shared client IPs may pool users.',
                               'One alert per endpoint pair per run; not a streaming detector.'])
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    notes = ['# FTP window experiment', '', *table, '',
             'Counts are review alerts, not correct attack classifications.', '',
             '120 seconds catches the saved slow control and synthetic 80-second burst,',
             'but also five assumed benign mistakes before recovery. 300 seconds adds',
             'coverage of 240-second failures and alerts on repeated benign recovery.',
             'All three windows miss the synthetic 360-second pattern.', '',
             'Keep the default 5-in-60 rule. Longer windows are experimental pending',
             'representative labelled benign traffic and an acceptable alert budget.',
             'No field false-positive rate can be estimated from these controls.']
    (output / 'report.md').write_text('\n'.join(notes) + '\n')
    print('Saved:', output)
    if report['passed'] != report['total']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
