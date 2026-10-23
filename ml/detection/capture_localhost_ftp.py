"""Capture bounded FTP controls on 127.0.0.1:21 and validate the offline rule.

Run with the project venv. tcpdump must have capture permission. No ML imports.
PCAPs contain only disposable lab credentials; the server offers no file writes.
"""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from ftplib import FTP, error_perm
import hashlib
import importlib.metadata
import json
import logging
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import tempfile
import threading
import time

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.log import config_logging
from pyftpdlib.servers import FTPServer

import ftp_login_rule as rule
import ftp_attempt_rule as attempt_rule
from inspect_ftp_pcap import inspect_records, read_capture


def capture(tcpdump, interface, destination, action):
    log = destination.with_suffix('.tcpdump.log')
    with log.open('w') as stderr:
        process = subprocess.Popen(
            [tcpdump, '--immediate-mode', '-i', interface, '-n', '-U', '-s', '0', '-w', str(destination),
             'tcp and host 127.0.0.1 and port 21'],
            stdout=subprocess.DEVNULL, stderr=stderr,
        )
        try:
            deadline = time.monotonic() + 5
            while 'listening on' not in log.read_text():
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f'tcpdump not ready; see {log}: {log.read_text()}')
                time.sleep(0.05)
            action()
            # -U flushes output; immediate mode also avoids kernel capture buffering.
            time.sleep(1)
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.returncode != 0:
            raise RuntimeError(f'tcpdump exited {process.returncode}; see {log}')


def login(success, attempts=1):
    # None means failures followed by one successful login in this connection.
    outcomes = [False] * (attempts - 1) + [True] if success is None else [success] * attempts
    with FTP() as client:
        client.connect('127.0.0.1', 21, timeout=5)
        for success in outcomes:
            try:
                client.login('lab_user', 'lab_only_password' if success else 'lab_wrong_password')
            except error_perm as exc:
                if success or not str(exc).startswith('530'):
                    raise
            else:
                if not success:
                    raise RuntimeError('Wrong password unexpectedly accepted')
        client.quit()


def serve_until_stopped(server, stop, errors):
    """Keep polling and descriptor cleanup in the same thread."""
    try:
        while not stop.is_set():
            server.serve_forever(timeout=0.05, blocking=False, handle_exit=False)
    except Exception as exc:
        errors.append(exc)
    finally:
        server.close_all()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('ml/results/localhost_ftp'))
    parser.add_argument('--extended', action='store_true',
                        help='Also capture slow failures and ten failures in one connection (~85 seconds)')
    parser.add_argument('--recovery-only', action='store_true',
                        help='Capture two failures then success, and five failures then success')
    args = parser.parse_args()
    if args.extended and args.recovery_only:
        parser.error('Choose --extended or --recovery-only')
    tcpdump = shutil.which('tcpdump')
    if not tcpdump:
        parser.error('tcpdump is missing')
    interface = 'lo0' if platform.system() == 'Darwin' else 'lo'
    output = args.output.resolve() / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    # Configure a handler too, so the I/O loop cannot reset the level to INFO.
    config_logging(level=logging.WARNING)
    results = []
    with tempfile.TemporaryDirectory(prefix='nids-ftp-') as home:
        authorizer = DummyAuthorizer()
        authorizer.add_user('lab_user', 'lab_only_password', home, perm='elr')

        class LabHandler(FTPHandler):
            auth_failed_timeout = 0.1
            # Lab only: allow the ten-attempt single-connection control.
            max_login_attempts = 20

        LabHandler.authorizer = authorizer
        # Bind before starting any clients: never connect to an existing service.
        server = FTPServer(('127.0.0.1', 21), LabHandler)
        stop = threading.Event()
        server_errors = []
        worker = threading.Thread(target=serve_until_stopped,
                                  args=(server, stop, server_errors), daemon=True)
        worker.start()
        try:
            scenarios = [
                ('successful_logins', 10, True, 0, 1, 0.1),
                ('few_login_mistakes', 3, False, 0, 1, 0.1),
                ('rapid_failure_burst', 10, False, 1, 1, 0.1),
            ]
            if args.extended:
                scenarios += [
                    ('slow_failures', 5, False, 0, 1, 18),
                    ('multiple_failures_one_connection', 1, False, 0, 10, 0.1),
                ]
            if args.recovery_only:
                scenarios = [
                    ('two_failures_then_success', 1, None, 0, 3, 0.1),
                    ('five_failures_then_success', 1, None, 0, 6, 0.1),
                ]
            for name, count, success, expected_alerts, attempts, interval in scenarios:
                print(f'Capturing {name}...', flush=True)
                directory = output / name
                directory.mkdir()
                pcap = directory / 'capture.pcap'

                def traffic():
                    for number in range(count):
                        login(success, attempts)
                        if number + 1 < count:
                            time.sleep(interval)

                capture(tcpdump, interface, pcap, traffic)
                stats = Counter()
                rows = inspect_records(read_capture(pcap, stats))
                sessions = directory / 'sessions.csv'
                with sessions.open('w', newline='') as handle:
                    writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else ['session'])
                    writer.writeheader()
                    writer.writerows(rows)
                pairs, alerts = rule.evaluate(rule.load_sessions(sessions))
                totals = {field: sum(r[field] for r in rows) for field in (
                    'USER_commands', *rule.COUNT_FIELDS)}
                expected_successes = count if success is None else count * attempts if success else 0
                expected_failures = count * attempts - expected_successes
                events, excluded, event_sessions = attempt_rule.extract(read_capture(pcap, Counter()))
                event_alerts = attempt_rule.evaluate(events)
                expected_event_alerts = int(name in (
                    'rapid_failure_burst', 'multiple_failures_one_connection',
                    'five_failures_then_success'))
                expected_sequence = (['failure'] * (attempts - 1) + ['success']
                                     if success is None else
                                     ['success' if success else 'failure'] * attempts) * count
                event_passed = (
                    not excluded and event_sessions == count
                    and [e['outcome'] for e in events] == expected_sequence
                    and len(event_alerts) == expected_event_alerts
                )
                passed = (
                    len(rows) == count and len(alerts) == expected_alerts
                    and totals['USER_commands'] == totals['PASS_commands'] == count * attempts
                    and totals['reply_230_logged_in'] == expected_successes
                    and totals['reply_530_not_logged_in'] == expected_failures
                    and event_passed
                    and all(totals[f] == 0 for f in (
                        'capture_gaps', 'ambiguous_directions_excluded', 'opening_syn_missing'))
                )
                result = dict(scenario=name, intended_sessions=count, expected_alerts=expected_alerts,
                              attempts_per_session=attempts, interval_seconds=interval,
                              actual_alerts=len(alerts), observed_sessions=len(rows), totals=totals,
                              expected_event_alerts=expected_event_alerts,
                              event_alert_count=len(event_alerts), event_checks_passed=event_passed,
                              excluded_event_sessions=excluded,
                              passed=passed, packets=dict(stats), pairs=pairs,
                              pcap_sha256=hashlib.sha256(pcap.read_bytes()).hexdigest())
                (directory / 'alerts.json').write_text(json.dumps(alerts, indent=2) + '\n')
                (directory / 'events.json').write_text(json.dumps(events, indent=2) + '\n')
                (directory / 'event_alerts.json').write_text(json.dumps(event_alerts, indent=2) + '\n')
                (directory / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
                results.append(result)
                print(f"{'PASS' if passed else 'FAIL'} {name}: sessions={len(rows)}, "
                      f"session_alerts={len(alerts)}, event_alerts={len(event_alerts)}", flush=True)
        finally:
            stop.set()
            worker.join(timeout=5)
            if worker.is_alive():
                raise RuntimeError('FTP server did not stop within five seconds')
            if server_errors:
                raise RuntimeError(f'FTP server failed: {server_errors[0]}')
    report = dict(results=results, interface=interface, endpoint='127.0.0.1:21',
                  versions={m: importlib.metadata.version(m) for m in ('scapy', 'pyftpdlib')},
                  rule_sha256=hashlib.sha256(Path(rule.__file__).read_bytes()).hexdigest(),
                  event_rule_sha256=hashlib.sha256(Path(attempt_rule.__file__).read_bytes()).hexdigest(),
                  limitations=['Controlled loopback traffic, not a real-world accuracy benchmark.',
                               'Session end timestamps remain proxies for reply timestamps.',
                               'PCAPs contain disposable lab credentials. No ML loaded or retrained.'])
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Saved:', output)
    if not all(r['passed'] for r in results):
        raise SystemExit(1)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError) as exc:
        raise SystemExit(f'Capture validation stopped: {exc}') from None
