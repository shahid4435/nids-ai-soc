"""Conservative offline plaintext FTP PASS/reply pairing and 5-in-60 rule.

No credentials are emitted. TCP port 21 only. Incomplete, pipelined, encrypted,
or ambiguous sessions are excluded as a whole. No ML is loaded or retrained.
"""

import argparse
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from decimal import Decimal

if __package__:
    from .inspect_ftp_pcap import read_capture, utc
else:
    from inspect_ftp_pcap import read_capture, utc


def lines(segments, anchor):
    """Reassemble with first-observed byte times; reject gaps/conflicting overlaps.

    A line's timestamp is when every byte through its LF was first observed.
    This is capture-observation timing, not the server's internal event time.
    """
    if anchor is None:
        raise ValueError('missing_direction_syn')
    data, times = bytearray(), []
    for seq, payload, timestamp in sorted(segments, key=lambda s: (s[0], s[2])):
        offset = seq - anchor
        if offset < 0 or offset >= 2**31:
            raise ValueError('sequence_wrap_or_invalid_offset')
        if offset > len(data):
            raise ValueError('stream_gap')
        overlap = min(len(payload), len(data) - offset)
        if data[offset:offset + overlap] != payload[:overlap]:
            raise ValueError('conflicting_overlap')
        for i in range(overlap):
            times[offset + i] = min(times[offset + i], timestamp)
        data.extend(payload[overlap:])
        times.extend([timestamp] * (len(payload) - overlap))
    result = []
    start = 0
    available = float('-inf')
    for end, byte in enumerate(data):
        available = max(available, times[end])
        if byte == 10:
            result.append((available, bytes(data[start:end]).rstrip(b'\r')))
            start = end + 1
    if start != len(data):
        raise ValueError('incomplete_line')
    return result


def pair_session(session, number):
    messages = []
    for direction in ('client', 'server'):
        for index, (timestamp, line) in enumerate(lines(session[direction], session[direction + '_syn'])):
            messages.append((timestamp, direction, index, line))
    # A timestamp tie across directions cannot establish command/reply order.
    directions = defaultdict(set)
    for timestamp, direction, _, _ in messages:
        directions[timestamp].add(direction)
    if any(len(d) > 1 for d in directions.values()):
        raise ValueError('ambiguous_cross_direction_timing')
    pending = None
    greeting = False
    multiline = None
    events = []
    client, port, server, service = session['key']
    for timestamp, direction, _, line in sorted(messages):
        if direction == 'client':
            match = re.match(rb'^([A-Za-z]+)(?:[ \t]|$)', line)
            if not match:
                raise ValueError('unrecognized_command')
            command = match[1].upper()
            if command in (b'AUTH', b'ADAT', b'CCC'):
                raise ValueError('security_negotiation_unsupported')
            if not greeting or pending is not None or multiline is not None:
                raise ValueError('pipelined_or_unsynchronized_commands')
            pending = (command, timestamp)
            continue
        match = re.match(rb'^(\d{3})([ -])', line)
        if multiline is not None:
            if not match or match[1] != multiline or match[2] != b' ':
                continue
            multiline = None
        elif match and match[2] == b'-':
            multiline = match[1]
            continue
        elif not match:
            raise ValueError('unrecognized_reply')
        code = int(match[1])
        if not greeting:
            if code == 120:
                continue
            if code != 220:
                raise ValueError('missing_greeting')
            greeting = True
            continue
        if pending is None:
            raise ValueError('unmatched_reply')
        if 100 <= code < 200:
            continue
        command, command_time = pending
        pending = None
        if command == b'PASS':
            events.append(dict(event_id=f'{number}:{len(events) + 1}', session=number,
                               client_ip=client, client_port=port, server_ip=server,
                               server_port=service, command_time_utc=utc(command_time),
                               reply_time_utc=utc(timestamp), reply_timestamp=format(timestamp, 'f') if isinstance(timestamp, Decimal) else timestamp,
                               reply_code=code,
                               outcome='failure' if code == 530 else 'success' if code == 230 else 'other'))
    if pending is not None or multiline is not None:
        raise ValueError('incomplete_exchange')
    return events


def extract(records):
    active, sessions = {}, []
    total = 0
    for src, dst, sport, dport, seq, flags, timestamp, payload in records:
        direction = 'client' if dport == 21 else 'server'
        key = (src, sport, dst, dport) if direction == 'client' else (dst, dport, src, sport)
        opening = direction == 'client' and flags & 2 and not flags & 16
        current = active.get(key)
        if current is None or (opening and current['client_syn'] != seq + 1):
            current = dict(key=key, client=[], server=[], client_syn=None, server_syn=None)
            active[key] = current
            sessions.append(current)
        if flags & 2:
            anchor = direction + '_syn'
            if current[anchor] is not None and current[anchor] != seq + 1:
                current['invalid_syn'] = True
            current[anchor] = seq + 1
        if payload:
            total += len(payload)
            # Per-byte timestamps cost more memory than the session-count parser.
            if total > 4 * 1024 * 1024:
                raise ValueError('Diagnostic capture exceeds 4 MiB TCP payload limit')
            current[direction].append((seq + int(bool(flags & 2)), payload, timestamp))
    events, excluded = [], []
    for number, session in enumerate(sessions, 1):
        try:
            if session.get('invalid_syn'):
                raise ValueError('conflicting_syn')
            events.extend(pair_session(session, number))
        except ValueError as exc:
            excluded.append(dict(session=number, reason=str(exc)))
    return events, excluded, len(sessions)


def evaluate(events, *, window_seconds=60):
    """One alert per endpoint pair/run; successes do not erase prior failures."""
    if not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or window_seconds <= 0:
        raise ValueError('window_seconds must be a positive integer')
    windows = defaultdict(deque)
    alerted = set()
    alerts = []
    def seconds(event):
        return Decimal(str(event['reply_timestamp']))

    for event in sorted(events, key=seconds):
        if event['outcome'] != 'failure':
            continue
        key = (event['client_ip'], event['server_ip'], event['server_port'])
        window = windows[key]
        while window and seconds(event) - seconds(window[0]) > window_seconds:
            window.popleft()
        window.append(event)
        if len(window) >= 5 and key not in alerted:
            alerted.add(key)
            rule_id = ('FTP_PASS_FAILURE_BURST_V1' if window_seconds == 60 else
                       f'FTP_PASS_FAILURE_5_IN_{window_seconds}S_EXPERIMENTAL')
            alerts.append(dict(rule_id=rule_id, alert_source='RULE',
                               status='NEEDS_REVIEW', client_ip=key[0], server_ip=key[1],
                               server_port=key[2], alert_time_utc=event['reply_time_utc'],
                               evidence_event_ids=[e['event_id'] for e in window]))
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap', type=Path, required=True)
    args = parser.parse_args()
    stats = Counter()
    events, excluded, count = extract(read_capture(args.pcap, stats))
    alerts = evaluate(events)
    output = Path('ml/results/ftp_attempt_rule') / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    report = dict(pcap=str(args.pcap.resolve()), sha256=hashlib.sha256(args.pcap.read_bytes()).hexdigest(),
                  extractor_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  packets=dict(stats), sessions=count, excluded_sessions=excluded,
                  attempts=len(events), outcomes=dict(Counter(e['outcome'] for e in events)),
                  alert_count=len(alerts), limitations=[
                      'Plaintext TCP port 21; no IP-fragment reassembly or TCP sequence wrap support.',
                      'Conservative whole-session exclusion on ambiguity, missing SYNs or incomplete exchanges.',
                      'Timestamps are line-completion capture observations, not server-internal times.',
                      '530 paired with PASS means authentication rejection, not proof of hostile intent.',
                      'Success does not clear previous failures; slow attempts can evade the 60-second window.',
                      'One alert per endpoint pair per run; no usernames or passwords saved; no ML changes.'])
    for filename, value in [('events.json', events), ('alerts.json', alerts), ('summary.json', report)]:
        (output / filename).write_text(json.dumps(value, indent=2) + '\n')
    print(f"Sessions={count}, excluded={len(excluded)}, attempts={len(events)}, outcomes={report['outcomes']}, alerts={len(alerts)}")
    print('Saved:', output)


if __name__ == '__main__':
    main()
