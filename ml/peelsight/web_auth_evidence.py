"""Bounded server-observed authentication results; never passwords or packets.

This source complements the unchanged FTP/PCAP source. Only the account-verifier
hook writes live records; callers cannot submit authentication outcomes by HTTP.
"""

from collections import Counter, defaultdict, deque
from datetime import datetime
import json
import os
from pathlib import Path
import re
import threading
import time

from ml.detection.ftp_login_rule import THRESHOLD, WINDOW_SECONDS
from ml.pipeline.schema import digest, encode, make_event
from ml.pipeline.persistence import atomic_write, sync_directory
from ml.pipeline._ftp_store_v1 import file_sha256
from ml.pipeline.offline import ML_STATUS

PIPELINE = 'web-auth-evidence-v1'
SCHEMA = 'nids-web-auth-evidence-v1'
RULE = 'WEB_AUTH_FAILURE_BURST_V1'
MAX_RECORDS = 300


def is_web_store(directory):
    path = Path(directory) / 'manifest.json'
    return path.exists() and json.loads(path.read_bytes()).get('schema_version') == SCHEMA


def is_web_repository(repository):
    path = Path(getattr(repository, 'directory', repository))
    return is_web_store(path.parent / 'evidence')


def read_source(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError('Invalid or oversized authentication evidence source')
    lines = [json.loads(line) for line in path.read_bytes().splitlines()]
    header_keys={'schema_version','session_id','opened_at','source','includes_passwords','includes_packets'}
    if (not lines or set(lines[0])!=header_keys or lines[0].get('schema_version') != 'peelsight-auth-journal-v1'
            or re.fullmatch('[a-f0-9]{32}',lines[0]['session_id']) is None
            or lines[0]['source']!='PeelSight account verifier'
            or lines[0]['includes_passwords'] is not False or lines[0]['includes_packets'] is not False):
        raise ValueError('Invalid authentication journal header')
    previous = digest(lines[0])
    if len(lines) > MAX_RECORDS + 1:
        raise ValueError('Authentication journal limit exceeded')
    keys = {'sequence', 'previous_sha256', 'timestamp', 'source', 'destination',
            'username', 'http_status', 'outcome', 'endpoint', 'record_id'}
    last = None
    for sequence, row in enumerate(lines[1:], 1):
        stamp = datetime.fromisoformat(row['timestamp'])
        if (set(row) != keys or stamp.tzinfo is None or (last is not None and stamp < last)
                or row['sequence'] != sequence or row['previous_sha256'] != previous
                or row['http_status'] not in (200, 401)
                or row['outcome'] != ('failure' if row['http_status'] == 401 else 'success')
                or row['endpoint'] != '/api/auth/login'
                or row['record_id'] != 'auth-record:' + digest({k:v for k,v in row.items() if k != 'record_id'})
                or row['source']['ip'] != '127.0.0.1' or row['destination']['ip'] != '127.0.0.1'):
            raise ValueError('Invalid authentication record or journal chain')
        previous, last = digest(row), stamp
    return lines[0], lines[1:]


class AuthenticationCapture:
    def __init__(self, workspace, session_id):
        if re.fullmatch('[a-f0-9]{32}', session_id) is None:
            raise ValueError('Invalid authentication capture identifier')
        self.directory = Path(workspace) / 'auth-captures' / session_id
        self.directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        self.path = self.directory / 'authentication.jsonl'
        from ml.incidents.repository import now
        self.header = dict(schema_version='peelsight-auth-journal-v1', session_id=session_id,
                           opened_at=now(), source='PeelSight account verifier',
                           includes_passwords=False, includes_packets=False)
        atomic_write(self.path, encode(self.header) + b'\n', replace=False)
        self.lock = threading.RLock()
        self.count = 0
        self.previous = digest(self.header)
        self.started = time.monotonic()
        self.sealed = False
        self.run_id = None

    def observe(self, name, success, peer, port):
        from ml.incidents.repository import now
        with self.lock:
            if self.sealed or self.count >= MAX_RECORDS or time.monotonic() - self.started > 300:
                return
            row = dict(sequence=self.count + 1, previous_sha256=self.previous, timestamp=now(),
                       source=dict(ip=peer[0], port=peer[1]), destination=dict(ip='127.0.0.1', port=port),
                       username=name, http_status=200 if success else 401,
                       outcome='success' if success else 'failure', endpoint='/api/auth/login')
            row['record_id'] = 'auth-record:' + digest(row)
            with self.path.open('ab') as stream:
                stream.write(encode(row) + b'\n')
                stream.flush()
                os.fsync(stream.fileno())
            self.count += 1
            self.previous = digest(row)

    def seal(self, owner):
        from .access import assign_source
        with self.lock:
            if self.sealed:
                return self.directory.name
            read_source(self.path)
            checksum = file_sha256(self.path)
            manifest = dict(schema_version='peelsight-auth-source-v1', kind='web_auth',
                            source_id=self.directory.name, status='complete', file=self.path.name,
                            sha256=checksum, capture_id='capture:sha256:' + checksum,
                            bytes=self.path.stat().st_size, record_count=self.count,
                            threshold=THRESHOLD, window_seconds=WINDOW_SECONDS,
                            interpretation='Actual server authentication results; no packet capture or password retention')
            assign_source(self.directory, owner)
            os.chmod(self.path, 0o444)
            atomic_write(self.directory / 'manifest.json', encode(manifest), replace=False, mode=0o444)
            sync_directory(self.directory)
            self.sealed = True
            return self.directory.name


def validate_source(directory):
    directory = Path(directory)
    if directory.is_symlink():
        raise ValueError('Authentication source must not be a symlink')
    manifest = json.loads((directory / 'manifest.json').read_bytes())
    source = directory / 'authentication.jsonl'
    _, rows = read_source(source)
    if (manifest.get('schema_version') != 'peelsight-auth-source-v1'
            or manifest.get('kind') != 'web_auth' or manifest.get('status') != 'complete'
            or manifest.get('source_id') != directory.name
            or manifest.get('file') != source.name or manifest.get('record_count') != len(rows)
            or manifest.get('sha256') != file_sha256(source) or manifest.get('bytes') != source.stat().st_size
            or manifest.get('capture_id') != 'capture:sha256:' + manifest['sha256']
            or source.stat().st_mode & 0o222):
        raise ValueError('Authentication source identity/digest mismatch')
    return manifest


def process_source(source):
    source = Path(source)
    header, records = read_source(source)
    checksum = file_sha256(source)
    capture_id = 'capture:sha256:' + checksum
    reference = lambda n: f'{capture_id}#record={n}'
    evidence_records = [dict(row, source_ref=reference(row['sequence'])) for row in records]
    events = []
    groups = defaultdict(list)
    for row in records:
        groups[(row['source']['ip'], row['destination']['port'], row['username'])].append(row)
    provenance = dict(source_kind='web_auth', source_sha256=file_sha256(Path(__file__)),
                      threshold=THRESHOLD, window_seconds=WINDOW_SECONDS)
    for (ip, port, name), rows in sorted(groups.items()):
        scope = make_event(capture_id=capture_id, event_type='web_auth_session',
                           category='observed_fact', detection_source='observed_fact',
                           detection_name='WEB_AUTHENTICATION_FLOW', timestamp=rows[-1]['timestamp'],
                           timing_basis='server_authentication_result', source=dict(ip=ip,port=None),
                           destination=dict(ip='127.0.0.1',port=port), protocol='HTTP',
                           evidence_refs=[reference(r['sequence']) for r in rows],
                           details=dict(scope='browser sign-in flow; not a TCP session', username=name,
                                        first_seen_utc=rows[0]['timestamp'],last_seen_utc=rows[-1]['timestamp']),
                           provenance=provenance)
        events.append(scope)
        observed = []
        for row in rows:
            event = make_event(capture_id=capture_id, event_type='web_authentication_attempt',
                               category='observed_fact', detection_source='observed_fact',
                               detection_name='WEB_ACCOUNT_VERIFIER_RESULT', timestamp=row['timestamp'],
                               timing_basis='server_authentication_result', source=row['source'],
                               destination=row['destination'], protocol='HTTP', session_ref=scope['event_id'],
                               evidence_refs=[scope['event_id'], reference(row['sequence'])],
                               details=dict(outcome=row['outcome'],http_status=row['http_status'],
                                            username=name,endpoint=row['endpoint']), provenance=provenance)
            observed.append(event)
            events.append(event)
        window = deque()
        for event in observed:
            if event['details']['outcome'] != 'failure':
                continue
            stamp = datetime.fromisoformat(event['timestamp'])
            while window and (stamp - window[0][0]).total_seconds() > WINDOW_SECONDS:
                window.popleft()
            window.append((stamp,event))
            if len(window) >= THRESHOLD:
                events.append(make_event(
                    capture_id=capture_id, event_type='rule_alert', category='rule_alert',
                    detection_source='rule', detection_name=RULE, timestamp=event['timestamp'],
                    timing_basis='server_authentication_result', protocol='HTTP',
                    source=scope['source'], destination=scope['destination'],
                    evidence_refs=[e['event_id'] for _,e in window],
                    details=dict(status='NEEDS_REVIEW',threshold=THRESHOLD,window_seconds=WINDOW_SECONDS,
                                 interpretation='Repeated failed login attempts verified by the server; intent unknown'),
                    provenance=provenance))
                break
    events.append(make_event(capture_id=capture_id,event_type='ml_unavailable',category='pipeline_status',
                             detection_source='ml',detection_name='PCAP_ML_COMPATIBILITY_GATE',
                             evidence_refs=[capture_id],details=dict(ML_STATUS),provenance=provenance))
    return dict(schema_version=SCHEMA,pipeline_version=PIPELINE,source_kind='web_auth',
                capture=dict(capture_id=capture_id,sha256=checksum,original_path=str(source),
                             size_bytes=source.stat().st_size,stored_reference='authentication.jsonl',
                             source_kind='web_auth',source_timezone='UTC',
                             packet_statistics=dict(packets_read=0),record_count=len(records),
                             timing_source='Server account-verification result timestamps'),
                packets=[],records=evidence_records,events=events,ml=dict(ML_STATUS),
                summary=dict(sessions=len(groups),attempts=len(records),pairing_excluded_sessions=0,
                             rule_alerts=sum(e['category']=='rule_alert' for e in events)),
                limitations=['Server-observed authentication results, not network packets or FTP sessions.',
                             'Password guessing is a candidate explanation; mistakes and authorized tests remain possible.',
                             'UTC server clock accuracy is unverified. No operational ML or response execution.'])


class WebAuthStore:
    def __init__(self, directory):
        self.directory = Path(directory)

    def save(self, bundle, source):
        if bundle != process_source(source):
            raise ValueError('Authentication evidence must regenerate from its source')
        self.directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        atomic_write(self.directory / 'authentication.jsonl', Path(source).read_bytes(), replace=False)
        atomic_write(self.directory / 'records.json', encode(bundle), replace=False)
        atomic_write(self.directory / 'manifest.json',
                     encode(dict(schema_version=SCHEMA,records_sha256=file_sha256(self.directory/'records.json'),
                                 capture_sha256=bundle['capture']['sha256'])),replace=False)

    def load(self):
        manifest = json.loads((self.directory/'manifest.json').read_bytes())
        if (manifest['schema_version'] != SCHEMA
                or file_sha256(self.directory/'records.json') != manifest['records_sha256']
                or file_sha256(self.directory/'authentication.jsonl') != manifest['capture_sha256']):
            raise ValueError('Stored authentication evidence digest mismatch')
        bundle = json.loads((self.directory/'records.json').read_bytes())
        regenerated = process_source(self.directory/'authentication.jsonl')
        regenerated['capture']['original_path'] = bundle['capture']['original_path']
        if regenerated != bundle:
            raise ValueError('Authentication evidence does not match observed source records')
        return bundle


def run(source, output):
    store = WebAuthStore(output)
    store.save(process_source(source),source)
    return store.load()


def correlate_web(bundle):
    from ml.incidents._ftp_correlation_v1 import POLICY
    by_id = {e['event_id']:e for e in bundle['events']}
    groups = defaultdict(list)
    for event in bundle['events']:
        if event['category']=='rule_alert':
            sessions = {by_id[ref]['session_ref'] for ref in event['evidence_refs']}
            if len(sessions)!=1 or None in sessions:
                raise ValueError('Web alert lacks its explicit authentication flow')
            groups[next(iter(sessions))].append(event)
    result=[]
    for sid,alerts in groups.items():
        scope=by_id[sid]
        related=[e for e in bundle['events'] if e['event_id']==sid or e['session_ref']==sid]+alerts
        refs=sorted({r for e in related for r in e['evidence_refs']}|{bundle['capture']['capture_id']})
        identity=dict(schema_version='nids-incident-v1',policy=POLICY,
                      capture_id=bundle['capture']['capture_id'],alert_ids=sorted(a['event_id'] for a in alerts))
        result.append(dict(schema_version='nids-incident-v1',incident_id='incident:'+digest(identity),
                           status='OPEN',created_at=None,updated_at=None,lifecycle_history=[],
                           observed_start=scope['details']['first_seen_utc'],observed_end=scope['details']['last_seen_utc'],
                           capture_refs=[bundle['capture']['capture_id']],
                           related_event_ids=sorted(e['event_id'] for e in related),alert_ids=identity['alert_ids'],
                           related_session_ids=[sid],evidence_refs=refs,
                           involved_endpoints=[scope['source'],scope['destination']],detection_sources=['rule'],
                           detection_names=[RULE],correlations=dict(category='correlation',policy=POLICY,edges=[],
                             alert_session_links=[dict(alert_id=a['event_id'],session_ids=[sid]) for a in alerts],
                             interpretation='Explicit server-recorded sign-in-flow evidence; not a causal finding'),
                           hypotheses=[],analyst_decisions=[],ml=dict(bundle['ml']),limitations=bundle['limitations'],
                           provenance=dict(correlation_source_sha256=file_sha256(Path(__file__)),
                                           evidence_schema_version=SCHEMA,pipeline_version=PIPELINE)))
    return sorted(result,key=lambda row:row['incident_id'])
