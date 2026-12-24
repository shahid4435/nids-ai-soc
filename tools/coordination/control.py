"""Supervised, checkout-local dispatch ledger. No shell or worker execution."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[2]
TRACKERS = {'TASKS.md', 'PROJECT_STATE.md', 'ROADMAP.md', 'CHANGELOG.md'}
READERS = {'tester', 'security', 'ml'}
WORKERS = READERS | {'plan', 'builder', 'docs', 'planner'}


def execution_mode(*scope):
    """Recommend a minimum for declared work. Never authorize a dispatch."""
    tags = set(scope)
    low_risk = {'docs', 'config', 'minor'}
    if tags and tags <= low_risk:
        return 'ECONOMY'
    if tags and tags <= low_risk | {'scoped', 'tester'}:
        return 'STANDARD'
    # Any critical, unclassified or missing input fails closed.
    return 'STRICT'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_register(root, state, role):
    # Final Planner reconciliation intentionally changes the register.
    if role != 'planner':
        require(hashlib.sha256((root/'TASKS.md').read_bytes()).hexdigest()
                == state['register'], 'register changed')


def select(text, allowed):
    rows = {}
    for line in text.splitlines():
        if not line.startswith('| '):
            continue
        cells = [x.strip() for x in line.strip('|').split('|')]
        if cells[0] == 'ID':
            continue
        require(len(cells) == 9 and cells[0] not in rows, 'invalid register')
        rows[cells[0]] = cells
    choices = []
    for key in allowed:
        row = rows.get(key)
        if not row or row[5] != 'READY' or row[2] not in ('P0', 'P1', 'P2'):
            continue
        if row[4] == '—' or all(d in rows and rows[d][5] == 'DONE'
                               for d in row[4].split(', ')):
            choices.append((row[2], key, row[3]))
    require(choices, 'no eligible task')
    return min(choices)[1:]


def check_path(root, role, path):
    p = Path(path)
    require(re.fullmatch(r'[A-Za-z0-9_./-]+', path) and not p.is_absolute()
            and str(p) == path and '..' not in p.parts and p.parts
            and not any(x.startswith('.') for x in p.parts), 'unsafe path')
    target = root / p
    require(target.resolve() == target and not target.is_dir(), 'alias or directory')
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        pass
    else:
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1,
                'not an exclusive regular file')
    name = path.lower()
    require(not name.startswith('ml/detection/network_rules')
            and not any(x in name.split('/') for x in ('data','models','results','runtime','captures')),
            'protected path')
    permitted = ((role == 'planner' and path in TRACKERS)
                 or (role == 'docs' and (path == 'README.md' or path.startswith('documentation/'))
                     and path.endswith('.md'))
                 or (role == 'builder' and path.startswith('ml/')
                     and p.suffix in {'.py','.js','.mjs','.html','.css'}))
    require(permitted, 'role scope')


@contextmanager
def ledger(root):
    folder = root / '.peelsight-coordination'
    folder.mkdir(mode=0o700, exist_ok=True)
    require(not folder.is_symlink() and folder.stat().st_uid == os.getuid()
            and not folder.stat().st_mode & 0o077, 'unsafe state directory')
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        file = folder / 'state.json'
        require(not file.is_symlink(), 'unsafe checkpoint')
        state = json.loads(file.read_text()) if file.exists() else {}
        yield state
        with tempfile.NamedTemporaryFile(mode='w', dir=folder, delete=False) as tmp:
            json.dump(state, tmp, indent=2)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, file)
        os.fsync(fd)
    finally:
        os.close(fd)


def interrupt(s, reason):
    s.update(status='stopped', reason=reason, unfinished=dict(s['active']),
             next_action='Interrupt workers, verify diff and reconcile before owner-approved resume')
    s['active'].clear()


def reviewer_result(s, verdict, evidence):
    """Drain existing assignments before routing a failed review round."""
    issues = s.setdefault('review_issues', [])
    if verdict != 'PASS':
        issues.append([verdict, evidence])
    s['pending'] = list(s['active'])
    if s['active']:
        s['next_action'] = 'Collect outstanding reviews only'
        return
    causes = list(dict.fromkeys(ref for _, ref in issues))
    if s['owner'] != 'Builder' or any(v != 'FAIL' for v, _ in issues):
        interrupt(s, 'owner-review')
    elif any(ref in s['failures'] for ref in causes) or s['attempts'] >= 3:
        interrupt(s, 'repeat-or-limit')
    else:
        s['failures'].extend(causes)
        s.pop('review_issues')
        s.update(pending=['confirm'], next_action='confirm')


def run(root, command, *args):
    if command == 'mode':
        return {'execution_mode': execution_mode(*args)}
    with ledger(root) as s:
        now = time.time()
        if command == 'stop':
            if s.get('status') == 'running':
                interrupt(s, 'cancelled')
            elif not s or s['status'] in ('complete', 'adjudicated'):
                s['prior_status'] = s.get('status', 'complete')
                s.update(status='paused', next_action='owner-confirmed unlock')
            return s
        if command == 'unlock':
            require(s.get('status') == 'paused' and args == ['owner-confirmed'], 'blocked')
            s.update(status=s.pop('prior_status', 'complete'), next_action='new authorized start')
            return s
        if s.get('status') == 'running' and now >= s['deadline']:
            interrupt(s, 'deadline')
            return s
        if command == 'status':
            return s
        if command == 'start':
            require(not s or s['status'] in ('complete','adjudicated'), 'checkout claimed')
            base, dirty_digest, profile, *allowed = args
            # "standard" is the original supervised review profile, never a shortcut.
            require(profile in ('ml','standard'), 'review profile')
            require(re.fullmatch('[0-9a-f]{40,64}', base)
                    and re.fullmatch('[0-9a-f]{64}', dirty_digest), 'baseline')
            text = (root/'TASKS.md').read_text()
            task, owner = select(text, allowed)
            require(owner in ('Builder','Tester','ML Reviewer','Security Reviewer'), 'manual planning required')
            previous = s.get('history', [])
            s.clear()
            s.update(execution_mode='STRICT', ml=profile == 'ml' or owner == 'ML Reviewer',
                     task=task, owner=owner, base=base, dirty=dirty_digest,
                     session=uuid.uuid4().hex, deadline=now+3600, status='running',
                     active={}, history=previous, attempts=0, failures=[], reason='',
                     pending=['plan'], next_action='plan', unfinished={},
                     register=hashlib.sha256(text.encode()).hexdigest())
            return s
        session, *args = args
        require(s and session == s.get('session'), 'stale session')
        if command == 'account':
            # Includes legacy owner-review snapshots whose pending list still
            # contains the reviewer who already failed. Only unfinished counts.
            role, worker, verdict, evidence, approval = args
            require(s['status'] == 'stopped' and approval == 'owner-confirmed'
                    and (s.get('review_issues') or s['reason'] == 'owner-review')
                    and role in READERS and role in s['unfinished']
                    and s['unfinished'][role]['worker'] == worker
                    and not any(h[2] == worker for h in s['history']), 'not outstanding')
            require(verdict in ('PASS','FAIL','BLOCKED','UNVERIFIED')
                    and re.fullmatch(r'[A-Za-z0-9_.-]{1,96}', evidence), 'invalid handoff')
            assignment = s['unfinished'].pop(role)
            s['history'].append([session,s['task'],worker,role,verdict,evidence,assignment['paths']])
            s.update(pending=list(s['unfinished']), next_action='Owner adjudication required')
            return s
        if command == 'adjudicate':
            require(s['status'] == 'stopped' and args == ['owner-confirmed']
                    and not s['active'] and not s['unfinished']
                    and (s.get('review_issues') or s['reason'] == 'owner-review'),
                    'unresolved checkpoint')
            s['history'].append([session, s['task'], 'adjudicated', s['reason'],
                                 s['base'], s['dirty'], s['attempts']])
            s.update(status='adjudicated', pending=[], next_action='Failed task closed for separate planning')
            return s
        if command == 'resume':
            require(s['status'] == 'stopped' and args == ['owner-confirmed']
                    and not s.get('review_issues')
                    and s['reason'] in ('deadline','cancelled','interrupted'), 'blocked')
            s['history'].append([session, s['task'], 'resume', s['unfinished']])
            s.update(session=uuid.uuid4().hex, status='running', deadline=now+3600,
                     reason='', unfinished={}, next_action=','.join(s['pending']))
            return s
        require(s['status'] == 'running', 'inactive')
        if command == 'dispatch':
            role, worker, *paths = args
            require(role in WORKERS and role in s['pending'] and role not in s['active'], 'stage')
            if s['active']:
                require(len(s['active']) < 2 and role in READERS
                        and s['active'].keys() <= READERS, 'worker limit')
            require(re.fullmatch(r'[A-Za-z0-9_-]+',worker)
                    and all(x['worker'] != worker for x in s['active'].values())
                    and worker not in s.get('used', [])
                    and not any(h[2] == worker for h in s['history']), 'reuse')
            require(bool(paths) == (role in ('builder','planner','docs')), 'write scope')
            for path in paths:
                check_path(root, role, path)
            check_register(root, s, role)
            if role == 'builder' and s['failures']:
                require(s['attempts'] < 3, 'retry limit')
                s['attempts'] += 1
            s.setdefault('used', []).append(worker)
            s['active'][role] = dict(worker=worker, paths=paths)
        elif command == 'result':
            role, worker, verdict, evidence = args
            require(role in WORKERS and role in s['active'] and s['active'][role]['worker'] == worker, 'not assigned')
            require(verdict in ('PASS','FAIL','BLOCKED','UNVERIFIED')
                    and re.fullmatch(r'[A-Za-z0-9_.-]{1,96}', evidence), 'invalid handoff')
            if verdict == 'PASS':
                check_register(root, s, role)
            assignment = s['active'].pop(role)
            s['history'].append([session,s['task'],worker,role,verdict,evidence,assignment['paths']])
            if role in READERS and (verdict != 'PASS' or s.get('review_issues')):
                reviewer_result(s, verdict, evidence)
                return s
            if verdict != 'PASS':
                interrupt(s, 'interrupted' if verdict == 'UNVERIFIED' else 'owner-review')
                return s
            else:
                s['pending'].remove(role)
                if not s['pending']:
                    if role == 'plan' and s['owner'] == 'Builder':
                        s['pending'] = ['builder']
                    elif role in ('plan','builder'):
                        s['pending'] = ['tester','security'] + (['ml'] if s['ml'] else [])
                    elif role in READERS:
                        s['pending'] = ['docs']
                    elif role == 'docs':
                        s['pending'] = ['planner']
                    elif role == 'planner':
                        s['status'] = 'complete'
                    else:
                        raise ValueError('invalid transition')
        elif command == 'confirm':
            require(s['pending'] == ['confirm'] and not s['active']
                    and args == [s['failures'][-1]], 'reproduction required')
            s['pending'] = ['builder']
        else:
            raise ValueError('unsupported operation')
        s['next_action'] = ','.join(s['pending']) or 'handover'
        return s


if __name__ == '__main__':
    try:
        print(json.dumps(run(ROOT, *sys.argv[1:]), indent=2))
    except (ValueError, OSError, TypeError, KeyError) as error:
        sys.exit(f'Blocked: {error}')
