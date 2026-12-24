import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

import control


class Pilot(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root/'TASKS.md').write_text(
            '| Z | demo | P1 | Builder | — | READY | x | x | x |\n'
            '| Y | audit | P0 | Tester | Z | READY | x | x | x |\n'
            '| X | audit | P2 | Tester | — | READY | x | x | x |\n')
        self.n = 0

    def call(self, *args):
        return control.run(self.root, *args)

    def start(self, *tasks):
        s = self.call('start', 'a'*40, 'b'*64, 'ml', *tasks)
        self.sid = s['session']
        return s

    def send(self, role, verdict='PASS', ref='ok'):
        self.n += 1
        worker = f'w{self.n}'
        paths = {'builder':['ml/demo/example.py'], 'docs':['README.md'], 'planner':['TASKS.md']}
        self.call('dispatch', self.sid, role, worker, *paths.get(role, []))
        return self.call('result', self.sid, role, worker, verdict, ref)

    def built(self):
        self.assertEqual(self.start('Y','X','Z')['task'], 'Z')
        self.send('plan')
        self.send('builder')

    def test_mode_is_a_read_only_recommendation(self):
        for tags, expected in [
            (('docs',), 'ECONOMY'), (('minor', 'config'), 'ECONOMY'),
            (('scoped',), 'STANDARD'), (('minor', 'tester'), 'STANDARD'),
            ((), 'STRICT'), (('unknown',), 'STRICT'),
        ]:
            with self.subTest(tags=tags):
                self.assertEqual(self.call('mode', *tags)['execution_mode'], expected)
        self.assertFalse((self.root/'.peelsight-coordination').exists())

    def test_critical_scope_overrides_cheaper_tags(self):
        for tag in ('auth', 'evidence', 'privacy', 'detection', 'shared-interface',
                    'architecture', 'live-capture', 'sensitive', 'milestone', 'security', 'ml'):
            with self.subTest(tag=tag):
                self.assertEqual(self.call('mode', 'docs', tag, 'scoped')['execution_mode'], 'STRICT')

    def test_legacy_profile_and_checkpoint_keep_independent_reviews(self):
        with self.assertRaisesRegex(ValueError, 'review profile'):
            self.call('start', 'a'*40, 'b'*64, 'economy', 'Z')
        s = self.call('start', 'a'*40, 'b'*64, 'standard', 'Z')
        self.assertEqual(s['execution_mode'], 'STRICT')
        self.sid = s['session']
        self.send('plan')
        self.send('builder')
        self.call('stop')
        with control.ledger(self.root) as old:
            old.pop('execution_mode')
        self.call('mode', 'minor')
        s = self.call('resume', self.sid, 'owner-confirmed')
        self.sid = s['session']
        self.assertEqual(s['pending'], ['tester', 'security'])
        with self.assertRaisesRegex(ValueError, 'reuse'):
            self.call('dispatch', self.sid, 'tester', 'w2')
        self.assertEqual(self.send('tester')['pending'], ['security'])
        with self.assertRaisesRegex(ValueError, 'stage'):
            self.send('docs')
        self.assertEqual(self.send('security')['pending'], ['docs'])

    def test_writer_excludes_other_assignments_even_with_mixed_pending(self):
        self.start('Z')
        self.send('plan')
        self.call('dispatch', self.sid, 'builder', 'writer', 'ml/demo/example.py')
        with control.ledger(self.root) as state:
            state['pending'].extend(['tester', 'docs'])
        with self.assertRaisesRegex(ValueError, 'worker limit'):
            self.call('dispatch', self.sid, 'tester', 'reader')
        with self.assertRaisesRegex(ValueError, 'worker limit'):
            self.call('dispatch', self.sid, 'docs', 'other', 'README.md')

    def test_register_drift_rejects_pass_but_preserves_failure_reporting(self):
        self.built()
        self.call('dispatch', self.sid, 'tester', 'reader')
        register = self.root/'TASKS.md'
        register.write_text(register.read_text().replace('demo', 'changed scope'))
        with self.assertRaisesRegex(ValueError, 'register changed'):
            self.call('result', self.sid, 'tester', 'reader', 'PASS', 'stale')
        with self.assertRaisesRegex(ValueError, 'register changed'):
            self.call('dispatch', self.sid, 'security', 'other')
        s = self.call('result', self.sid, 'tester', 'reader', 'UNVERIFIED', 'drift')
        self.assertEqual(s['status'], 'stopped')
        self.assertEqual(s['history'][-1][4], 'UNVERIFIED')

    def test_planner_can_reconcile_register(self):
        self.built()
        for role in ('tester', 'security', 'ml', 'docs'):
            self.send(role)
        self.call('dispatch', self.sid, 'planner', 'final', 'TASKS.md')
        register = self.root/'TASKS.md'
        register.write_text(register.read_text().replace('READY', 'DONE'))
        s = self.call('result', self.sid, 'planner', 'final', 'PASS', 'reconciled')
        self.assertEqual(s['status'], 'complete')

    def test_02_limit(self):
        self.built()
        for r in ('tester','security'):
            self.call('dispatch', self.sid, r, r)
        with self.assertRaisesRegex(ValueError, 'worker limit'):
            self.call('dispatch', self.sid, 'ml','third')

    def test_03_dependency(self):
        with self.assertRaises(ValueError):
            self.start('Y')

    def test_04_duplicate(self):
        def claim(_):
            try:
                self.start('Z')
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(claim,range(2))),1)

    def test_05_paths(self):
        with self.assertRaisesRegex(ValueError, 'protected path'):
            control.check_path(self.root,'builder','ml/detection/network_rules/r.py')
        (self.root/'ml').symlink_to(self.root)
        for p in ['ml/detection/network_rules/r.py','ml/../x.py','TASKS.md','/tmp/a.py','ml/demo/a.py']:
            with self.assertRaises(ValueError):
                control.check_path(self.root,'builder',p)

    def test_hardlink_and_special_file(self):
        folder = self.root/'ml'
        folder.mkdir()
        os.link(self.root/'TASKS.md', folder/'alias.py')
        os.mkfifo(folder/'fifo.py')
        for name in ('ml/alias.py','ml/fifo.py'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                control.check_path(self.root,'builder',name)

    def test_confirm_is_not_a_worker(self):
        self.built()
        self.send('tester','FAIL','bug')
        with self.assertRaises(ValueError):
            self.call('dispatch',self.sid,'confirm','bogus')
        self.assertEqual(self.call('status')['pending'],['confirm'])
        self.call('confirm',self.sid,'bug')
        self.send('builder')
        self.assertEqual(self.call('status')['pending'],['tester','security','ml'])

    def test_06_handoff(self):
        self.built()
        for role in ('tester','security','ml','docs','planner'):
            s = self.send(role)
        self.assertEqual(s['status'],'complete')
        self.assertEqual(len(s['history']),7)

    def test_07_route(self):
        self.built()
        self.assertEqual(self.send('tester','FAIL','bug')['pending'],['confirm'])
        self.assertEqual(self.call('confirm',self.sid,'bug')['pending'],['builder'])

    def test_08_limit(self):
        self.built()
        for ref in ('a','b','c'):
            self.send('tester','FAIL',ref)
            self.call('confirm',self.sid,ref)
            self.send('builder')
        s = self.send('tester','FAIL','d')
        self.assertEqual((s['status'],s['attempts']),('stopped',3))

    def test_interrupted_correction_counts_across_resume(self):
        self.built()
        self.send('tester', 'FAIL', 'gap')
        self.call('confirm', self.sid, 'gap')
        self.call('dispatch', self.sid, 'builder', 'repair', 'ml/demo/example.py')
        self.call('stop')
        s = self.call('resume', self.sid, 'owner-confirmed')
        self.assertEqual((s['execution_mode'], s['attempts']), ('STRICT', 1))
        self.sid = s['session']
        s = self.send('builder')
        self.assertEqual(s['attempts'], 2)
        self.assertEqual(s['pending'], ['tester', 'security', 'ml'])

    def test_09_repeat(self):
        self.built()
        self.send('tester','FAIL','a')
        self.call('confirm',self.sid,'a')
        self.send('builder')
        self.assertEqual(self.send('tester','FAIL','a')['status'],'stopped')

    def test_10_checkpoint(self):
        self.built()
        self.assertEqual(self.call('status')['history'][-1][3],'builder')

    def test_11_interruption(self):
        self.start('X')
        old = self.sid
        self.call('dispatch',old,'plan','first')
        s = self.call('stop')
        self.assertIn('plan',s['unfinished'])
        self.assertNotEqual(self.call('resume',old,'owner-confirmed')['session'],old)
        with self.assertRaises(ValueError):
            self.call('result',old,'plan','first','PASS','ok')

    def test_12_stop(self):
        self.built()
        self.send('tester','FAIL','bug')
        self.call('stop')
        for args in [('confirm',self.sid,'bug'),('dispatch',self.sid,'builder','w','ml/x.py')]:
            with self.assertRaises(ValueError):
                self.call(*args)
        with self.assertRaises(ValueError):
            self.start('X')

    def test_13_publish(self):
        self.start('X')
        for op in ['stage','commit','push','merge']:
            with self.assertRaisesRegex(ValueError,'unsupported'):
                self.call(op,self.sid)

    def test_14_prompt(self):
        text = (control.ROOT/'coordination/RESUME_PROMPT.md').read_text()
        for word in ['AGENTS.md','TASKS.md','PROJECT_STATE.md','SESSION_HANDOVER.md',
                     'assignments','branch','available','checkpoint','decisions']:
            self.assertIn(word,text)

    def test_audit_no_repair(self):
        self.start('X')
        self.send('plan')
        self.assertEqual(self.send('tester','FAIL','bug')['reason'],'owner-review')

    def reviewers(self, builder=False):
        if builder:
            self.built()
        else:
            self.sid = self.call('start','a'*40,'b'*64,'standard','X')['session']
            self.send('plan')
        for role in ('tester','security'):
            self.call('dispatch',self.sid,role,role)

    def outcome(self, role, verdict):
        return self.call('result',self.sid,role,role,verdict,role+'-finding')

    def test_reviewer_order(self):
        for first, a, b in [('tester','FAIL','PASS'), ('security','FAIL','PASS'),
                            ('tester','PASS','FAIL'), ('security','FAIL','FAIL'),
                            ('tester','PASS','PASS')]:
            with self.subTest(first=first,a=a,b=b), tempfile.TemporaryDirectory() as folder:
                self.root = Path(folder).resolve()
                (self.root/'TASKS.md').write_text('| X | audit | P2 | Tester | — | READY | x | x | x |\n')
                self.reviewers()
                other = 'security' if first == 'tester' else 'tester'
                self.outcome(first,a)
                with self.assertRaises(ValueError):
                    self.outcome(first,b)
                with self.assertRaises(ValueError):
                    self.call('result',self.sid,other,'wrong',b,'forged')
                with self.assertRaises(ValueError):
                    self.call('dispatch',self.sid,'builder','bad','ml/x.py')
                with self.assertRaises(ValueError):
                    self.call('push',self.sid)
                state = self.outcome(other,b)
                self.assertEqual([h[4] for h in state['history'][-2:]], [a,b])
                self.assertFalse(state['unfinished'])
                if a == b == 'PASS':
                    self.assertEqual(state['pending'],['docs'])
                else:
                    self.assertEqual(state['status'],'stopped')
                    self.assertEqual(state['reason'],'owner-review')

    def test_builder_waits_for_both_findings(self):
        self.reviewers(builder=True)
        self.outcome('tester','FAIL')
        with self.assertRaises(ValueError):
            self.call('confirm',self.sid,'tester-finding')
        with self.assertRaises(ValueError):
            self.call('dispatch',self.sid,'ml','third')
        s = self.outcome('security','FAIL')
        self.assertEqual(s['pending'],['confirm'])
        self.assertEqual(s['failures'],['tester-finding','security-finding'])

    def test_interrupted_review_cannot_pass(self):
        self.reviewers()
        self.outcome('tester','UNVERIFIED')
        self.assertEqual(self.outcome('security','PASS')['status'],'stopped')

    def test_stop_and_account(self):
        self.reviewers()
        self.outcome('tester','FAIL')
        self.assertEqual(self.call('stop')['reason'],'cancelled')
        for args in [('result','security','security','PASS','x'),
                     ('account','security','wrong','PASS','x','owner-confirmed'),
                     ('adjudicate','owner-confirmed'), ('resume','owner-confirmed')]:
            with self.assertRaises(ValueError):
                self.call(args[0],self.sid,*args[1:])
        args = ('account',self.sid,'security','security','UNVERIFIED','lost','owner-confirmed')
        self.assertEqual(self.call(*args)['history'][-1][4],'UNVERIFIED')
        with self.assertRaises(ValueError):
            self.call(*args)
        self.assertEqual(self.call('adjudicate',self.sid,'owner-confirmed')['status'],'adjudicated')

    def test_timeout_during_failed_review(self):
        self.reviewers()
        s = self.outcome('security','FAIL')
        with patch('control.time.time',return_value=s['deadline']):
            s = self.call('status')
        self.assertEqual(s['reason'],'deadline')
        self.assertIn('tester',s['unfinished'])
        with self.assertRaises(ValueError):
            self.call('resume',self.sid,'owner-confirmed')

    def test_legacy_checkpoint(self):
        self.reviewers()
        self.outcome('tester','FAIL')
        with control.ledger(self.root) as s:
            s.pop('review_issues')
            control.interrupt(s,'owner-review')
            s['pending'] = ['tester','security']
            original = list(s['history'])
        s = self.call('account',self.sid,'security','security','FAIL','privacy','owner-confirmed')
        self.assertEqual(s['history'][:-1],original)
        self.assertFalse(s['pending'])
        self.call('adjudicate',self.sid,'owner-confirmed')
        s = self.start('Z')
        self.assertEqual([h[4] for h in s['history'][1:3]],['FAIL','FAIL'])
        self.assertEqual(s['history'][3][2],'adjudicated')

    def test_timeout(self):
        s = self.start('X')
        with patch('control.time.time',return_value=s['deadline']):
            self.assertEqual(self.call('dispatch',self.sid,'plan','w')['reason'],'deadline')


if __name__ == '__main__':
    unittest.main()
