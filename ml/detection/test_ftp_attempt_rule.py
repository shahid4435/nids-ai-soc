"""Transport-record controls, including recovery; no packets sent or ML loaded."""
import unittest

import ftp_attempt_rule as rule


def conversation(outcomes):
    records = [('127.0.0.1', '127.0.0.1', 40000, 21, 100, 2, 0., b''),
               ('127.0.0.1', '127.0.0.1', 21, 40000, 500, 18, .01, b'')]
    seq = [101, 501]
    def add(direction, payload):
        sport, dport = (40000, 21) if direction == 0 else (21, 40000)
        records.append(('127.0.0.1', '127.0.0.1', sport, dport, seq[direction],
                        24, len(records) * .1, payload))
        seq[direction] += len(payload)
    add(1, b'220 Ready\r\n')
    for code in outcomes:
        add(0, b'USER disposable\r\n')
        add(1, b'331 Password\r\n')
        add(0, b'PASS secret-fixture\r\n')
        add(1, str(code).encode() + b' Reply\r\n')
    add(0, b'QUIT\r\n')
    add(1, b'221 Bye\r\n')
    return records


class AttemptTests(unittest.TestCase):
    def test_multiple_attempts(self):
        events, excluded, _ = rule.extract(conversation([530] * 10))
        self.assertFalse(excluded)
        self.assertEqual(len(events), 10)
        self.assertEqual(len(rule.evaluate(events)), 1)
        self.assertNotIn('secret-fixture', str(events))

    def test_recovery_below_threshold(self):
        events, excluded, _ = rule.extract(conversation([530, 530, 230]))
        self.assertFalse(excluded)
        self.assertEqual([e['outcome'] for e in events], ['failure', 'failure', 'success'])
        self.assertEqual(rule.evaluate(events), [])

    def test_non_pass_530_is_not_an_attempt(self):
        records = conversation([530])
        # Same-length replacement leaves TCP sequence positions unchanged.
        r = records[5]
        records[5] = r[:7] + (r[7].replace(b'PASS', b'NOOP'),)
        events, excluded, _ = rule.extract(records)
        self.assertFalse(excluded)
        self.assertEqual(events, [])

    def test_security_negotiation_is_excluded(self):
        records = conversation([530])
        r = records[3]
        records[3] = r[:7] + (r[7].replace(b'USER', b'AUTH'),)
        events, excluded, _ = rule.extract(records)
        self.assertEqual(events, [])
        self.assertEqual(excluded[0]['reason'], 'security_negotiation_unsupported')

    def test_success_does_not_erase_burst(self):
        events, _, _ = rule.extract(conversation([530] * 5 + [230]))
        self.assertEqual(len(rule.evaluate(events)), 1)

    def test_retransmission(self):
        records = conversation([530] * 5)
        records += [r[:6] + (20., r[7]) for r in records if r[7]]
        events, excluded, _ = rule.extract(records)
        self.assertFalse(excluded)
        self.assertEqual(len(events), 5)
        self.assertLess(events[-1]['reply_timestamp'], 20)

    def test_segmented_and_reordered_reply(self):
        records = conversation([530])
        original = records[6]
        records[6:7] = [original[:4] + (original[4] + 4, original[5], original[6], original[7][4:]),
                        original[:6] + (original[6] + .01, original[7][:4])]
        events, excluded, _ = rule.extract(records)
        self.assertFalse(excluded)
        self.assertEqual(events[0]['reply_code'], 530)
        self.assertAlmostEqual(events[0]['reply_timestamp'], .61)

    def test_bad_streams_excluded(self):
        for mode in ('gap', 'conflict', 'missing_syn', 'missing_reply', 'pipeline'):
            with self.subTest(mode=mode):
                records = conversation([530])
                if mode == 'gap':
                    records.pop(5)
                elif mode == 'conflict':
                    r = records[5]
                    records.append(r[:7] + (b'XXXX' + r[7][4:],))
                elif mode == 'missing_syn':
                    records.pop(0)
                elif mode == 'missing_reply':
                    records = records[:6]
                else:
                    r = records[5]
                    records[5] = r[:6] + (.35, r[7])
                events, excluded, _ = rule.extract(records)
                self.assertFalse(events)
                self.assertTrue(excluded)

    def test_multiline(self):
        self.assertEqual(rule.lines([(1, b'220-hello\r\ntext\r\n220 ready\r\n', 1.)], 1)[-1][1], b'220 ready')
        records = conversation([530])
        r = records[2]
        # Replace greeting and shift following server sequence numbers.
        payload = b'220-hello\r\ntext\r\n220 ready\r\n'
        delta = len(payload) - len(r[7])
        records[2] = r[:7] + (payload,)
        for i in range(3, len(records)):
            r = records[i]
            if r[2] == 21:
                records[i] = r[:4] + (r[4] + delta,) + r[5:]
        events, excluded, _ = rule.extract(records)
        self.assertFalse(excluded)
        self.assertEqual(len(events), 1)

    def test_window_and_endpoint_isolation(self):
        events, _, _ = rule.extract(conversation([530] * 5))
        for event, timestamp in zip(events, [0, 15, 30, 45, 60]):
            event['reply_timestamp'] = timestamp
        self.assertEqual(len(rule.evaluate(events)), 1)
        events[-1]['reply_timestamp'] = 60.01
        self.assertEqual(rule.evaluate(events), [])
        events[-1]['reply_timestamp'] = 60
        events[-1]['client_ip'] = '127.0.0.2'
        self.assertEqual(rule.evaluate(events), [])

    def test_long_window_boundary_and_identity(self):
        events, _, _ = rule.extract(conversation([530] * 5))
        for window in (120, 300):
            for event, timestamp in zip(events, [0, 30, 60, 90, window]):
                event['reply_timestamp'] = timestamp
            alerts = rule.evaluate(events, window_seconds=window)
            self.assertEqual(len(alerts), 1)
            self.assertIn('EXPERIMENTAL', alerts[0]['rule_id'])
            self.assertEqual(alerts[0]['evidence_event_ids'], [e['event_id'] for e in events])
            events[-1]['reply_timestamp'] += .001
            self.assertEqual(rule.evaluate(events, window_seconds=window), [])

    def test_invalid_window(self):
        for window in (0, -1, True, 1.5, float('inf')):
            with self.subTest(window=window), self.assertRaises(ValueError):
                rule.evaluate([], window_seconds=window)


if __name__ == '__main__':
    unittest.main()
