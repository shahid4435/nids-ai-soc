"""The experimental packet rules run on every analysed capture and reach the view.

Every capture is synthetic and built in memory from documentation addresses.
"""

import json
import time
import unittest
from unittest.mock import patch

from scapy.all import IP, TCP

# Import the module, not its test class: a class named here would run a second time.
from ml.demo import test_pcap_upload as uploads
from ml.demo.service import DemoService, NETWORK_RULES
from ml.peelsight.access import password_record
from ml.pipeline import network_review
from ml.pipeline.test_network_observations import BASE, ETH, capture
from ml.pipeline.test_offline import conversation

SCANNER, TARGET = '192.0.2.10', '192.0.2.20'
MILLISECOND = 1_000_000


def pcap(frames, step=MILLISECOND):
    return capture(frames, [BASE + index * step for index in range(len(frames))], scale=1000)


def syn(index, *, source=SCANNER, target=TARGET, port=None):
    return ETH / IP(src=source, dst=target) / TCP(sport=40000 + index, dport=1000 + index if port is None else port,
                                                 flags='S', seq=index)


def port_scan(ports=20):
    return pcap([syn(index) for index in range(ports)])


class NetworkFindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.accounts = {'owner': password_record(uploads.PASSWORD, 'analyst')}

    setUp = uploads.UploadTests.setUp
    request = uploads.UploadTests.request
    upload = uploads.UploadTests.upload

    def analyse(self, body):
        status, receipt = self.upload(body)
        self.assertEqual(status, 201, receipt)
        status, job = self.request('/api/runs', {'capture_id': receipt['capture_id']})
        self.assertEqual(status, 202, job)
        path = '/api/runs/' + job['run_id']
        deadline = time.monotonic() + 60
        while self.request(path + '/status')[1]['status'] == 'running':
            self.assertLess(time.monotonic(), deadline, 'analysis timed out')
            time.sleep(.02)
        status, view = self.request(path)
        self.assertEqual(status, 200, view)
        self.assertEqual(view['job']['status'], 'ready', view['job'])
        return view

    def findings(self, view):
        result = view['network_review']
        self.assertEqual(result['status'], 'verified', result)
        self.assertEqual(set(result['review']['outcomes']), set(NETWORK_RULES['rules']))
        return {name: outcome['candidates'] for name, outcome in result['review']['outcomes'].items()}

    def test_port_scan_without_ftp_traffic_is_reported_for_review(self):
        view = self.analyse(port_scan())
        self.assertEqual(view['incidents'], [])
        self.assertIsNone(view['investigation'])
        found = self.findings(view)
        finding, = found.pop('N03')
        self.assertEqual(found, dict.fromkeys(found, []))
        capture_id = view['capture_evidence']['capture']['capture_id']
        self.assertEqual((finding['source'], finding['destination'], finding['protocol']),
                         (dict(ip=SCANNER, port=None), dict(ip=TARGET, port=None), 'TCP'))
        self.assertEqual(finding['observed_value'], 20)
        self.assertEqual(finding['evidence_refs'], [f'{capture_id}#packet={n}' for n in range(1, 21)])
        self.assertEqual((finding['status'], finding['severity']), ('NEEDS_REVIEW', None))
        self.assertTrue(finding['limitations'])
        review = view['network_review']['review']
        self.assertEqual(review['configuration'], NETWORK_RULES)
        self.assertEqual((review['run_id'], review['capture_id']), (view['job']['run_id'], capture_id))
        self.assertEqual(view['job']['network_review'], dict(status='published', configuration=NETWORK_RULES))
        self.assertNotIn(str(self.workspace), json.dumps(view))

    def test_scan_below_the_threshold_is_not_reported(self):
        self.assertEqual(set(map(len, self.findings(self.analyse(port_scan(19))).values())), {0})

    def test_host_sweep_and_packet_flood_are_reported(self):
        sweep = pcap([syn(index, target=f'198.51.100.{index + 1}', port=22) for index in range(20)])
        finding, = self.findings(self.analyse(sweep))['HOST_SWEEP']
        self.assertEqual((finding['source'], finding['destination']), (dict(ip=SCANNER, port=None), None))
        flood = pcap([syn(index, source=f'203.0.113.{index % 100 + 1}', port=80) for index in range(1000)],
                     step=MILLISECOND // 10)
        found = self.findings(self.analyse(flood))
        finding, = found['N04']
        self.assertEqual((finding['source'], finding['destination'], finding['observed_value']),
                         (None, dict(ip=TARGET, port=None), 1000))
        self.assertEqual((found['N03'], found['HOST_SWEEP']), ([], []))
        request, = found['SYN_FLOOD']
        self.assertEqual((request['source'], request['destination'], request['observed_value']),
                         (None, dict(ip=TARGET, port=None), 300))

    def test_stealth_scan_and_remote_login_attempts_are_reported(self):
        probes = pcap([ETH / IP(src=SCANNER, dst=TARGET) / TCP(sport=40000 + index, dport=20 + index, flags='FPU')
                       for index in range(5)])
        found = self.findings(self.analyse(probes))
        finding, = found.pop('STEALTH_SCAN')
        self.assertEqual((finding['source'], finding['destination'], finding['observed_value']),
                         (dict(ip=SCANNER, port=None), dict(ip=TARGET, port=None), 5))
        self.assertEqual(found, dict.fromkeys(found, []))
        attempts = pcap([syn(index, port=22) for index in range(10)], step=1000 * MILLISECOND)
        found = self.findings(self.analyse(attempts))
        finding, = found.pop('LOGIN_PORT_BURST')
        self.assertEqual((finding['source'], finding['destination'], finding['observed_value']),
                         (dict(ip=SCANNER, port=None), dict(ip=TARGET, port=None), 10))
        self.assertEqual(found, dict.fromkeys(found, []))
        self.assertEqual(set(map(len, self.findings(self.analyse(pcap([syn(index, port=22) for index in range(9)]))).values())), {0})

    def test_ftp_incident_workflow_is_unchanged_and_reports_every_rule(self):
        frames = conversation([530] * 5)
        body = capture(frames, [int(float(frame.time) * 1_000_000) * 1000 for frame in frames], scale=1000)
        view = self.analyse(body)
        self.assertEqual(len(view['incidents']), 1)
        self.assertEqual(len(view['investigation']['alerts']), 1)
        self.assertEqual(set(map(len, self.findings(view).values())), {0})
        outcomes = view['network_review']['review']['outcomes']
        self.assertEqual(outcomes['N04']['status'], 'evaluated')
        # Packets alone cannot confirm a connection start, and the view must say so.
        self.assertEqual(outcomes['CONNECTION_RATE']['status'], 'insufficient_evidence')
        self.assertTrue(outcomes['CONNECTION_RATE']['limitations'])

    def test_changed_review_file_is_never_shown(self):
        view = self.analyse(port_scan())
        path = '/api/runs/' + view['job']['run_id']
        stored = self.workspace / view['job']['run_id'] / 'network-review-v1.json'
        record = json.loads(stored.read_bytes())
        record['outcomes']['N03']['candidates'] = []
        stored.write_bytes(json.dumps(record).encode())
        status, changed = self.request(path)
        self.assertEqual((status, changed['network_review']), (200, dict(status='unverified')))
        stored.unlink()
        self.assertEqual(self.request(path)[1]['network_review'], dict(status='unverified'))

    def test_verified_review_is_reused_only_while_nothing_changed(self):
        view = self.analyse(port_scan())
        path = '/api/runs/' + view['job']['run_id']
        stored = self.workspace / view['job']['run_id'] / 'network-review-v1.json'
        original = stored.read_bytes()
        with patch.object(network_review, 'load', wraps=network_review.load) as replay:
            for _ in range(3):
                self.assertEqual(self.request(path)[1]['network_review'], view['network_review'])
            self.assertEqual(replay.call_count, 0)
            stored.write_bytes(original + b' ')
            self.assertEqual(self.request(path)[1]['network_review'], dict(status='unverified'))
            self.assertEqual(replay.call_count, 1)
            stored.write_bytes(original)
            self.assertEqual(self.request(path)[1]['network_review'], view['network_review'])
            self.assertEqual(replay.call_count, 2)
            self.assertEqual(self.request(path)[1]['network_review'], view['network_review'])
            self.assertEqual(replay.call_count, 2)
            with self.service.lock:
                job = self.service._read(view['job']['run_id'])
                job['network_review']['configuration']['rules']['N03']['min_ports'] = 19
                self.service._write(job)
            self.assertEqual(self.request(path)[1]['network_review'], dict(status='unverified'))
            self.assertEqual(replay.call_count, 3)

    def test_failed_rule_run_keeps_the_analysis_and_is_not_a_clean_result(self):
        with patch.object(network_review, 'publish', side_effect=ValueError('synthetic failure')):
            view = self.analyse(port_scan())
        self.assertEqual(view['network_review'], dict(status='unavailable'))
        self.assertEqual(view['job']['network_review'], dict(status='unavailable'))
        self.assertFalse((self.workspace / view['job']['run_id'] / 'network-review-v1.json').exists())

    def test_run_saved_before_the_rules_were_connected_has_no_review(self):
        view = self.analyse(port_scan())
        with self.service.lock:
            job = self.service._read(view['job']['run_id'])
            del job['network_review']
            self.service._write(job)
        self.assertIsNone(self.request('/api/runs/' + view['job']['run_id'])[1]['network_review'])


    def test_review_is_replayed_again_after_a_restart(self):
        view = self.analyse(port_scan())
        self.service.close()
        restarted = DemoService(self.workspace, storage_limits={'max_captures': 10})
        self.addCleanup(restarted.close)
        again = restarted.view(view['job']['run_id'])
        self.assertEqual(again['network_review'], view['network_review'])
        self.assertEqual(len(again['network_review']['review']['outcomes']['N03']['candidates']), 1)


if __name__ == '__main__':
    unittest.main()
