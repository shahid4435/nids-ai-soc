"""Audit installed extractor semantics with known packets; no model or traffic.

This is not a Java/Python parity certification. Findings identify prerequisites
for comparing the training extractor against Python CICFlowMeter 0.5.0.
"""

import argparse
from datetime import datetime, timezone
from importlib.metadata import version
import inspect
import json
from pathlib import Path

import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from cicflowmeter.flow import Flow
from cicflowmeter.features.context import PacketDirection
from cicflowmeter import constants
import convert_features_checked as adapter


def packet(timestamp, flags='A', payload=b'', ethernet=True):
    network = IP(src='192.0.2.1', dst='192.0.2.2') / TCP(sport=40000, dport=21, flags=flags)
    if payload:
        network /= Raw(payload)
    # Serialize/reparse to populate explicit lengths and header sizes.
    frame = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') / network
    result = Ether(bytes(frame)) if ethernet else IP(bytes(network))
    result.time = timestamp
    return result


def extract(packets):
    flow = Flow(packets[0], PacketDirection.FORWARD)
    for item in packets[1:]:
        flow.add_packet(item, PacketDirection.FORWARD)
    return flow.get_data(), flow


def audit():
    if version('cicflowmeter') != '0.5.0':
        raise ValueError('Review audit expectations for this extractor version')
    checks = []

    def check(name, observed, expected, meaning):
        checks.append(dict(check=name, observed=observed, expected=expected,
                           passed=observed == expected, interpretation=meaning))

    packets = [packet(0, payload=b'abcd'), packet(2, payload=b'abcdef')]
    data, _ = extract(packets)
    features, _, rejected = adapter.convert(pd.DataFrame([data]), [n for n, _ in adapter.FEATURE_MAP])
    check('duration_unit_conversion', float(features.iloc[0]['Flow Duration']), 2_000_000,
          'Known two-second duration converts to microseconds.')
    check('packet_rate_unchanged', float(features.iloc[0]['Flow Packets/s']), 1,
          'Two packets over two seconds retain a per-second rate.')
    check('adapter_valid_row', (len(features), len(rejected)), (1, 0),
          'Schema validity alone does not establish feature semantics.')
    network_data, _ = extract([packet(0, payload=b'abcd', ethernet=False),
                               packet(2, payload=b'abcdef', ethernet=False)])
    check('link_layer_length_delta', data['totlen_fwd_pkts'] - network_data['totlen_fwd_pkts'], 28,
          'Identical IP/TCP data gains 14 bytes per packet with Ethernet framing.')
    check('whole_packet_length', data['totlen_fwd_pkts'], sum(len(p) for p in packets),
          'The length feature includes captured headers, not just TCP payload.')
    cwr, _ = extract([packet(0, 'C'), packet(1)])
    urg, _ = extract([packet(0, 'U'), packet(1)])
    check('cwr_bit_count', cwr['cwr_flag_count'], 1,
          'One actual TCP CWR flag should count once if this field represents CWR.')
    check('urg_is_not_cwr', urg['cwr_flag_count'], 0,
          'URG alone should not count as CWR; installed field aliases forward URG.')
    gap = constants.ACTIVE_TIMEOUT + constants.CLUMP_TIMEOUT + 10
    idle, flow = extract([packet(0), packet(1), packet(1 + gap), packet(2 + gap)])
    check('idle_gap_recorded', bool(flow.idle), True,
          'A gap above configured active/clump thresholds should produce idle evidence; '
          'this probes Flow.add_packet directly, not session expiration.')
    return checks, dict(ethernet_total=data['totlen_fwd_pkts'],
                        ip_total=network_data['totlen_fwd_pkts'], tcp_payload_total=10,
                        idle_gap_seconds=gap, idle_max=idle['idle_max'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('ml/results/extractor_semantics'))
    args = parser.parse_args()
    checks, observations = audit()
    output = args.output / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output.mkdir(parents=True, exist_ok=False)
    sources = [Path(__file__), Path(adapter.__file__), Path(inspect.getfile(Flow))]
    report = dict(status='not_validated_for_ml_integration', extractor_version=version('cicflowmeter'),
                  checks=checks, observations=observations,
                  passed=sum(c['passed'] for c in checks), total=len(checks),
                  source_sha256={str(p): adapter.sha256(p) for p in sources},
                  limitations=['No reference Java extractor or paired reference features tested.',
                               'In-memory synthetic packets; no capture/session boundary validation.',
                               'No representative benign FTP PCAP labels available in inspected project data.',
                               'No model loaded, trained, or modified.'])
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    notes = ['# Extractor semantic audit', '',
             'ML integration remains unvalidated. These are local diagnostic observations,',
             'not proof of parity with the CICIDS2017 training extractor.', '',
             '| Check | Observed | Expected | Result |', '| --- | --- | --- | --- |']
    for item in checks:
        notes.append(f"| {item['check']} | {item['observed']} | {item['expected']} | "
                     f"{'PASS' if item['passed'] else 'MISMATCH'} |")
        print(f"{'PASS' if item['passed'] else 'MISMATCH'} {item['check']}: {item['observed']}")
    notes += ['', *[c['interpretation'] + '\n' for c in checks],
              'Next: obtain the reference extractor/version and run both extractors on',
              'identical packet fixtures before selecting a compatible extraction pipeline.',
              'Do not repair individual columns and declare parity: lengths, headers,',
              'flags, subflows, idle/active times and flow boundaries need comparison.',
              'Representative labelled benign/attack captures are also required for field evaluation.']
    (output / 'report.md').write_text('\n'.join(notes) + '\n')
    print('Saved:', output)
    # This command is a diagnostic report; mismatches are recorded, not hidden.


if __name__ == '__main__':
    main()
