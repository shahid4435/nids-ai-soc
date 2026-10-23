"""Compare a pinned upstream Java feature core with Python on identical fixtures.

Requires an official CICFlowMeter checkout and Commons Math 3.5 JAR.
Bypasses native PCAP parsing/flow segmentation; not full extractor parity.
"""

import argparse
from datetime import datetime, timezone
from importlib.metadata import version
import json
import math
from pathlib import Path
import subprocess

import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap
from cicflowmeter.flow import Flow
from cicflowmeter.features.context import PacketDirection
import convert_features_checked as adapter

REVISION = '98a5ebad0df579cc8b43eedd3421b3ae87699901'


def fixtures():
    # seconds, direction, payload bytes, flags, TCP options
    return {
        'lengths': [(0, 'F', 4, 'A', []), (2, 'F', 6, 'A', [])],
        'bidirectional': [(0, 'F', 4, 'A', []), (1, 'B', 8, 'A', []), (2, 'F', 6, 'A', [])],
        'cwr_only': [(0, 'F', 0, 'C', []), (1, 'F', 0, 'A', [])],
        'urg_only': [(0, 'F', 0, 'U', []), (1, 'F', 0, 'A', [])],
        'idle_gap': [(0, 'F', 1, 'A', []), (1, 'F', 1, 'A', []),
                     (17, 'F', 1, 'A', []), (18, 'F', 1, 'A', [])],
        'tcp_options': [(0, 'F', 4, 'A', [('Timestamp', (1, 0))]),
                        (1, 'F', 6, 'A', [('Timestamp', (2, 0))])],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--math-jar', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=Path('ml/results/reference_core_comparison'))
    args = parser.parse_args()
    revision = subprocess.check_output(['git', '-C', str(args.reference), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != REVISION or version('cicflowmeter') != '0.5.0':
        parser.error('Reference revision or Python version differs from reviewed versions')
    if subprocess.check_output(['git', '-C', str(args.reference), 'status', '--porcelain'], text=True).strip():
        parser.error('Reference checkout must be unmodified')
    output = (args.output / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')).resolve()
    output.mkdir(parents=True, exist_ok=False)
    classes = output / 'classes'
    classes.mkdir()
    source = args.reference / 'src/main/java/cic/cs/unb/ca/jnetpcap'
    names = ['BasicFlow.java', 'BasicPacketInfo.java', 'IdGenerator.java', 'DateFormatter.java']
    inputs = [source / name for name in names]
    harness = Path(__file__).parent / 'reference/CompareFlow.java'
    jnet = args.reference / 'jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar'
    classpath = ':'.join(str(p.resolve()) for p in (args.math_jar, jnet))
    subprocess.run(['javac', '-cp', classpath, '-d', str(classes),
                    *map(str, inputs), str(harness)], check=True, timeout=60)
    results = []
    hashes = {}
    for name, specifications in fixtures().items():
        packets, directions, rows = [], [], []
        for seconds, direction, length, flags, options in specifications:
            forward = direction == 'F'
            src, dst = ('192.0.2.1', '192.0.2.2') if forward else ('192.0.2.2', '192.0.2.1')
            packet = (Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                      IP(src=src, dst=dst) / TCP(sport=40000 if forward else 21,
                          dport=21 if forward else 40000, flags=flags, options=options) / Raw(b'x' * length))
            packet = Ether(bytes(packet))
            packet.time = 1767225600 + seconds
            packets.append(packet)
            directions.append(PacketDirection.FORWARD if forward else PacketDirection.REVERSE)
            # Match upstream PacketReader: TCP payload length and TCP header length.
            rows.append('\t'.join(map(str, [direction, int(packet.time * 1000000),
                        len(bytes(packet[TCP].payload)), packet[TCP].dataofs * 4,
                        int(packet[TCP].flags), packet[TCP].window])))
        pcap, tsv = output / (name + '.pcap'), output / (name + '.tsv')
        wrpcap(str(pcap), packets)
        tsv.write_text('\n'.join(rows) + '\n')
        hashes[name] = dict(pcap=adapter.sha256(pcap), metadata=adapter.sha256(tsv))
        flow = Flow(packets[0], directions[0])
        for packet, direction in zip(packets[1:], directions[1:]):
            flow.add_packet(packet, direction)
        features, _, rejected = adapter.convert(pd.DataFrame([flow.get_data()]), [n for n, _ in adapter.FEATURE_MAP])
        if len(rejected) or len(features) != 1:
            raise ValueError('Fixture conversion rejected')
        java = subprocess.check_output(['java', '-cp', str(classes) + ':' + classpath,
                                        'CompareFlow', str(tsv)], text=True, timeout=30)
        (output / (name + '_java.tsv')).write_text(java)
        features.to_csv(output / (name + '_python.csv'), index=False)
        for line in java.splitlines():
            feature, value = line.split('\t')
            reference, observed = float(value), float(features.iloc[0][feature])
            results.append(dict(fixture=name, feature=feature, java=reference, python=observed,
                                matches=math.isclose(reference, observed, rel_tol=1e-9, abs_tol=1e-9)))
    report = dict(reference_revision=revision, python_version=version('cicflowmeter'),
                  matching=sum(r['matches'] for r in results), total=len(results), comparisons=results,
                  fixture_hashes=hashes,
                  source_hashes={str(p): adapter.sha256(p) for p in
                                 [*inputs, source / 'PacketReader.java', harness, Path(__file__),
                                  Path(adapter.__file__), args.math_jar, jnet]},
                  status='incompatible_with_pinned_reference_core' if any(not r['matches'] for r in results)
                         else 'tested_core_features_match_only',
                  limitations=['Exact CICIDS2017 generation revision remains unknown.',
                               '13 feature comparisons per fixture, not all 78 model features.',
                               'Java receives packet metadata via harness; native PCAP parsing and flow segmentation untested.',
                               'No model loaded or retrained; no real-world accuracy estimate.'])
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    notes = ['# Pinned Java / Python feature-core comparison', '',
             f'Reference revision: `{revision}`. Python CICFlowMeter: 0.5.0.', '',
             f"{report['matching']}/{report['total']} feature comparisons match.", '',
             '| Fixture | Feature | Java | Python |', '| --- | --- | ---: | ---: |']
    notes += [f"| {r['fixture']} | {r['feature']} | {r['java']} | {r['python']} |"
              for r in results if not r['matches']]
    notes += ['', *report['limitations'], '',
              'Do not integrate the current feature adapter as a validated predictor.',
              'Reference: https://github.com/ahlashkari/CICFlowMeter/tree/' + revision,
              'Dataset provenance: https://www.unb.ca/cic/datasets/ids-2017.html']
    (output / 'report.md').write_text('\n'.join(notes) + '\n')
    print(f"{report['matching']}/{report['total']} comparisons match; {report['status']}")
    print('Saved:', output)


if __name__ == '__main__':
    main()
