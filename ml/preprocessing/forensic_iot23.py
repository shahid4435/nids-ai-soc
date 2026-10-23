"""Read-only failure analysis of existing IoT-23 associations; never relabels.

Categories describe observable graph/check failures, not reconstructed Zeek
connections. Fragment witnesses are first fragments only, never reassembled.
"""

import argparse
from array import array
from collections import Counter, defaultdict
import ipaddress
import json
from pathlib import Path
import struct
import tempfile

from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.validate_iot23 import read_labels, validate


def category(link):
    """Disjoint failure signatures, ordered by graph ambiguity before checks."""
    if link['strong_one_to_one_publisher_link']:
        return 'strong'
    candidates = link['candidates']
    if not candidates:
        return 'unmatched'
    if link['status'] == 'conflicting':
        return 'conflicting'
    if len(candidates) > 1:
        if any(c['source_degree'] > 1 for c in candidates):
            return 'ambiguous_many_to_many'
        if any(c['original_fields']['orig_pkts'] == c['original_fields']['resp_pkts'] == '0' for c in candidates):
            return 'ambiguous_includes_zero_counter_records'
        if len(candidates) > 2:
            return 'ambiguous_multiple_connections'
        unset = sum(c['checks']['duration_unset'] for c in candidates)
        return ('ambiguous_two_known_intervals', 'ambiguous_interval_and_unknown',
                'ambiguous_two_unknown_durations')[unset]
    c = candidates[0]
    if c['source_degree'] > 1:
        return 'unique_publisher_connection_spans_native_windows'
    if c['checks']['duration_unset']:
        return 'unique_unknown_duration_not_verified_single_packet'
    if not c['checks']['packet_and_ip_byte_counts_equal']:
        return 'unique_counter_and_timing_disagreement'
    return 'unique_timing_only_disagreement'


def tuple_key(flow):
    return (flow['protocol'], *sorted(((flow['source']['ip'], flow['source']['port']),
                                      (flow['destination']['ip'], flow['destination']['port']))))


def fragment_first(data, linktype):
    """Return explicit first-fragment tuple only; later fragments lack ports."""
    offset = 14 if linktype == 1 else 16
    if len(data) < offset + 20 or data[offset-2:offset] != b'\x08\x00':
        return None
    ihl = (data[offset] & 15) * 4
    frag = struct.unpack_from('!H', data, offset + 6)[0]
    if data[offset] >> 4 != 4 or ihl < 20 or len(data) < offset + ihl + 4:
        return None
    if not frag & 0x2000 or frag & 0x1fff or data[offset + 9] not in (6, 17):
        return None
    src = str(ipaddress.ip_address(data[offset+12:offset+16]))
    dst = str(ipaddress.ip_address(data[offset+16:offset+20]))
    ports = struct.unpack_from('!HH', data, offset + ihl)
    key = (data[offset+9], *sorted(((src, ports[0]), (dst, ports[1]))))
    return key, struct.unpack_from('!H', data, offset+4)[0]


def checksum_valid(data):
    """Internet one's-complement checksum, including the stored checksum."""
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('!' + 'H' * (len(data)//2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total == 65535


def packet_checksums(data, offset):
    ihl = (data[offset] & 15) * 4
    length = struct.unpack_from('!H', data, offset+2)[0]
    protocol = data[offset+9]
    transport = data[offset+ihl:offset+length]
    if protocol == 17:
        transport = transport[:struct.unpack_from('!H', transport, 4)[0]]
    absent = protocol == 17 and transport[6:8] == b'\x00\x00'
    pseudo = data[offset+12:offset+20] + struct.pack('!BBH', 0, protocol, len(transport))
    return dict(ip_checksum_valid=checksum_valid(data[offset:offset+ihl]),
                transport_checksum_valid=None if absent else checksum_valid(pseudo+transport))


def analyze(base):
    base = Path(base)
    pcap = base / 'pcap/2018-12-21-15-50-14-192.168.1.195.pcap'
    labels = base / 'labels/conn.log.labeled'
    run = base / 'validation/native-integration-flows-v1'
    saved = base / 'validation/label-linkage-v1/flow_label_links.jsonl'
    paths = [pcap, labels, run/'manifest.json', run/'flows.jsonl', run/'features.csv',
             saved, base/'metadata/provenance.json']
    hashes = {str(p): file_sha256(p) for p in paths}
    # Reuse full graph and raw packet verification instead of trusting old flags.
    with tempfile.TemporaryDirectory(prefix='iot23-forensic-') as tmp:
        validated = validate(pcap, labels, run, run, base/'metadata/provenance.json', Path(tmp)/'links')
        if file_sha256(Path(tmp)/'links/flow_label_links.jsonl') != hashes[str(saved)]:
            raise ValueError('Saved associations differ from revalidated evidence')
    with (run/'flows.jsonl').open() as stream:
        flows = [json.loads(line) for line in stream]
    with saved.open() as stream:
        links = {x['flow_id']: x for x in map(json.loads, stream)}
    official, _, _ = read_labels(labels)
    owner = array('I', [0]) * (validated['native_extraction']['packets_read']+1)
    packets = [[] for _ in flows]
    windows = defaultdict(list)
    for i, f in enumerate(flows):
        windows[tuple_key(f)].append(i)
        for start, end in f['packet_ranges']:
            for ordinal in range(start, end+1):
                owner[ordinal] = i+1
    fragments = [[] for _ in flows]
    fragment_total = 0
    for ordinal, ts, linktype, data, truncated in native.records(pcap, {}):
        if owner[ordinal]:
            packet, _ = native.decode(data, linktype)
            src, _, _, size, _, flags = packet
            offset = 14 if linktype == 1 else 16
            ihl = (data[offset] & 15) * 4
            seq = struct.unpack_from('!I', data, offset+ihl+4)[0] if packet[2] == 6 else None
            packets[owner[ordinal]-1].append(dict(packet=ordinal, epoch_ns=ts, source=list(src),
                ip_bytes=size, tcp_flags=flags, tcp_sequence=seq, **packet_checksums(data, offset)))
        elif not truncated and (first := fragment_first(data, linktype)):
            fragment_total += 1
            key, ip_id = first
            for i in windows.get(key, ()):
                if flows[i]['start_epoch_ns'] <= ts <= flows[i]['end_epoch_ns']:
                    fragments[i].append(dict(packet=ordinal, epoch_ns=ts, ip_id=ip_id))
    counts, tags, examples, signatures = Counter(), Counter(), {}, Counter()
    category_tags, category_protocols = defaultdict(Counter), defaultdict(Counter)
    category_flow_ids, source_flows = defaultdict(list), defaultdict(list)
    strong_audit = Counter()
    for i, f in enumerate(flows):
        link = links[f['flow_id']]
        cat = category(link)
        counts[cat] += 1
        candidates = link['candidates']
        for c in candidates:
            source_flows[c['uid']].append(f['flow_id'])
        facts = packets[i]
        syn_sequences = {p['tcp_sequence'] for p in facts if p['tcp_flags'] & 2 and not p['tcp_flags'] & 16}
        syn_times = [p['epoch_ns'] for p in facts if p['tcp_flags'] & 2 and not p['tcp_flags'] & 16]
        timing_known = [c for c in candidates if not c['checks']['duration_unset']]
        flags = dict(first_fragments_same_tuple_in_window=bool(fragments[i]),
                     multiple_syn_sequence_numbers=len(syn_sequences)>1,
                     syn_after_fin_or_rst=any(p['tcp_flags'] & 5 and any(t>p['epoch_ns'] for t in syn_times) for p in facts),
                     includes_zero_counter_record=any(c['original_fields']['orig_pkts']==c['original_fields']['resp_pkts']=='0' for c in candidates),
                     publisher_record_shared=any(c['source_degree']>1 for c in candidates),
                     known_end_difference_at_most_one_microsecond=any(0 < abs(c['checks']['end_delta_ns']) <= 1000 for c in timing_known),
                     publisher_missed_bytes_nonzero=any(c['original_fields']['missed_bytes'] not in ('-', '0') for c in candidates),
                     invalid_transport_checksum=any(p['transport_checksum_valid'] is False for p in facts),
                     invalid_ip_checksum=any(not p['ip_checksum_valid'] for p in facts),
                     official_history_checksum_marker=any('c' in c['original_fields']['history'].lower() for c in candidates))
        summed = [0,0,0,0]
        for c in candidates:
            r = c['original_fields']
            values = [None if r[n]=='-' else int(r[n]) for n in ('orig_pkts','resp_pkts','orig_ip_bytes','resp_ip_bytes')]
            if c['direction']=='reverse':
                values = [values[1], values[0], values[3], values[2]]
            summed = [None if a is None or b is None else a+b for a,b in zip(summed,values)]
        native_counts = [f['features'][n] for n in ('fwd_packets','bwd_packets','fwd_ip_bytes','bwd_ip_bytes')]
        flags['sum_candidate_counters_equals_native'] = summed == native_counts
        bad_counts = [0,0,0,0]
        for p in facts:
            if p['transport_checksum_valid'] is False:
                direction = 0 if p['source']==[f['source']['ip'],f['source']['port']] else 1
                bad_counts[direction] += 1
                bad_counts[direction+2] += p['ip_bytes']
        flags['counter_shortfall_equals_invalid_checksum_packets'] = (
            any(bad_counts) and None not in summed and [a-b for a,b in zip(native_counts,summed)] == bad_counts)
        category_tags[cat].update(k for k,v in flags.items() if v)
        category_protocols[cat][str(f['protocol'])] += 1
        if cat == 'strong':
            strong_audit.update(k for k,v in flags.items() if v)
        else:
            tags.update(k for k,v in flags.items() if v)
            signatures[(link['status'], f['protocol'])] += 1
        diagnostic = dict(flow_id=f['flow_id'], category=cat, protocol=f['protocol'],
                          candidate_count=len(candidates), evidence_tags=flags)
        if cat != 'strong':
            category_flow_ids[cat].append(f['flow_id'])
        example_key = cat + ':' + str(f['protocol'])
        if f['source']['port'] == 0:
            example_key += ':source-port-zero'
        if cat == 'unique_counter_and_timing_disagreement' and (f['features']['fwd_tcp_flag_or'] | f['features']['bwd_tcp_flag_or']) & 4:
            example_key += ':rst-observed'
        if example_key not in examples:
            # Bound large candidate sets: first, second and final source rows.
            picked = candidates if len(candidates)<=3 else [candidates[0], candidates[1], candidates[-1]]
            details = []
            for c in picked:
                r = c['original_fields']
                expected = [f['features'][n] for n in ('fwd_packets','bwd_packets','fwd_ip_bytes','bwd_ip_bytes')]
                if c['direction']=='reverse':
                    expected = [expected[1],expected[0],expected[3],expected[2]]
                observed = [int(r[n]) if r[n]!='-' else None for n in ('orig_pkts','resp_pkts','orig_ip_bytes','resp_ip_bytes')]
                source_end = next(r['end'] for r in official if r['raw']['uid']==c['uid'])
                details.append(dict(c, native_minus_official_counters=[a-b if b is not None else None for a,b in zip(expected,observed)],
                    official_end_packet_witnesses=[p for p in facts if p['epoch_ns']==source_end][:2]))
            witnesses = [p for p in facts if p['tcp_flags'] & 7]
            examples[example_key] = dict(diagnostic, native_flow=f, publisher_records=details,
                publisher_records_omitted=len(candidates)-len(picked),
                invalid_checksum_directional_counters=bad_counts,
                packet_witnesses=(facts[:2]+witnesses[:6]+[p for p in facts if p['transport_checksum_valid'] is False][:2]+facts[-2:]),
                first_fragment_witnesses=fragments[i][:3])
    raw_without_uid = Counter(tuple((k,v) for k,v in r['raw'].items() if k!='uid') for r in official)
    intervals = defaultdict(list)
    for r in official:
        intervals[(r['key'][2], *sorted(r['key'][:2]))].append(r)
    overlaps, point_duplicates = 0, 0
    for rows in intervals.values():
        rows.sort(key=lambda r:(r['start'],r['data_row']))
        for i,a in enumerate(rows):
            for b in rows[i+1:]:
                if b['start'] > (a['end'] if a['end'] is not None else a['start']):
                    break
                if a['end'] is not None and b['end'] is not None:
                    overlaps += 1
                if a['start']==b['start']:
                    point_duplicates += 1
    if any(file_sha256(p)!=h for p,h in hashes.items()):
        raise ValueError('Evidence changed during forensic analysis')
    return dict(schema_version='nids-iot23-linkage-forensics-v1', inputs_sha256=hashes,
        analyzer_sha256=file_sha256(__file__), saved_links_revalidated_byte_identical=True,
        total_native_flows=len(flows), categories=dict(sorted(counts.items())),
        category_protocol_counts=dict(category_protocols), category_evidence_tags=dict(category_tags),
        nonstrong_overlapping_evidence_tags=dict(tags), strong_subset_overlapping_evidence_tags=dict(strong_audit),
        failures_by_status_protocol={f'{s}:{p}':n for (s,p),n in signatures.items()},
        official_graph=dict(duplicate_uid_extras=len(official)-len({r['raw']['uid'] for r in official}),
            duplicate_full_record_excluding_uid_extras=sum(n-1 for n in raw_without_uid.values()),
            same_tuple_known_interval_overlapping_pairs=overlaps,
            same_tuple_equal_start_pairs=point_duplicates,
            multiple_native_windows=[dict(uid=k,native_flow_ids=v) for k,v in sorted(source_flows.items()) if len(v)>1]),
        total_first_fragments_with_transport_tuple=fragment_total,
        packet_checksums=dict(accepted_packets=sum(map(len,packets)),
            invalid_transport=sum(p['transport_checksum_valid'] is False for ps in packets for p in ps),
            invalid_ipv4=sum(not p['ip_checksum_valid'] for ps in packets for p in ps)),
        examples=examples, failure_flow_ids=dict(category_flow_ids),
        strong_links=validated['strong_one_to_one_flows'], strong_labels=validated['strong_publisher_label_counts'],
        subset_decision='defensible_selected_publisher_labelled_subset_for_dataset_preparation',
        full_scenario_decision='requires_further_validation',
        interpretation_limits=[
            'Failure categories describe candidate graph and exact checks, not new connection memberships.',
            'Equal summed counters do not prove packet membership and never authorize merging or label transfer.',
            'Checksum failure is a captured-byte fact; cause such as offloading or corruption is not established.',
            'First-fragment tuple/time checks do not reassemble or assign non-initial fragments.',
            'Original Zeek version/configuration is not reconstructed; documentation explains semantics only.',
            'Selected strong subset has one capture group and is not a generalisation or training-readiness claim.'],
        minimum_next_validation=[
            'For subset-only preparation: freeze a separate release manifest of existing strong flow IDs and official source references; retain exclusions and selection bias.',
            'Before training: obtain independently verified capture groups with benign/attack coverage and group-separated partitions.',
            'Only if expanding beyond the strict subset: validate Zeek-compatible connection/time/checksum handling against packet memberships without merging publisher labels.',
            'Only if including fragmented traffic: independently validate fragment reassembly and original publisher connection correspondence.'],
        labels_created=False, training_ready=False, historical_pcap_ml_status='pcap_unvalidated')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    result = analyze(args.scenario)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write('\n')


if __name__ == '__main__':
    main()
