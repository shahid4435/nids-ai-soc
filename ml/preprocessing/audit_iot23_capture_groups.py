"""Read-only capture/group and class-coverage audit of existing IoT-23 links.

Exact byte/vector equality is reported, never used to merge or relabel flows.
This module does not create a training split or load a model.
"""

import argparse
from array import array
from collections import Counter,defaultdict
from itertools import combinations
import json
from pathlib import Path

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing.forensic_iot23 import category,packet_checksums
from ml.preprocessing.iot23_annotations import read_for_linkage
from ml.preprocessing.validate_iot23 import compare
from ml.preprocessing.validate_unsw_capture import _manifest,_check_flow


def split_coverage(groups):
    """Both explicit source classes are required in every proposed partition."""
    missing={name:[label for label in ('Benign','Malicious') if counts.get(label,0)==0]
             for name,counts in groups.items()}
    return dict(both_classes_in_every_group=bool(groups) and not any(missing.values()),
                distinct_group_count=len(groups),minimum_three_groups_present=len(groups)>=3,
                missing_classes={name:labels for name,labels in missing.items() if labels},
                accepted_split=False,training_ready=False)


def failure_category(link):
    kind=category(link)
    if kind=='unique_counter_and_timing_disagreement':
        flags=link['candidates'][0]['checks']
        if flags['start_epoch_equal'] and flags['end_epoch_equal']:
            return 'unique_directional_counter_disagreement_exact_timing'
    return kind


def feature_key(flow,ignore_duration=False):
    return tuple(flow['features'][name] for name in native.FEATURES
                 if not(ignore_duration and name=='duration_seconds'))


def _pair(left,right):
    a,b=left['summary'],right['summary']
    shared_bytes=left['raw_packets'].keys() & right['raw_packets'].keys()
    shared_timed=left['timed_packets'] & right['timed_packets']
    shared_sequences=left['sequences'].keys() & right['sequences'].keys()
    def vectors(coarse):
        first,second=defaultdict(list),defaultdict(list)
        for group,target in ((left,first),(right,second)):
            for flow in group['flows']:
                if flow['flow_id'] in group['strong_labels']:
                    target[feature_key(flow,coarse)].append(flow['flow_id'])
        shared=first.keys() & second.keys()
        label_pairs=Counter()
        for key in shared:
            for a in {left['strong_labels'][f] for f in first[key]}:
                for b in {right['strong_labels'][f] for f in second[key]}:
                    label_pairs[a+'|'+b]+=1
        examples=[]
        for key in sorted(shared)[:3]:
            examples.append(dict(vector=list(key),left_flow_ids=first[key][:2],right_flow_ids=second[key][:2],
                left_source_labels=sorted({left['strong_labels'][f] for f in first[key]}),
                right_source_labels=sorted({right['strong_labels'][f] for f in second[key]})))
        return dict(shared_vector_count=len(shared),left_flows=sum(len(first[k]) for k in shared),
            right_flows=sum(len(second[k]) for k in shared),source_label_pair_vector_counts=dict(label_pairs),examples=examples)
    return dict(left=a['scenario_id'],right=b['scenario_id'],
        capture_sha256_equal=a['capture_sha256']==b['capture_sha256'],
        capture_time_intervals_overlap=not(a['last_epoch_ns']<b['first_epoch_ns'] or b['last_epoch_ns']<a['first_epoch_ns']),
        exact_timestamp_linktype_packet_byte_matches=len(shared_timed),
        exact_packet_bytes_ignoring_timestamp=dict(unique_byte_sequences=len(shared_bytes),
            left_packet_occurrences=sum(left['raw_packets'][k] for k in shared_bytes),
            right_packet_occurrences=sum(right['raw_packets'][k] for k in shared_bytes)),
        exact_accepted_flow_packet_sequences_ignoring_time=dict(shared_sequences=len(shared_sequences),
            left_flows=sum(left['sequences'][k] for k in shared_sequences),right_flows=sum(right['sequences'][k] for k in shared_sequences)),
        strong_nine_feature_overlap=vectors(False),strong_counter_flag_overlap_without_duration=vectors(True),
        interpretation='Equal coarse vectors/ordinary packets are collision or repeated-pattern evidence, not proof of shared capture origins; no rows filtered or split assigned')


def load_group(root):
    root=Path(root)
    pcaps=list((root/'pcap').glob('*.pcap'))
    if len(pcaps)!=1:raise ValueError('Exactly one PCAP required')
    pcap=pcaps[0]
    capture_sha=file_sha256(pcap)
    run=root/'validation/native-integration-flows-v1'
    manifest=_manifest(run,capture_sha)
    linkage=root/'validation/label-linkage-adapted-v1'
    if not linkage.exists():linkage=root/'validation/label-linkage-v1'
    report=json.loads((linkage/'validation.json').read_bytes())
    linkfile=linkage/'flow_label_links.jsonl'
    if file_sha256(linkfile)!=report['files']['flow_label_links.jsonl']:
        raise ValueError('Linkage file integrity mismatch')
    labels=root/'labels/conn.log.labeled'
    if file_sha256(labels)!=report['official_label_file_sha256']:
        raise ValueError('Original annotations changed')
    official,_,_=read_for_linkage(labels)
    by_uid={r['raw']['uid']:r for r in official}
    with (run/'flows.jsonl').open() as stream:flows=[json.loads(line) for line in stream]
    by_flow={f['flow_id']:f for f in flows}
    for flow in flows:_check_flow(flow,manifest)
    with linkfile.open() as stream:links=[json.loads(line) for line in stream]
    if {l['flow_id'] for l in links}!=set(by_flow) or len(links)!=len(flows):
        raise ValueError('Native/link inventory mismatch')
    counts,strong_labels,examples=Counter(),{},{}
    degrees=Counter(c['uid'] for link in links for c in link['candidates'])
    mal_sources=defaultdict(set)
    mal_windows=Counter()
    for link in links:
        kind=failure_category(link);counts[kind]+=1
        for candidate in link['candidates']:
            original=by_uid[candidate['uid']]
            normalized=candidate.get('normalized_fields',candidate['original_fields'])
            if normalized!=original['raw'] or candidate['line_number']!=original['line_number']:
                raise ValueError('Candidate differs from original annotation')
            if (candidate['publisher_label']!=original['raw']['label']
                    or candidate['publisher_det_label']!=original['raw']['det_label']
                    or candidate['checks']!=compare(by_flow[link['flow_id']],original,candidate['direction'])
                    or candidate['source_degree']!=degrees[candidate['uid']]):
                raise ValueError('Candidate label/checks differ from original correspondence')
            reference=f"zeek:sha256:{report['official_label_file_sha256']}#data-row={original['data_row']}"
            if candidate['source_reference']!=reference:raise ValueError('Original source reference mismatch')
            if candidate['publisher_label']=='Malicious':mal_sources[candidate['uid']].add(link['flow_id'])
        if any(c['publisher_label']=='Malicious' for c in link['candidates']):mal_windows[kind]+=1
        if kind=='strong':
            if len(link['candidates'])!=1 or not link['packet_facts_verified'] or not link['candidates'][0]['checks']['strong'] or link['candidates'][0]['source_degree']!=1:
                raise ValueError('Invalid saved strong membership')
            strong_labels[link['flow_id']]=link['linked_publisher_label']
            if strong_labels[link['flow_id']]!=link['candidates'][0]['publisher_label']:
                raise ValueError('Linked source label mismatch')
        if kind not in examples:
            examples[kind]=dict(flow=by_flow[link['flow_id']],candidate_count=len(link['candidates']),
                candidates=link['candidates'][:3],omitted_candidates=max(0,len(link['candidates'])-3))
    if dict(Counter(strong_labels.values()))!=report['strong_publisher_label_counts']:
        raise ValueError('Strong label inventory mismatch')
    owners=array('I',[0])*(manifest['packets_read']+1)
    for i,flow in enumerate(flows,1):
        for start,end in flow['packet_ranges']:
            for ordinal in range(start,end+1):
                if owners[ordinal]:raise ValueError('Overlapping packet ownership')
                owners[ordinal]=i
    # Byte tuples use actual equality, not hash-only assertions. Retaining bytes
    # also permits exact flow-sequence comparison across distinct captures.
    raw_packets,timed_packets,sequences=Counter(),set(),Counter()
    sequence_lists=[[] for _ in flows]
    checksum_windows=set()
    packet_count=0
    for ordinal,ts,linktype,data,truncated in native.records(pcap,{}):
        packet_count=ordinal
        key=(linktype,data)
        raw_packets[key]+=1
        timed_packets.add((ts,linktype,data))
        owner=owners[ordinal]
        if owner:
            sequence_lists[owner-1].append(key)
            checksum=packet_checksums(data,14 if linktype==1 else 16)
            if checksum['transport_checksum_valid'] is False:checksum_windows.add(flows[owner-1]['flow_id'])
    if packet_count!=manifest['packets_read']:raise ValueError('Capture packet inventory mismatch')
    for packets in sequence_lists:sequences[tuple(packets)]+=1
    integrity=json.loads((root/'metadata/provenance.json').read_bytes())
    if file_sha256(pcap)!=capture_sha:raise ValueError('PCAP changed while auditing')
    repeat_path=root/'validation/reproducibility.json'
    repeat_evidence=None
    if repeat_path.exists():
        repeat_evidence=json.loads(repeat_path.read_bytes())
        for check in repeat_evidence['checks']:
            if (not check['byte_identical'] or check['first_sha256']!=check['repeat_sha256']
                    or file_sha256(check['canonical_path'])!=check['first_sha256']):
                raise ValueError('Recorded extraction/linkage repeatability does not match current artifacts')
        repeat_evidence=dict(path=str(repeat_path),sha256=file_sha256(repeat_path),**repeat_evidence)
    summary=dict(scenario_id=root.name,capture_id=manifest['capture_id'],capture_sha256=capture_sha,
        first_epoch_ns=manifest['first_epoch_ns'],last_epoch_ns=manifest['last_epoch_ns'],
        packets_read=manifest['packets_read'],packets_accepted=manifest['packets_accepted'],excluded_packets=manifest['excluded_packets'],
        capture_metadata=manifest['capture_metadata'],native_flows=len(flows),official_labelled_records=len(official),
        official_source_labels=report['official_label_counts'],strong_links=len(strong_labels),
        strong_original_labels={label:Counter(strong_labels.values())[label] for label in ('Benign','Malicious')},
        ambiguous=report['native_flow_status_counts']['ambiguous'],
        nonstrong_unique=report['native_flow_status_counts']['unique_candidate']-len(strong_labels),
        unmatched=report['native_flow_status_counts']['unmatched'],conflicting=report['native_flow_status_counts']['conflicting'],
        failure_categories=dict(counts),malicious_source_uids_with_candidates=len(mal_sources),
        malicious_source_uid_candidate_degree_counts=dict(Counter(len(v) for v in mal_sources.values())),
        malicious_candidate_window_categories=dict(mal_windows),
        source_rows_with_multiple_native_windows=report['source_rows_with_multiple_native_windows'],
        source_rows_without_native_candidate=report['source_rows_without_native_candidate'],
        candidate_disagreements=report['candidate_disagreements'],
        native_windows_with_invalid_transport_checksum=len(checksum_windows),
        strong_windows_with_invalid_transport_checksum=len(checksum_windows & strong_labels.keys()),
        evidence_chain_verified=True,examples=examples,
        capture_integrity_basis=integrity.get('digest_basis','publisher capinfos SHA256 and official annotation HTTPS fingerprint'),
        acquisition_provenance=integrity,
        extraction_and_linkage_repeatability=repeat_evidence,
        independently_published_pcap_checksum_verified=integrity.get('independent_publisher_pcap_checksum_verified',
            True if integrity.get('publisher_pcap_hash_source')=='official capinfos SHA256 field; read via HTTPS' else None),
        files={str(p):file_sha256(p) for p in (pcap,labels,root/'metadata/provenance.json',run/'manifest.json',run/'flows.jsonl',linkfile,linkage/'validation.json')})
    return dict(summary=summary,flows=flows,strong_labels=strong_labels,raw_packets=raw_packets,timed_packets=timed_packets,sequences=sequences)


def audit_groups(roots):
    groups=[load_group(root) for root in roots]
    for group in groups:
        summary=group['summary']
        summary['suitability']='suitable_only_with_limitations' if summary['strong_links'] else 'unsuitable'
        summary['usable_scope']=('verified publisher-labelled Benign observations only; no trusted attack holdout'
            if summary['strong_original_labels']['Malicious']==0 else 'selected strict source-labelled subset; capture/domain and feature-overlap limits remain')
        summary['accepted_as_train_validation_test_partition']=False
    report=dict(schema_version='nids-iot23-capture-group-validation-v1',
        groups=[g['summary'] for g in groups],pairwise_independence=[_pair(a,b) for a,b in combinations(groups,2)],
        proposed_split_coverage=split_coverage({g['summary']['scenario_id']:g['summary']['strong_original_labels'] for g in groups}),
        split_created=False,model_trained=False,historical_pcap_ml_status='pcap_unvalidated',
        split_recommendation='Reject proposed Capture34/train, Capture20/validation, Capture8/test arrangement: both holdouts have zero strong Malicious links. Obtain at least two independent groups retaining verified Malicious coverage; existing benign-only groups may be supplementary after leakage review.',
        source_sha256=file_sha256(__file__),
        limitations=['single laboratory; capture separation is not broad statistical independence',
            'byte/counter comparisons are bounded replay/pattern checks, not exhaustive semantic near-duplicate detection',
            'no ambiguous windows merged, no new label assignment, no duplicate quarantine or partition creation'])
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenarios',type=Path,nargs='+',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():raise FileExistsError(args.output)
    report=audit_groups(args.scenarios)
    with args.output.open('x') as stream:json.dump(report,stream,indent=2,sort_keys=True);stream.write('\n')


if __name__=='__main__':main()
