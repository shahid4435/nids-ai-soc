"""Disk-backed execution of the existing strict IoT-23 correspondence rules.

For large captures only: identical native extraction, annotation adapter, exact
interval graph and acceptance predicate. SQLite stores identities/edges; PCAP
offsets permit bounded-memory replay of every referenced original packet.
Outputs are deterministic gzip JSONL (mtime=0), never numeric training labels.
"""

import argparse
from array import array
from collections import Counter,defaultdict
from contextlib import closing
import gzip
import json
import mmap
from pathlib import Path
import sqlite3
import tempfile
import zlib

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import deterministic_flows as native
from ml.preprocessing import iot23_annotations as annotations
from ml.preprocessing.validate_iot23 import compare
from ml.preprocessing.validate_unsw_capture import _manifest,_check_flow
from ml.preprocessing.audit_iot23_capture_groups import failure_category,feature_key
from ml.preprocessing.forensic_iot23 import packet_checksums

VERSION='nids-iot23-disk-linkage-v1'


def _key(src,dst,protocol):
    return json.dumps([protocol,*sorted((src,dst))],separators=(',',':'))


def _pack(value):
    return zlib.compress(encode(value),1)


def _unpack(value):
    return json.loads(zlib.decompress(value))


def _rows(path):
    with Path(path).open('rb') as stream:
        for line in stream:yield json.loads(line)


def _reference_vectors(reference):
    result=[defaultdict(list),defaultdict(list)]
    for flow in reference['flows']:
        label=reference['strong_labels'].get(flow['flow_id'])
        if label is not None:
            for coarse,target in enumerate(result):
                target[feature_key(flow,bool(coarse))].append((flow['flow_id'],label))
    return result


def validate(pcap,labels,first_dir,repeat_dir,provenance_path,output_dir,*,reference=None,batch_size=1000):
    """Validate complete inputs; partial output is never a completed validation.

    Optional reference is the existing group auditor's small reference capture,
    allowing exactly the same byte/sequence/vector comparisons without retaining
    the large candidate capture in RAM. It does not create a split.
    """
    pcap,labels=Path(pcap),Path(labels)
    output=Path(output_dir)
    if output.exists():raise FileExistsError(output)
    capture_sha,label_sha=file_sha256(pcap),file_sha256(labels)
    provenance=json.loads(Path(provenance_path).read_bytes())
    if capture_sha!=provenance['publisher_pcap_sha256'] or label_sha!=provenance['publisher_labels_sha256']:
        raise ValueError('Original capture/annotation provenance digest mismatch')
    manifest=_manifest(first_dir,capture_sha)
    repeated=_manifest(repeat_dir,capture_sha)
    if manifest!=repeated or (Path(first_dir)/'manifest.json').read_bytes()!=(Path(repeat_dir)/'manifest.json').read_bytes():
        raise ValueError('Repeated extraction outputs differ')
    output.mkdir(parents=True,exist_ok=False)
    source_hashes=dict(validator=file_sha256(__file__),native=file_sha256(native.__file__),
        legacy_validator=file_sha256(annotations.legacy.__file__),annotation_adapter=file_sha256(annotations.__file__),
        provenance=file_sha256(provenance_path))
    all_labels,details,statuses,strong_labels,strong_details=Counter(),Counter(),Counter(),Counter(),Counter()
    protocols=Counter()
    official_schema=normalized_schema=None
    mismatches,empirical,categories,mal_categories=Counter(),Counter(),Counter(),Counter()
    examples={}
    official_count=unset=zero=flow_count=no_tuple=0
    packet_shared=Counter()
    timed_shared=set()
    sequence_shared=Counter()
    ref_vectors=_reference_vectors(reference) if reference else None
    shared_vectors=[defaultdict(lambda:dict(count=0,labels=set(),examples=[])) for _ in range(2)]
    owners=bytearray(manifest['packets_read']+1)
    bad_checksum=bytearray(len(owners))
    offsets=array('Q',[0])
    times=array('Q',[0])
    excluded=Counter()
    metadata={}
    position=24
    print('Indexing original PCAP packet offsets',flush=True)
    for ordinal,ts,linktype,data,truncated in native.records(pcap,metadata):
        offsets.append(position);times.append(ts);position+=16+len(data)
        packet,reason=(None,'truncated_packet') if truncated else native.decode(data,linktype)
        if packet is None:excluded[reason]+=1
        else:
            owners[ordinal]=1
            bad_checksum[ordinal]=packet_checksums(data,14 if linktype==1 else 16)['transport_checksum_valid'] is False
        if reference:
            key=(linktype,data)
            if key in reference['raw_packets']:packet_shared[key]+=1
            if (ts,linktype,data) in reference['timed_packets']:timed_shared.add((ts,linktype,data))
    offsets.append(position)
    if (len(times)-1!=manifest['packets_read'] or position!=pcap.stat().st_size
            or dict(excluded)!=manifest['excluded_packets'] or metadata!=manifest['capture_metadata']):
        raise ValueError('PCAP inventory/container/exclusion mismatch')
    accepted_packets=sum(owners)
    if accepted_packets!=manifest['packets_accepted']:raise ValueError('Accepted packet inventory mismatch')
    linktype=metadata['linktype']
    strong_bad=bad_windows=0
    with tempfile.TemporaryDirectory(prefix='iot23-disk-',dir=output) as tmp, \
            closing(sqlite3.connect(str(Path(tmp)/'index.sqlite'))) as db:
        db.executescript('''PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
          PRAGMA cache_size=-65536; PRAGMA temp_store=FILE;
          CREATE TABLE official(id INTEGER PRIMARY KEY,uid TEXT,k TEXT,start INTEGER,finish INTEGER,label TEXT,payload BLOB);
          CREATE TABLE flows(id INTEGER PRIMARY KEY,identity TEXT UNIQUE);
          CREATE TABLE edges(flow INTEGER,official INTEGER,direction TEXT);
        ''')
        print('Indexing complete official annotations with existing lossless adapter',flush=True)
        for row in annotations.iter_for_linkage(labels,batch_size):
            official_count+=1
            if official_schema is None:
                official_schema=row['annotation_provenance']['source_fields']
                normalized_schema=list(row['raw'])
            protocols[row['raw']['proto']]+=1
            a,b,protocol=row['key']
            db.execute('INSERT INTO official VALUES(?,?,?,?,?,?,?)',(row['data_row'],row['raw']['uid'],
                _key(a,b,protocol),row['start'],row['end'],row['raw']['label'],_pack(row)))
            all_labels[row['raw']['label']]+=1;details[row['raw']['det_label']]+=1
            unset+=row['end'] is None;zero+=row['counts'][:2]==[0,0]
            if official_count%100000==0:
                db.commit();print('Official rows indexed',official_count,flush=True)
        db.executescript('''CREATE INDEX official_key ON official(k,start);
          CREATE TABLE duplicate_uids AS SELECT uid,COUNT(*) AS n FROM official GROUP BY uid HAVING COUNT(*)>1;
          CREATE UNIQUE INDEX duplicate_uid ON duplicate_uids(uid);''')
        duplicate_extras=db.execute('SELECT COALESCE(SUM(n-1),0) FROM duplicate_uids').fetchone()[0]
        print('Building exact tuple/interval correspondence graph',flush=True)
        for flow in _rows(Path(first_dir)/'flows.jsonl'):
            flow_count+=1;_check_flow(flow,manifest)
            db.execute('INSERT INTO flows VALUES(?,?)',(flow_count,flow['flow_id']))
            a=(flow['source']['ip'],flow['source']['port']);b=(flow['destination']['ip'],flow['destination']['port'])
            key=_key(a,b,flow['protocol'])
            found=db.execute('SELECT id,payload FROM official WHERE k=? AND start<=? AND (finish>=? OR (finish IS NULL AND start>=?)) ORDER BY id',
                (key,flow['end_epoch_ns'],flow['start_epoch_ns'],flow['start_epoch_ns'])).fetchall()
            if not found and db.execute('SELECT 1 FROM official WHERE k=? LIMIT 1',(key,)).fetchone() is None:no_tuple+=1
            for number,payload in found:
                row=_unpack(payload)
                direction='forward' if tuple(row['key'][0])==a else 'reverse'
                db.execute('INSERT INTO edges VALUES(?,?,?)',(flow_count,number,direction))
            if flow_count%100000==0:
                db.commit();print('Native windows indexed',flow_count,flush=True)
        if flow_count!=manifest['flow_count']:raise ValueError('Native flow inventory mismatch')
        db.executescript('''CREATE INDEX edges_source ON edges(official);
          CREATE INDEX edges_flow ON edges(flow,official);
          CREATE TABLE degrees AS SELECT official,COUNT(*) AS n FROM edges GROUP BY official;
          CREATE UNIQUE INDEX degree_source ON degrees(official);''')
        graph_counts=db.execute('SELECT COUNT(*),SUM(n>1) FROM degrees').fetchone()
        degree_hist=dict(db.execute("SELECT n,COUNT(*) FROM degrees JOIN official ON official.id=degrees.official WHERE label='Malicious' GROUP BY n"))
        print('Replaying all native packet evidence and writing deterministic associations',flush=True)
        with pcap.open('rb') as raw_capture,mmap.mmap(raw_capture.fileno(),0,access=mmap.ACCESS_READ) as mapped:
            with (output/'flow_label_links.jsonl.gz').open('wb') as raw_output,gzip.GzipFile(filename='',fileobj=raw_output,mode='wb',mtime=0,compresslevel=1) as links:
                for number,flow in enumerate(_rows(Path(first_dir)/'flows.jsonl'),1):
                    values={name:0 for name in native.FEATURES};start=end=None;packets=[] if reference else None;invalid=False
                    a=(flow['source']['ip'],flow['source']['port']);b=(flow['destination']['ip'],flow['destination']['port'])
                    for begin,finish in flow['packet_ranges']:
                        for ordinal in range(begin,finish+1):
                            if owners[ordinal]!=1:raise ValueError('Excluded or multiply owned original packet')
                            owners[ordinal]=2
                            data=mapped[offsets[ordinal]+16:offsets[ordinal+1]]
                            packet,reason=native.decode(data,linktype)
                            if reason or packet is None:raise ValueError('Referenced packet cannot decode')
                            src,dst,proto,ip_bytes,payload,flags=packet
                            if proto!=flow['protocol'] or (src,dst) not in ((a,b),(b,a)):raise ValueError('Packet tuple/protocol mismatch')
                            ts=times[ordinal];start=ts if start is None else start;end=ts
                            direction='fwd' if src==a else 'bwd'
                            for suffix,value in (('packets',1),('ip_bytes',ip_bytes),('payload_bytes',payload)):values[direction+'_'+suffix]+=value
                            values[direction+'_tcp_flag_or']|=flags
                            invalid|=bool(bad_checksum[ordinal])
                            if reference:packets.append((linktype,data))
                    values['duration_seconds']=(end-start)/1_000_000_000
                    if start!=flow['start_epoch_ns'] or end!=flow['end_epoch_ns'] or values!=flow['features']:raise ValueError('Raw packet boundaries/counters/features mismatch')
                    if reference and tuple(packets) in reference['sequences']:sequence_shared[tuple(packets)]+=1
                    bad_windows+=invalid
                    found=db.execute('''SELECT official.payload,edges.direction,degrees.n,COALESCE(duplicate_uids.n,1)
                      FROM edges JOIN official ON official.id=edges.official
                      JOIN degrees ON degrees.official=official.id
                      LEFT JOIN duplicate_uids ON duplicate_uids.uid=official.uid
                      WHERE edges.flow=? ORDER BY official.id''',(number,)).fetchall()
                    refs=[];uid_count=0
                    for packed,direction,degree,uid_count in found:
                        row=_unpack(packed);flags=compare(flow,row,direction);source=row['annotation_provenance']
                        mismatches['candidate_start_disagreement']+=not flags['start_epoch_equal']
                        mismatches['candidate_known_end_disagreement']+=not flags['duration_unset'] and not flags['end_epoch_equal']
                        mismatches['candidate_count_byte_disagreement']+=not flags['packet_and_ip_byte_counts_equal']
                        empirical['exact_bounds_and_counts_edges']+=flags['strong'] and not flags['duration_unset']
                        empirical['verified_single_packet_unset_duration_edges']+=flags['verified_single_packet_with_unset_duration']
                        refs.append(dict(source_reference=source['source_reference'],uid=row['raw']['uid'],line_number=row['line_number'],
                            publisher_label=row['raw']['label'],publisher_det_label=row['raw']['det_label'],direction=direction,
                            original_fields=dict(zip(source['source_fields'],source['source_values'])),normalized_fields=row['raw'],
                            source_degree=degree,checks=flags,annotation_provenance={k:v for k,v in source.items()
                                if k not in ('source_fields','source_sha256')}))
                    raw_labels={r['publisher_label'] for r in refs}
                    status='unmatched' if not refs else 'conflicting' if len(raw_labels)>1 else 'ambiguous' if len(refs)>1 else 'unique_candidate'
                    strong=(len(refs)==1 and refs[0]['checks']['strong'] and refs[0]['source_degree']==1 and uid_count==1
                            and refs[0]['publisher_label'] in ('Benign','Malicious'))
                    link=dict(flow_id=flow['flow_id'],capture_id=manifest['capture_id'],status=status,
                        strong_one_to_one_publisher_link=strong,linked_publisher_label=refs[0]['publisher_label'] if strong else None,
                        linked_publisher_det_label=refs[0]['publisher_det_label'] if strong else None,
                        binary_label=None,packet_facts_verified=True,candidates=refs)
                    statuses[status]+=1
                    kind=failure_category(link)
                    if len(refs)==1 and uid_count!=1:kind='unique_duplicate_official_uid'
                    elif len(refs)==1 and refs[0]['publisher_label'] not in ('Benign','Malicious'):
                        kind='unique_unsupported_original_label'
                    categories[kind]+=1
                    if any(r['publisher_label']=='Malicious' for r in refs):mal_categories[kind]+=1
                    if kind not in examples:examples[kind]=dict(flow=flow,candidate_count=len(refs),candidates=refs[:3],omitted_candidates=max(0,len(refs)-3))
                    if strong:
                        label=refs[0]['publisher_label'];strong_labels[label]+=1;strong_details[refs[0]['publisher_det_label']]+=1;strong_bad+=invalid
                        if reference:
                            for coarse in range(2):
                                key=feature_key(flow,bool(coarse))
                                if key in ref_vectors[coarse]:
                                    summary=shared_vectors[coarse][key];summary['count']+=1;summary['labels'].add(label)
                                    if len(summary['examples'])<2:summary['examples'].append(flow['flow_id'])
                    links.write(encode(link)+b'\n')
                    if number%100000==0:print('Verified native windows',number,flush=True)
        if 1 in owners:raise ValueError('Accepted original packet lacks native ownership')
    if file_sha256(pcap)!=capture_sha or file_sha256(labels)!=label_sha or file_sha256(provenance_path)!=source_hashes['provenance']:
        raise ValueError('Original inputs changed during validation')
    if _manifest(first_dir,capture_sha)!=manifest or _manifest(repeat_dir,capture_sha)!=manifest:raise ValueError('Extraction changed during validation')
    report=dict(schema_version=VERSION,native_extraction=manifest,official_flow_count=official_count,
        official_schema=official_schema,normalized_schema=normalized_schema,official_protocol_counts=dict(protocols),
        official_label_file_sha256=label_sha,official_label_counts=dict(all_labels),official_detail_counts=dict(details),
        official_unset_duration_count=unset,official_zero_packet_counter_rows=zero,official_duplicate_uid_extras=duplicate_extras,
        publisher_pcap_digest_verified=True,publisher_labels_digest_verified=True,digest_basis=provenance.get('digest_basis'),
        independent_publisher_pcap_checksum_verified=provenance.get('independent_publisher_pcap_checksum_verified',False),
        native_flow_status_counts={s:statuses[s] for s in ('unmatched','unique_candidate','ambiguous','conflicting')},
        strong_one_to_one_flows=sum(strong_labels.values()),strong_publisher_label_counts=dict(strong_labels),strong_publisher_detail_counts=dict(strong_details),
        strong_coverage_percent=100*sum(strong_labels.values())/flow_count if flow_count else 0,
        source_rows_with_any_native_candidate=graph_counts[0],source_rows_without_native_candidate=official_count-graph_counts[0],
        source_rows_with_multiple_native_windows=graph_counts[1] or 0,malicious_source_uid_candidate_degree_counts=degree_hist,
        native_tuple_without_any_publisher_tuple=no_tuple,same_tuple_but_no_temporal_candidate=statuses['unmatched']-no_tuple,
        candidate_disagreements=dict(mismatches),empirical_edge_checks=dict(empirical),failure_categories=dict(categories),
        malicious_candidate_window_categories=dict(mal_categories),examples=examples,
        native_windows_with_invalid_transport_checksum=bad_windows,strong_windows_with_invalid_transport_checksum=strong_bad,
        packet_facts_verified=True,binary_labels_created=False,training_ready=False,group_acceptance='not_assessed',
        annotation_adapter=dict(version=annotations.VERSION,execution='bounded batches using unchanged lossless and typed parsers; original source references retained'),
        duration_missing_policy='Unknown retained; only packet-verified single-packet correspondence can strongly link without a duration value',
        historical_pcap_ml_status='pcap_unvalidated',source_sha256=source_hashes,
        files={'flow_label_links.jsonl.gz':file_sha256(output/'flow_label_links.jsonl.gz')},
        association_storage='gzip JSONL; gzip mtime=0; each original annotation record retains full SHA/UID/line/offset/bytes',
        reproducibility='both complete native extractions verified byte-identical; repeat linkage must be checked separately',
        limitations=['Selected strict subset, not complete class coverage or independent attack-instance count',
            'Native IPv4 TCP/UDP unfragmented scope and 90-second windows remain unchanged',
            'Publisher labels retained unchanged, not deployment accuracy or guarantees of malicious intent',
            'Completed validation requires validation.json and matching compressed association digest; partial output is not accepted'])
    if reference:
        left=reference['summary']
        def vector_summary(coarse):
            shared=shared_vectors[coarse];pairs=Counter()
            for key,value in shared.items():
                for a in {v[1] for v in ref_vectors[coarse][key]}:
                    for b in value['labels']:pairs[a+'|'+b]+=1
            return dict(shared_vector_count=len(shared),left_flows=sum(len(ref_vectors[coarse][k]) for k in shared),
                right_flows=sum(v['count'] for v in shared.values()),source_label_pair_vector_counts=dict(pairs),
                examples=[dict(vector=list(k),left_flow_ids=[v[0] for v in ref_vectors[coarse][k]][:2],right_flow_ids=shared[k]['examples']) for k in sorted(shared)[:3]])
        report['pairwise_independence']=dict(left=left['scenario_id'],right=provenance.get('scenario'),
            capture_sha256_equal=left['capture_sha256']==capture_sha,
            capture_time_intervals_overlap=not(left['last_epoch_ns']<manifest['first_epoch_ns'] or manifest['last_epoch_ns']<left['first_epoch_ns']),
            exact_timestamp_linktype_packet_byte_matches=len(timed_shared),
            exact_packet_bytes_ignoring_timestamp=dict(unique_byte_sequences=len(packet_shared),left_packet_occurrences=sum(reference['raw_packets'][k] for k in packet_shared),right_packet_occurrences=sum(packet_shared.values())),
            exact_accepted_flow_packet_sequences_ignoring_time=dict(shared_sequences=len(sequence_shared),left_flows=sum(reference['sequences'][k] for k in sequence_shared),right_flows=sum(sequence_shared.values())),
            strong_nine_feature_overlap=vector_summary(0),strong_counter_flag_overlap_without_duration=vector_summary(1),
            reference_evidence_files=left['files'],interpretation='Exact equality checks; shared vectors are pattern collisions, not proof of copied capture episodes. Statistical independence not established.')
    (output/'validation.json').write_bytes(encode(report))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('pcap','labels','first','repeat','provenance','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--reference',type=Path)
    args=parser.parse_args()
    reference=None
    if args.reference:
        from ml.preprocessing.audit_iot23_capture_groups import load_group
        reference=load_group(args.reference)
    report=annotations.validate_with_annotations(args.pcap,args.labels,args.first,args.repeat,args.provenance,
        args.output,execution='disk',reference=reference)
    print(json.dumps({k:report[k] for k in ('official_flow_count','native_flow_status_counts','strong_publisher_label_counts')},indent=2))


if __name__=='__main__':main()
