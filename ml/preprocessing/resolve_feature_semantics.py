"""Bounded semantic disposition, not a validated PCAP feature contract.

Reuses the historical audit and adds independent packet/edge probes. Never repairs
extractors, trains models, changes labels or enables PCAP inference.
"""
import argparse
from importlib.metadata import version
import json
from pathlib import Path
import tempfile

import numpy as np
from scapy.all import PcapReader, wrpcap
from cicflowmeter.flow import Flow
from cicflowmeter.flow_session import FlowSession
from cicflowmeter.utils import get_statistics
from ml.preprocessing import audit_historical_compatibility as audit
from ml.preprocessing import convert_features_checked as adapter
from ml.pipeline.store import file_sha256
from ml.inference.predict import ROOT

SCHEMA='nids-feature-semantics-disposition-v1'


def controlled_probes():
    """Probe actual packet bytes/times without assuming a training generator."""
    probes=[]
    def check(name, observed, expected, interpretation):
        if isinstance(observed,np.generic):observed=observed.item()
        probes.append(dict(check=name,observed=observed,expected=expected,
                           reproduced=bool(observed==expected),interpretation=interpretation))
    check('empty_statistics',get_statistics([]),dict(total=0,max=0,min=0,mean=0,std=0),'Installed empty-list convention, not certified historical behavior.')
    check('singleton_statistics_discarded',get_statistics([2]),dict(total=0,max=0,min=0,mean=0,std=0),'A nonzero singleton is irreversibly reduced to zeros.')
    first=audit.packet(1,flags='S',payload=4)
    with tempfile.TemporaryDirectory(prefix='nids-semantics-packets-') as directory:
        directory=Path(directory)
        pcap=directory/'one.pcap';wrpcap(str(pcap),[first])
        with PcapReader(str(pcap)) as stream:packets=list(stream)
        direct=audit.flow_data([(packets[0],audit.Direction.FORWARD)])
        check('one_packet_direct_count',direct['tot_fwd_pkts'],1,'Direct Flow includes its constructor packet once.')
        check('zero_duration',direct['flow_duration'],0,'One packet has zero recorded duration, not a positive rate interval.')
        check('absent_direction_count',direct['tot_bwd_pkts'],0,'Missing reverse direction is observed locally; historical sentinels unknown.')
        check('absent_direction_std',direct['bwd_pkt_len_std'],0,'Installed empty reverse population convention.')
        empty=FlowSession(output_mode='csv',output=str(directory/'empty.csv'))
        check('empty_session_flow_count',len(list(empty.get_flows())),0,'No packets means no invented flow or prediction.')
        session=FlowSession(output_mode='csv',output=str(directory/'one.csv'))
        session.process(packets[0]);data=list(session.get_flows())[0].get_data()
        check('pcap_first_packet_duplicate',data['tot_fwd_pkts'],2,'Actual PCAP-reparsed packet is inserted twice in FlowSession.')
        check('opening_syn_duplicate',data['syn_flag_cnt'],2,'The duplicated opening packet also duplicates SYN counts.')
        session.flush_flows()
    two=audit.flow_data([(audit.packet(1,payload=4),audit.Direction.FORWARD),
                         (audit.packet(3,payload=6),audit.Direction.FORWARD)])
    check('frame_byte_sum',two['totlen_fwd_pkts'],118,'58+60 captured frame bytes; independently counted TCP payload totals 10.')
    check('population_length_std',two['fwd_pkt_len_std'],1,'Population std of [58,60] is 1; sample std is sqrt(2). Different populations prevent general correction.')
    check('single_iat_total',two['fwd_iat_tot'],0,'Two recorded packets two seconds apart produce one discarded directional IAT.')
    options=audit.flow_data([(audit.packet(1,options=[('Timestamp',(1,0))]),audit.Direction.FORWARD),
                            (audit.packet(3,options=[('Timestamp',(2,0))]),audit.Direction.FORWARD)])
    check('ipv4_not_tcp_option_headers',options['fwd_header_len'],40,'Two IPv4 headers total 40; TCP option headers total 64. Not a constant byte subtraction.')
    gapped=audit.flow_data([(audit.packet(t),audit.Direction.FORWARD) for t in (1,2,18,19)])
    check('subflow_packets_copy_flow',gapped['subflow_fwd_pkts'],gapped['tot_fwd_pkts'],'No independent subflow division is represented by this export.')
    check('subflow_bytes_copy_flow',gapped['subflow_fwd_byts'],gapped['totlen_fwd_pkts'],'Whole-flow byte total is copied despite an ordered long gap.')
    check('idle_gap_missing',gapped['idle_max'],0,'16-second gap does not reach active/idle collection due to update ordering.')
    check('active_gap_missing',gapped['active_max'],0,'Local active state is not recovered by scaling exported zeros.')
    zero=audit.packet(1);zero['TCP'].window=0
    nonzero=audit.packet(2);nonzero['TCP'].window=4096
    data=audit.flow_data([(zero,audit.Direction.FORWARD),(nonzero,audit.Direction.FORWARD)])
    check('initial_zero_window_overwritten',data['init_fwd_win_byts'],4096,'Zero acts as unset sentinel; exported summary loses an initial zero window.')
    return probes


def family(source):
    if source=='cwr_flag_count':return 'cwr_vs_forward_urg'
    if source.startswith(('active_','idle_')):return 'active_idle'
    if 'iat' in source:return 'inter_arrival'
    if source.startswith('subflow_'):return 'subflows'
    if source in ('fwd_header_len','bwd_header_len','fwd_seg_size_min'):return 'headers'
    if source in ('init_fwd_win_byts','init_bwd_win_byts'):return 'initial_windows'
    if source in ('fwd_byts_b_avg','fwd_pkts_b_avg','bwd_byts_b_avg','bwd_pkts_b_avg','fwd_blk_rate_avg','bwd_blk_rate_avg'):return 'bulk'
    if 'pkt_len' in source or source.startswith('totlen_') or source in ('pkt_size_avg','fwd_seg_size_avg','bwd_seg_size_avg','flow_byts_s'):return 'packet_lengths_statistics'
    return 'counts_flags_rates_direction_duration'


def build_report():
    previous=audit.build_report()
    probes=controlled_probes()
    if not all(p['reproduced'] for p in probes):raise ValueError('Extractor changed; review probe evidence before issuing dispositions')
    rows=[]
    for row in previous['features']:
        rows.append(dict(**row,final_status='unresolved',family=family(row['source']),
            intended_historical_definition='Not recoverable from feature name/CSV/model alone; generator revision/configuration and paired reference outputs absent.',
            unit_transform_scope='seconds * 1000000 to microseconds for a fixed identical packet population only' if row['source'] in adapter.TIME_SOURCES else 'No time scaling; contract native units do not prove population/aggregation semantics.',
            directionality='Current FlowSession orientation; historical direction and segmentation not certified.',
            packet_inclusion='Current FlowSession duplicates first packet; captured-frame populations differ from saved Java payload populations.',
            empty_singleton_aggregation='Installed singleton/empty get_statistics returns zeros; directional length helpers use their own edge conventions. Historical edge rules unavailable.',
            resolution_evidence='Existing audit formulas/reasons and saved Java comparisons plus controlled_probes; these reproduce blockers, not historical parity.'))
    sources=dict(previous['source_sha256'])
    for name in ('ml/preprocessing/resolve_feature_semantics.py','ml/training/train_model.py','ml/preprocessing/prepare_data.py',
                 'ml/preprocessing/pcap_to_cic.py','ml/preprocessing/zeek_to_csv.py','ml/preprocessing/reference/CompareFlow.java'):
        sources[name]=file_sha256(ROOT/name)
    return dict(schema_version=SCHEMA,assessment_version='historical-pcap-disposition-v1',
        model_version='historical-rf-standalone-v1',model_sha256=previous['model_sha256'],
        extractor_version=version('cicflowmeter'),pcap_inference_allowed=False,reason='compatibility_unvalidated',
        feature_contract_version=None,feature_count=len(rows),feature_dispositions=dict(compatible=0,resolved_with_verified_transform=0,unresolved=len(rows)),
        features=rows,controlled_probes=probes,previous_diagnostics=previous['diagnostics'],
        real_capture=previous['real_capture'],saved_reference=previous['saved_reference'],source_sha256=sources,
        independently_labelled_pcap_dataset_available=False,replacement_model_trained=False,
        blockers=['Historical extractor revision/dependencies/configuration and all-78 paired PCAP/reference outputs are absent.',
                  'Current export loses CWR, singleton-IAT, initial-zero-window and ordered-gap state; CSV transforms cannot restore lost information.',
                  'Counts, header/length populations, ddof, subflow/bulk and flow termination/direction are not historically certified.',
                  'No independently labelled suitable PCAP-derived training/validation dataset exists in inspected resources.'],
        qualification='All 78 final historical pairing dispositions are unresolved, including locally interpretable fields and conditional unit transforms; no unsupported historical compatibility is certified.')


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=build_report();args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'report.json').write_text(json.dumps(report,indent=2,allow_nan=False)+'\n')
    lines=['# Historical PCAP feature dispositions','','PCAP inference BLOCKED: compatibility_unvalidated. This is an assessment, not an executable feature contract.','',
           '| Feature | Family | Final status | Existing evidence / blocker |','|---|---|---|---|']
    lines += [f"| {r['feature']} | {r['family']} | {r['final_status']} | {r['reason']} |" for r in report['features']]
    lines += ['','## Remaining blockers','']+['- '+b for b in report['blockers']]
    (args.output/'report.md').write_text('\n'.join(lines)+'\n')
    print(json.dumps({k:report[k] for k in ('assessment_version','pcap_inference_allowed','feature_contract_version','feature_dispositions','blockers')},indent=2))


if __name__=='__main__':main()
