import examples from './examples.mjs';
// Additional local presentation fixtures; no claim of backend-generated values.
const base=structuredClone(examples.diagnostics);
export const filtered={...base,run_id:'filtered-synthetic',coverage:'partial',complete_capture:false,
 filters:{protocol:'UDP',ip:'192.0.2.1',port:53,start_ns:null,end_ns:null},received:4,unique:4,filtered_out:2,excluded:1,exclusions_by_reason:{synthetic_exclusion:1},
 gaps:[{start_ns:'1767225601000000000',end_ns:'1767225602000000000'}],
 traffic:{packets:2,bytes:null,known_bytes:0,missing_sizes:2,protocols:{UDP:2},top_sources:[{ip:'192.0.2.1',packets:2}],top_destinations:[{ip:'198.51.100.2',packets:2}],destination_ports:[{protocol:'UDP',port:51000,packets:2}],trends:[{start_ns:'1767225600000000000',end_ns:'1767225601000000000',packets:2,bytes:null,known_bytes:0,missing_sizes:2}]},
 evidence:base.evidence.slice(0,2),support:[],has_more:false,next_after:null,suspected:{status:'unavailable',reason:'synthetic_not_supplied',findings:null},diagnostics:{}};
export const sparse={...base,run_id:'sparse-synthetic',received:3,unique:3,
 traffic:{packets:3,bytes:192,known_bytes:192,missing_sizes:0,protocols:{TCP:3},top_sources:[{ip:'2001:db8::1',packets:1}],top_destinations:[{ip:'2001:db8::2',packets:1}],destination_ports:[{protocol:'TCP',port:81,packets:2},{protocol:'TCP',port:80,packets:1}],trends:[
 {start_ns:'1767225600000000000',end_ns:'1767225601000000000',packets:1,bytes:64,known_bytes:64,missing_sizes:0},
 {start_ns:'1767227400000000000',end_ns:'1767227401000000000',packets:1,bytes:64,known_bytes:64,missing_sizes:0},
 {start_ns:'1767230000000000000',end_ns:'1767230001000000000',packets:1,bytes:64,known_bytes:64,missing_sizes:0}]},
 ranking_omitted:{sources:2,destinations:2,ports:0},evidence:[],support:[],has_more:true,next_after:null,suspected:null,diagnostics:{}};
