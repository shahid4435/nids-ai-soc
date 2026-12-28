import {scopeKey,adaptAnalytics} from '../src/model.mjs';
export function scopeFor(raw,key='fixture',epoch='synthetic'){
 return {runId:raw.run_id,captureId:raw.capture_id,snapshot:key,filtersKey:JSON.stringify(raw.filters??{}),accountEpoch:epoch};
}
// Generates ONLY one synthetic page for the large fixture. Not network analysis.
export function makeLargePage(captureId,after=0,size=25,total=100000){
 if(!Number.isSafeInteger(after)||after<0||after>total||!Number.isSafeInteger(size)||size<1||size>500)throw new Error('Invalid synthetic page');
 const rows=[];
 for(let i=after+1;i<=Math.min(after+size,total);i++){
  const key=(i-1)%8+1;
  rows.push({ordinal:i,ref:captureId+'#packet='+i,timestamp_ns:(1700000000000000000n+BigInt(Math.floor((i-1)/1000))*1000000000n+BigInt(i)).toString(),resolution_ns:1,protocol:'TCP',source:{ip:'2001:db8:1::'+key,port:40000},destination:{ip:'2001:db8:2::'+key,port:80+i%2}});
 }
 return rows;
}
export function makeLargeSummary(expected){
 const e=expected.regular.find(x=>x.packets===100000),capture_id='capture:sha256:'+'c'.repeat(64);
 // UI-only fixture using supplied expected-results measurements; no computed ranking or trend output.
 return {schema:'network-analytics-bounded-v2',run_id:'large-synthetic',capture_id,coverage:'complete',complete_capture:true,received:e.packets,unique:e.packets,excluded:0,duplicates:e.duplicates,missing_verified_packets:0,filtered_out:0,exclusions_by_reason:{},gaps:[],filters:{protocol:null,ip:null,port:null,start_ns:null,end_ns:null},
 traffic:{packets:e.packets,bytes:e.bytes,known_bytes:e.bytes,missing_sizes:0,protocols:e.protocols,top_sources:null,top_destinations:null,destination_ports:[{protocol:'TCP',port:80,packets:e.port80},{protocol:'TCP',port:81,packets:e.port81}],trends:null},
 ranking_omitted:{sources:null,destinations:null,ports:0},suspected:{status:'unavailable',reason:'review_limit',findings:null},diagnostics:{},after:0,evidence:makeLargePage(capture_id),support:[],has_more:true,next_after:25};
}
export function makeProvider(raw,{delay=0,failOnce=false,large=false,scope=scopeFor(raw)}={}){
 const a=adaptAnalytics(raw),key=scopeKey(scope);let failure=failOnce;
 return {async loadPage({scope:s,cursor,signal}){
  if(scopeKey(s)!==key)throw new Error('Synthetic scope mismatch');
  if(delay)await new Promise(resolve=>setTimeout(resolve,delay)); // intentionally allows stale response tests
  if(failure){failure=false;throw new Error('Synthetic failure')}
  const after=cursor===null?0:Number(cursor.slice(2));
  if(cursor!==null&&(!/^p:[1-9][0-9]*$/.test(cursor)||!Number.isSafeInteger(after)))throw new Error('Invalid fixture cursor');
  if(large){
    const rows=makeLargePage(a.capture_id,after),last=rows.at(-1)?.ordinal;
    return {scopeKey:key,cursor,after,rows,status:rows.length?'ready':'empty',next:last<100000?'p:'+last:null};
  }
  // Only supplied rows are available. Split the existing bounded page for interaction testing.
  const rows=a.evidence.filter(r=>BigInt(r.ordinal)>BigInt(after)).slice(0,2);
  if(!rows.length&&a.has_more)return {scopeKey:key,cursor,after,rows:[],next:null,status:'unavailable',reason:a.next_after===null?'Further evidence exists, but reference budget issued no cursor.':'Next source fixture page not supplied'};
  const last=rows.at(-1)?.ordinal;
  const more=last!=null&&(a.evidence.some(r=>BigInt(r.ordinal)>BigInt(last))||(a.has_more&&a.next_after!==null));
  const status=rows.length?'ready':a.coverage==='unavailable'?'unavailable':'empty';
  return {scopeKey:key,cursor,after,rows,next:more?'p:'+last:null,status,reason:a.has_more&&a.next_after===null?'Further evidence exists, but reference budget issued no cursor.':null};
 }};
}
