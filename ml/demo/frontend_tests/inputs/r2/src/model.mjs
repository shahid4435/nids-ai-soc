// Presentation-only validation of bounded v2 and isolated local view models.
export const SCHEMA = 'network-analytics-bounded-v2';
export const UNAVAILABLE = 'Unavailable';
const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
export const obj=x=>x && typeof x==='object' && !Array.isArray(x) ? x : {};
export const str=x=>typeof x==='string' && x.length<=8192 ? x : UNAVAILABLE;
export function integer(x) {
  if(typeof x==='number' && Number.isSafeInteger(x) && x>=0) return BigInt(x);
  if(typeof x==='string' && /^(0|[1-9][0-9]{0,38})$/.test(x)) return BigInt(x);
  return null;
}
export const count=x=>{const n=integer(x);return n===null?UNAVAILABLE:n.toLocaleString('en-US')};
export function nanos(x){return typeof x==='string' && /^-?(0|[1-9][0-9]{0,28})$/.test(x)?x:UNAVAILABLE}
export const resolution=x=>x===1?'1 ns':x===1000?'1,000 ns':UNAVAILABLE;
export function ordinal(x){const n=integer(x);return n!==null&&n>0n&&n<=999999999999999n?n:null}
export function requireList(x,cap,label){if(!Array.isArray(x)||x.length>cap)throw new Error('Invalid or over-limit '+label);return x}
export const optionalList=(x,cap,label)=>x==null?null:requireList(x,cap,label);
export function evidenceRows(rows,captureId,after=0) {
  const start=integer(after);
  if(start===null)throw new Error('Invalid cursor');
  const seen=new Set();
  return requireList(rows,500,'evidence page').map(raw=>{
    const r=obj(raw),n=ordinal(r.ordinal);
    if(n===null||n<=start||seen.has(n.toString())||typeof captureId!=='string'||r.ref!==captureId+'#packet='+n||nanos(r.timestamp_ns)===UNAVAILABLE||resolution(r.resolution_ns)===UNAVAILABLE||BigInt(r.timestamp_ns)%BigInt(r.resolution_ns)!==0n)throw new Error('Invalid evidence identity, ordinal or timestamp');
    seen.add(n.toString());return {...r,ordinal:n.toString()};
  }).sort((a,b)=>BigInt(a.ordinal)<BigInt(b.ordinal)?-1:1);
}
export function diagnostic(raw){
  const r=obj(raw),coverage=['complete','partial','empty','unavailable','insufficient_evidence','inconclusive'].includes(r.coverage)?r.coverage:'unavailable';
  const n=integer(r.count),examined=integer(r.examined),excluded=integer(r.excluded);
  let valid=['complete','partial','empty'].includes(coverage)&&n!==null&&examined!==null&&excluded!==null&&n<=examined;
  if(coverage==='empty'&&(n!==0n||examined!==0n||excluded!==0n))valid=false;
  if(coverage==='complete'&&excluded!==0n)valid=false;
  if(coverage==='partial'&&examined===0n)valid=false;
  return {coverage:valid?coverage:(['insufficient_evidence','inconclusive'].includes(coverage)?coverage:'unavailable'),count:valid?n.toString():null,examined:r.examined,excluded:r.excluded,reason:typeof r.reason==='string'?r.reason:null,
    label:valid?(coverage==='empty'?'Empty batch':n===0n?(coverage==='partial'?'Measured zero in examined subset':'Measured zero'):coverage==='partial'?'Partial coverage':'Complete coverage'):coverage==='insufficient_evidence'?'Insufficient evidence':coverage==='inconclusive'?'Inconclusive':'Unavailable',
    exclusions:obj(r.exclusions_by_reason)};
}
export function adaptAnalytics(raw){
  const r=obj(raw);
  if(r.schema!==SCHEMA||typeof r.run_id!=='string'||!r.run_id||typeof r.capture_id!=='string'||!r.capture_id)throw new Error('Unsupported analytics schema or identity');
  if(!['complete','partial','unavailable'].includes(r.coverage))throw new Error('Invalid capture coverage');
  const t=r.traffic==null?null:obj(r.traffic);
  if(t){
    for(const k of ['top_sources','top_destinations','destination_ports'])optionalList(t[k],100,k);
    optionalList(t.trends,4096,'occupied buckets');
    if(Object.keys(obj(t.protocols)).length>256)throw new Error('Protocol limit exceeded');
  }
  optionalList(r.gaps,256,'gaps');
  const e=evidenceRows(r.evidence,r.capture_id,r.after);
  const support=evidenceRows(r.support??[],r.capture_id,0);
  if(e.length+support.length>500||support.length>100)throw new Error('Reference budget exceeded');
  if(typeof r.has_more!=='boolean')throw new Error('Missing pagination state');
  const cursor=r.next_after;
  if(cursor!=null&&(!r.has_more||!e.length||ordinal(cursor)!==BigInt(e.at(-1).ordinal)))throw new Error('Invalid next cursor');
  if(!r.has_more&&cursor!=null)throw new Error('Unexpected next cursor');
  return {...r,traffic:r.coverage==='unavailable'?null:t,evidence:e,support,
    suspected:r.suspected?.reason==='review_limit'?{status:'unavailable',reason:'review_limit',findings:null}:r.suspected??null,
    diagnosticViews:{TCP_RESET:diagnostic(null),DNS_FAILURE:diagnostic(r.diagnostics?.dns),ICMP_UNREACHABLE:diagnostic(r.diagnostics?.icmp)}};
}
// DNS/ICMP evidence QA fixtures are NOT the retained production contract.
export function adaptDiagnosticFixture(raw){
  const r=obj(raw);
  const view=(rawResult)=>{
    const result=obj(rawResult),v=diagnostic(result);
    function refs(rows){
      const seen=new Set();
      return requireList(rows??[],500,'diagnostic references').map(x=>{
        const n=ordinal(x?.packet_ordinal);
        if(n===null||seen.has(n.toString())||x.packet_ref!==r.capture_id+'#packet='+n||nanos(x.timestamp_epoch_ns)===UNAVAILABLE||resolution(x.timestamp_resolution_ns)===UNAVAILABLE||BigInt(x.timestamp_epoch_ns)%BigInt(x.timestamp_resolution_ns)!==0n)throw new Error('Malformed synthetic diagnostic reference');
        seen.add(n.toString());return x;
      }).sort((a,b)=>BigInt(a.packet_ordinal)<BigInt(b.packet_ordinal)?-1:1);
    }
    return {...v,records:refs(result.records),excludedRecords:refs(result.exclusions)};
  };
  return {runId:str(r.run_id),captureId:str(r.capture_id),synthetic:true,
    DNS_FAILURE:view(r.results?.DNS),ICMP_UNREACHABLE:view(r.results?.ICMP)};
}
export function scopeKey(scope){
  const s=obj(scope);if(typeof s.runId!=='string'||!s.runId||typeof s.captureId!=='string'||!s.captureId||typeof s.snapshot!=='string'||!s.snapshot)throw new Error('Missing scope identity');
  return JSON.stringify([s.runId,s.captureId,s.snapshot,s.filtersKey??'',s.accountEpoch??'']);
}
