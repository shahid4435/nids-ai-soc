import {adaptAnalytics,obj,str,count,nanos,resolution,diagnostic,integer,UNAVAILABLE} from './model.mjs';
import {EvidenceController} from './evidence.mjs';
// Text nodes only. No HTML parsing, remote resources, export mutations or network.
export function node(doc,tag,text,attrs={}){
  const e=doc.createElement(tag);if(text!==null&&text!==undefined)e.textContent=String(text);
  for(const [k,v] of Object.entries(attrs))if(v!==null&&v!==undefined)e.setAttribute(k,String(v));return e;
}
const add=(p,...c)=>{p.append(...c);return p};
const p=(d,text)=>node(d,'p',text);
const section=(d,title)=>add(node(d,'section',null,{class:'psr2-card'}),node(d,'h3',title));
const note=(d,text)=>node(d,'p',text,{class:'psr2-note'});
const readable=v=>typeof v==='string'&&v.length?v:UNAVAILABLE;
const measure=v=>count(v);
function metrics(d,entries){
  const dl=node(d,'dl',null,{class:'psr2-metrics'});
  for(const [name,value] of entries)add(dl,add(node(d,'div'),node(d,'dt',name),node(d,'dd',value)));
  return dl;
}
export function table(d,title,heads,rows,empty='No rows supplied'){
  const wrap=node(d,'div',null,{class:'psr2-scroll',tabindex:'0',role:'region','aria-label':title});
  const t=node(d,'table'),thead=node(d,'thead'),tr=node(d,'tr'),body=node(d,'tbody');
  add(tr,...heads.map(h=>node(d,'th',h,{scope:'col'})));add(t,node(d,'caption',title),add(thead,tr));
  if(!rows.length)add(body,add(node(d,'tr'),node(d,'td',empty,{colspan:heads.length})));
  for(const row of rows)add(body,add(node(d,'tr'),...row.map(x=>node(d,'td',x))));
  return add(wrap,add(t,body));
}
function list(d,values,empty='Not supplied'){
  if(!Array.isArray(values)||!values.length)return note(d,empty);
  if(values.length>500)return note(d,'List exceeds local presentation bound; request a bounded view.');
  return add(node(d,'ul'),...values.map(v=>node(d,'li',str(v))));
}
function entries(x,max=256){const a=Object.entries(obj(x));return a.length<=max?a:[]}
function endpoint(x){const ip=readable(x?.ip);return x?.port==null?ip:ip+' · port '+measure(x.port)}
function category(d,title,group){
  const s=section(d,title);const g=obj(group);
  add(s,metrics(d,[['Count',measure(g.count)]]));
  if(Array.isArray(g.items))add(s,table(d,title+' references',['Reference','Description'],g.items.length<=100?g.items.map(i=>[str(i?.ref),str(i?.description)]):[],'No bounded references supplied'));
  else add(s,note(d,'Category data not supplied.'));
  return s;
}
export function investigationSummary(d,analytics,context={}){
  const a=adaptAnalytics(analytics),t=a.traffic,c=obj(context),s=section(d,'Investigation summary');
  add(s,metrics(d,[['Investigation / run',a.run_id],['Capture',a.capture_id],['Analysis status',readable(c.status)],['Completed at (original)',readable(c.completedAt)],['Capture source',readable(c.source)],['Packets in scope',measure(t?.packets)],['Measured bytes',measure(t?.bytes)],['Known bytes',measure(t?.known_bytes)],['Missing sizes',measure(t?.missing_sizes)],['Received',measure(a.received)],['Unique eligible',measure(a.unique)],['Scope exclusions',measure(a.excluded)],['Filtered out',measure(a.filtered_out)],['Duplicates',measure(a.duplicates)],['Missing verified packets',measure(a.missing_verified_packets)],['Capture coverage',a.coverage],['Capture declared complete',a.complete_capture===true?'Yes':a.complete_capture===false?'No':UNAVAILABLE]]));
  if(a.coverage==='partial')add(s,note(d,'Partial: totals describe only the observed subset; absence does not establish network safety.'));
  if(a.coverage==='unavailable')add(s,note(d,'Coverage unavailable. Unknown measurements are not zero.'));
  add(s,table(d,'Collection gaps (half-open ns)',['Start ns','End ns'],(a.gaps??[]).map(g=>[nanos(g?.start_ns),nanos(g?.end_ns)]),'No gap intervals supplied; not proof of complete capture.'),
    table(d,'Excluded observations by reason',['Reason','Count'],entries(a.exclusions_by_reason,64).map(([k,v])=>[k,measure(v)]),'No exclusion breakdown supplied.'));
  const groups=node(d,'div',null,{class:'psr2-grid'});
  add(groups,category(d,'Validated alerts',c.alerts),category(d,'Existing incidents',c.incidents),candidateSummary(d,a),sectionDiagnostics(d,a,c));
  return add(s,groups);
}
export function candidateSummary(d,a){
  const s=section(d,'Experimental candidates — analyst review required'),v=a.suspected;
  if(!v||v.status==='unavailable'||v.reason==='review_limit')return add(s,note(d,'Unavailable'+(v?.reason==='review_limit'?' — review limit (review_limit)':' — candidate summary not supplied')));
  add(s,metrics(d,[['Status',readable(v.status)],['Candidate findings',measure(v.findings)],['Candidate investigations (not incidents)',measure(v.investigations)],['Distinct supporting anchors',measure(v.distinct_support)],['Support sample limited',v.support_limited===true?'Yes':v.support_limited===false?'No':UNAVAILABLE]]));
  add(s,table(d,'Experimental rule summaries',['Rule','Decision','Candidates','Evaluated','Excluded','Limitations'],entries(v.rules,100).map(([k,r])=>[k,str(r?.decision),measure(r?.candidates),measure(r?.evaluated),measure(r?.excluded),Array.isArray(r?.limitations)?r.limitations.map(str).join('; '):UNAVAILABLE])));
  return add(s,table(d,'Sampled supporting references',['Ordinal','Packet reference','Timestamp ns'],a.support.map(r=>[r.ordinal,r.ref,r.timestamp_ns]),'No sampled support supplied'));
}
export function sectionDiagnostics(d,a,context={}){
  const s=section(d,'Network diagnostics — separate from findings');
  const views={...a.diagnosticViews};
  // TCP adapter input is local view-model only, pending verified host mapping.
  if(context.tcpReset)views.TCP_RESET=diagnostic(context.tcpReset);
  for(const [id,title] of [['TCP_RESET','TCP reset'],['DNS_FAILURE','DNS failure responses'],['ICMP_UNREACHABLE','ICMP destination unreachable']]){
    const v=views[id],box=section(d,title+' · '+id);
    add(box,metrics(d,[['Result',v.label],['Count',measure(v.count)],['Coverage',v.coverage],['Examined',measure(v.examined)],['Excluded',measure(v.excluded)],['Reason',v.reason??'Not supplied']]));
    if(id!=='TCP_RESET')add(box,note(d,'Synthetic contract example only; retained DNS/ICMP integration pending.'));
    if(v.coverage==='partial')add(box,note(d,'Count applies to examined evidence only.'));
    if(v.coverage==='empty')add(box,note(d,'No eligible observations in the supplied batch; not a confirmed zero over unobserved traffic.'));
    if(Array.isArray(v.records))add(box,table(d,'Synthetic supplied diagnostic references',['Ordinal','Packet reference','Original timestamp ns','Precision','Code'],v.records.map(r=>[measure(r.packet_ordinal),readable(r.packet_ref),nanos(r.timestamp_epoch_ns),resolution(r.timestamp_resolution_ns),r.dns_rcode!=null?'DNS '+measure(r.dns_rcode):'ICMP type '+measure(r.icmp_type)+' / code '+measure(r.icmp_code)]),'No diagnostic references supplied.'));
    if(Array.isArray(v.excludedRecords))add(box,table(d,'Synthetic supplied excluded references',['Ordinal','Packet reference','Timestamp ns','Precision','Reason'],v.excludedRecords.map(r=>[measure(r.packet_ordinal),readable(r.packet_ref),nanos(r.timestamp_epoch_ns),resolution(r.timestamp_resolution_ns),readable(r.reason)]),'No excluded references supplied.'));
    add(box,table(d,'Diagnostic exclusions',['Reason','Count'],entries(v.exclusions,64).map(([k,n])=>[k,measure(n)]),'No breakdown supplied.'));add(s,box);
  }
  return s;
}
function ranking(d,title,rows,key,omitted){
  const s=section(d,title);
  add(s,table(d,title,['Endpoint / port','Packets'],(rows??[]).map(r=>[key(r),measure(r?.packets)]),rows==null?'Unavailable':'No ranked rows supplied'),note(d,'Omitted ranking keys: '+measure(omitted)+'. Ranking order and counts are provided by the contract.'));
  return s;
}
export function analyticsView(d,raw){
  const a=adaptAnalytics(raw),s=section(d,'Bounded network analytics'),t=a.traffic;
  add(s,note(d,'Capture coverage: '+a.coverage+'. Measurements describe the selected scope; rankings are bounded, not totals.'),note(d,'Supplied bucket width (ns): '+nanos(a.bucket_ns)));
  add(s,table(d,'Applied filters (as supplied)',['Filter','Value'],['protocol','ip','port','start_ns','end_ns'].map(k=>[k,a.filters?.[k]===null?'Not applied':k==='port'?measure(a.filters?.[k]):readable(a.filters?.[k])])));
  if(t===null)return add(s,note(d,'Traffic analytics unavailable'));
  const pairs=entries(t.protocols);
  const chart=section(d,'Protocol distribution');
  // Bar lengths are visual-only relative scaling, not inferred traffic totals.
  const values=pairs.map(([,v])=>integer(v)).filter(v=>v!==null);
  const max=values.reduce((m,v)=>v>m?v:m,0n);
  for(const [k,v] of pairs){const n=integer(v),row=node(d,'div',null,{class:'psr2-bar-row'}),track=node(d,'div',null,{class:'psr2-bar-track','aria-hidden':'true'}),bar=node(d,'span',null,{class:'psr2-bar'});
    bar.style.inlineSize=(n!==null&&max>0n?Number(n*10000n/max)/100:0)+'%';
    add(chart,add(row,node(d,'span',k),node(d,'strong',measure(v)),add(track,bar)));
  }
  add(chart,table(d,'Protocol distribution — text equivalent',['Protocol','Packets'],pairs.map(([k,v])=>[k,measure(v)]),t.protocols==null?'Unavailable':'No protocols reported'));
  add(s,chart,table(d,'Occupied traffic intervals (sparse; no fabricated empty buckets)',['Start ns','End ns','Packets','Bytes','Known bytes','Missing sizes'],(t.trends??[]).map(r=>[nanos(r?.start_ns),nanos(r?.end_ns),measure(r?.packets),measure(r?.bytes),measure(r?.known_bytes),measure(r?.missing_sizes)]),t.trends==null?'Unavailable':'No occupied intervals supplied'));
  const grid=node(d,'div',null,{class:'psr2-grid'});
  return add(s,add(grid,ranking(d,'Top source endpoints',t.top_sources,r=>readable(r?.ip),a.ranking_omitted?.sources),ranking(d,'Top destination endpoints',t.top_destinations,r=>readable(r?.ip),a.ranking_omitted?.destinations)),ranking(d,'Ranked destination ports',t.destination_ports,r=>readable(r?.protocol)+' · '+measure(r?.port),a.ranking_omitted?.ports));
}
export function mountEvidence(root,provider){
  const d=root.ownerDocument,s=section(d,'Evidence explorer'),status=node(d,'p','Evidence unavailable',{role:'status','aria-live':'polite','aria-atomic':'true'}),content=node(d,'div',null,{'aria-busy':'false'}),controls=node(d,'div',null,{class:'psr2-controls'});
  const prev=node(d,'button','Previous page',{type:'button'}),next=node(d,'button','Next page',{type:'button'}),retry=node(d,'button','Retry page',{type:'button'});
  prev.disabled=true;next.disabled=true;retry.disabled=true;
  add(s,status,content,add(controls,prev,next,retry));root.replaceChildren(s);
  function render(state){
    const focused=d.activeElement;
    const busy=state.status==='loading';content.setAttribute('aria-busy',String(busy));
    status.textContent=state.status==='ready'?'Evidence page loaded: '+state.rows.length+' references.':state.status==='loading'?'Loading evidence…':state.status==='error'?'Evidence request failed. Retry to reload.':state.status==='empty'?'Empty evidence page.':state.status==='excluded'?'Evidence excluded.': 'Evidence unavailable.';
    content.replaceChildren(...(state.reason?[note(d,state.reason)]:[]),...(state.status==='ready'?[table(d,'Packet evidence page',['Ordinal','Packet reference','Timestamp (ns)','Precision','Source','Destination','Protocol'],state.rows.map(r=>[r.ordinal,r.ref,r.timestamp_ns,resolution(r.resolution_ns),endpoint(r.source),endpoint(r.destination),readable(r.protocol)]))]:[]));
    prev.disabled=busy||!state.canPrevious;next.disabled=busy||!state.canNext;retry.disabled=busy||state.status!=='error';
    if([prev,next,retry].includes(focused)&&focused.disabled){status.tabIndex=-1;status.focus({preventScroll:true})}
  }
  const controller=new EvidenceController(provider,render);
  prev.addEventListener('click',()=>controller.previous());next.addEventListener('click',()=>controller.next());retry.addEventListener('click',()=>controller.retry());
  return {controller,dispose(){controller.dispose();root.replaceChildren()}};
}
export function reportPreview(d,raw,ctx={},onPrint=null){
  const a=adaptAnalytics(raw),s=node(d,'article',null,{class:'psr2-card psr2-report'}),c=obj(ctx);
  add(s,node(d,'h2','Investigation report preview'),note(d,'Presentation only. Existing JSON and Markdown exports are unchanged.'),metrics(d,[['Run',a.run_id],['Capture provenance',a.capture_id],['Analysis status',readable(c.status)],['Analyst review status',readable(c.reviewStatus)],['Capture coverage',a.coverage],['Observed packets',measure(a.traffic?.packets)],['Measured bytes',measure(a.traffic?.bytes)]]));
  for(const [heading,items] of [['Validated findings',c.findings],['Limitations',c.limitations],['Evidence provenance',c.provenance],['Backend recommendations (not executed)',c.recommendations]])add(s,add(section(d,heading),list(d,items)));
  add(s,category(d,'Validated alerts',c.alerts),category(d,'Existing incidents',c.incidents),candidateSummary(d,a),sectionDiagnostics(d,a,c));
  if(typeof onPrint==='function'){const b=node(d,'button','Print displayed report',{type:'button',class:'psr2-no-print'});b.addEventListener('click',()=>onPrint(s));add(s,b)}
  return s;
}
