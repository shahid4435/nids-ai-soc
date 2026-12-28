// Verification-only. Evaluate exact R3 served app in memory; expose otherwise private
// factories only in this test VM. No production assets modified; fetch injected.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';
const base=process.env.R3_ROOT;
assert(base,'R3_ROOT must point to separately verified extracted R3');
const source=fs.readFileSync(path.join(base,'ml/demo/static/app.js'),'utf8');
const cut=source.indexOf("document.querySelectorAll('[data-icon]').forEach");assert(cut>0);
function instrument(s,from,to){assert.equal(s.split(from).length,2);return s.replace(from,to)}
let code=source.slice(0,cut);
code=instrument(code,'return {mountMonitoringUI};','return {mountMonitoringUI,createMonitoringClient,createMonitoringController,parseStatus,parseInterfaces};');
code=instrument(code,'return {mountPcapPanel};','return {mountPcapPanel,createPcapApi,createPcapController,mapUpload};');
code=instrument(code,'return {adaptAnalytics,integer,scopeKey,evidenceRows,node,investigationSummary,analyticsView,mountEvidence,reportPreview};','return {adaptAnalytics,integer,scopeKey,evidenceRows,node,investigationSummary,analyticsView,mountEvidence,reportPreview,EvidenceController};');
const d=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b});return {promise,resolve,reject}};
const response=(body,status=200)=>({ok:status>=200&&status<300,status,json:async()=>body,text:async()=>String(body),headers:{get:()=>null}});
const tick=()=>new Promise(r=>setImmediate(r));
function harness(fetchImpl=async()=>{throw Error('Unexpected synthetic request')}){
 class N{
  constructor(tag='div'){this.tag=tag;this.children=[];this.attrs={};this.dataset={};this.style={};this.value='';this._text='';this.parentNode=null;this.open=false;this.events=new Map();this.classList={add(){},remove(){},toggle(){}};}
  append(...items){for(const x of items){if(x instanceof N){x.remove();x.parentNode=this}this.children.push(x)}}
  replaceChildren(...items){for(const x of this.children)if(x instanceof N)x.parentNode=null;this.children=[];this._text='';this.append(...items)}
  remove(){if(this.parentNode){this.parentNode.children=this.parentNode.children.filter(x=>x!==this);this.parentNode=null}}
  set textContent(v){this.replaceChildren();this._text=String(v)}get textContent(){return this._text+this.children.map(x=>x instanceof N?x.textContent:String(x)).join('')}
  setAttribute(k,v){this.attrs[k]=String(v)} removeAttribute(k){delete this.attrs[k]} addEventListener(k,v){this.events.set(k,[...(this.events.get(k)||[]),v])} close(){this.open=false} focus(){}
 }
 const nodes=new Map();const doc={getElementById(id){if(!nodes.has(id))nodes.set(id,new N());return nodes.get(id)},querySelectorAll:()=>[],createElement:t=>new N(t),activeElement:null};
 const calls=[],timers=new Map();let next=0;
 const ctx=vm.createContext({document:doc,Node:N,AbortController,structuredClone,URLSearchParams,location:{hash:''},history:{replaceState(){}},setTimeout:(fn,ms)=>{timers.set(++next,{fn,ms});return next},clearTimeout:id=>timers.delete(id),fetch:async(...args)=>{calls.push(args);return fetchImpl(...args)},console,crypto:{randomUUID:()=> 'synthetic-id'}});
 const hooks=`
   renderOverview=()=>{};renderSystem=()=>{};u03Sync=()=>{};render=()=>{};
   globalThis.qa={state,authenticatedRequest,adoptBootstrap,adoptUser,clearSelection,resetAccount,loadReportPreview,refreshView,poll,select,canWrite,httpError,runPath,el,saveDraft,showPage,r3Sync,mon:compatibilityMonitoring,upload:compatibilityUpload,r3:r3Components};
 `;
 vm.runInContext(code+hooks,ctx);
 const q=ctx.qa;
 Object.assign(q.state,{user:{username:'synthetic-a',role:'analyst'},token:'synthetic-token-a',connected:true,runs:[{run_id:'a',capture:'cap'},{run_id:'b',capture:'cap'}],selected:'a',selectedIncident:'i-a',view:{job:{run_id:'a'},capture_evidence:{capture:{capture_id:'cap'}}}});
 return {q,doc,calls,timers,get:id=>doc.getElementById(id)};
}
test('A01 late report body from old account must not populate new account preview',async()=>{
 const pending=d(),h=harness(async()=>({ok:true,status:200,text:()=>pending.promise}));
 const first=h.q.loadReportPreview('a');await tick();
 h.q.adoptUser({username:'synthetic-b',role:'analyst'});
 Object.assign(h.q.state,{selected:'a',selectedIncident:'i-a',token:'synthetic-token-b',connected:true});
 h.get('report-preview').textContent='new account';
 pending.resolve('old account synthetic report');await first;
 assert.equal(h.get('report-preview').textContent,'new account');
});
test('A02 repeated report refresh for same selection: newer response wins',async()=>{
 const a=d(),b=d();let i=0;
 const h=harness(async()=>({ok:true,status:200,text:()=> (++i===1?a.promise:b.promise)}));
 const old=h.q.loadReportPreview('a');await tick();const fresh=h.q.loadReportPreview('a');await tick();
 b.resolve('new snapshot');await fresh;a.resolve('old snapshot');await old;
 assert.equal(h.get('report-preview').textContent,'new snapshot');
});
test('A03 delayed malformed JSON from old account is discarded before auth mutation',async()=>{
 const p=d(),h=harness(async()=>({ok:false,status:401,json:()=>p.promise}));
 const req=h.q.authenticatedRequest('/api/runs/a/status');await tick();
 h.q.adoptUser({username:'synthetic-b',role:'analyst'});h.q.state.token='new-token';p.reject(Error('malformed body'));
 await assert.rejects(req,{name:'StaleSessionError'});assert.equal(h.q.state.user.username,'synthetic-b');assert.equal(h.q.state.token,'new-token');
});
test('A04 delayed expiry from same principal before fresh bootstrap must not invalidate refreshed session',async()=>{
 const p=d(),h=harness(()=>p.promise);
 const req=h.q.authenticatedRequest('/api/runs/a/status');await tick();
 h.q.adoptBootstrap({user:{username:'synthetic-a',role:'analyst'},token:'refreshed-token',runs:[{run_id:'a',capture:'cap'}],captures:[]});
 p.resolve(response({message:'expired old session'},401));await assert.rejects(req);
 assert.equal(h.q.state.token,'refreshed-token');
});
test('A05 rapid A→B→A refresh rejects obsolete A response even with same ID',async()=>{
 const a=d(),b=d(),last=d();let index=0;const h=harness(()=>[a.promise,b.promise,last.promise][index++]);
 const set=(id,incident)=>{h.q.state.selected=id;h.q.state.selectedIncident=incident;h.q.state.requestSerial++};
 set('a','i-a');const old=h.q.refreshView('a');set('b','i-b');const mid=h.q.refreshView('b');set('a','i-a');const current=h.q.refreshView('a');
 last.resolve(response({job:{run_id:'a',marker:'current'},selected_incident_id:'i-a'}));assert.equal(await current,true);
 a.resolve(response({job:{run_id:'a',marker:'old'},selected_incident_id:'i-a'}));b.resolve(response({job:{run_id:'b'},selected_incident_id:'i-b'}));
 assert.equal(await old,false);assert.equal(await mid,false);assert.equal(h.q.state.view.job.marker,'current');
});
test('A06 refreshView rejects response identifying different run',async()=>{
 const h=harness(async()=>response({job:{run_id:'b'},selected_incident_id:'i-b'}));
 const result=await h.q.refreshView('a');assert.equal(result,false);assert.equal(h.q.state.view.job.run_id,'a');
});
test('A07 refreshView must not replace explicitly selected incident with different response incident',async()=>{
 const h=harness(async()=>response({job:{run_id:'a'},selected_incident_id:'i-b'}));
 const result=await h.q.refreshView('a','i-a');assert.equal(result,false);assert.equal(h.q.state.selectedIncident,'i-a');
});
test('A08 incomplete view cannot be accepted as verified',async()=>{
 const h=harness(async()=>response({}));const result=await h.q.refreshView('a');
 assert.equal(result,false);assert.equal(h.q.state.view.job.run_id,'a');
});
test('A09 failed authenticated write cannot echo arbitrary sensitive server text into UI error',async()=>{
 const h=harness(async()=>response({message:'synthetic-secret-marker'},500));
 // The actual legacy handler displays caught e.message; no real secret used.
 await assert.rejects(h.q.authenticatedRequest('/api/runs',{method:'POST',body:'{}'}),e=>!e.message.includes('synthetic-secret-marker'));
});
test('A10 viewer cannot inject a CSRF-bearing write into transport',async()=>{
 const h=harness();h.q.state.user.role='viewer';
 await assert.rejects(h.q.authenticatedRequest('/api/runs',{method:'POST',headers:{'X-PeelSight-Token':'synthetic'}}),e=>e.status===403);
 assert.equal(h.calls.length,0);
});
test('A11 server text passed through DOM builder stays literal, no markup nodes',()=>{
 const h=harness();const marker='<b>synthetic</b>';const n=h.q.el('p',{},marker);
 assert.equal(n.textContent,marker);assert.equal(n.children[0],marker);
});
test('A12 report path safely encodes run ID as one path segment',()=>{
 const h=harness();const id='synthetic/id';const result=h.q.runPath(id,'report','i a',{format:'markdown'});
 assert.equal(result,'runs/synthetic%2Fid/report?format=markdown&incident_id=i+a');
});
test('A13 monitoring disconnect during pending catalog must not issue a subsequent read',async()=>{
 const h=harness(),p=d();let statusReads=0;
 const client={getInterfaces:()=>p.promise,getStatus:async()=>{statusReads++;return {canStart:true}}};
 const c=h.q.mon.createMonitoringController({client});const pending=c.connect();c.disconnect();
 p.resolve({interfaces:[]});await pending;assert.equal(statusReads,0);assert.equal(h.timers.size,0);assert.equal(c.snapshot().active,false);
});
test('A14 duplicate monitoring refresh while catalog pending does not add another request/timer',async()=>{
 const h=harness(),p=d();let reads=0;
 const client={getInterfaces:()=>{reads++;return p.promise},getStatus:async()=>({canStart:true})};
 const c=h.q.mon.createMonitoringController({client,pollMs:2000});const start=c.connect();
 assert.equal(await c.refresh(),false);assert.equal(await c.connect(),false);assert.equal(reads,1);
 p.resolve({interfaces:[]});await start;assert.equal(h.timers.size,1);c.disconnect();assert.equal(h.timers.size,0);
});
test('A15 malformed monitoring capabilities must fail closed (dual Start/Stop)',()=>{
 const h=harness();const body={schema_version:'monitoring-status-v1',capability:'available',can_start:true,session:{session_id:'synthetic',can_stop:true,state:'running',recent_windows:[]}};
 const result=h.q.mon.parseStatus(body);assert.equal(result.canStart&&result.canStop,false);
});
test('A16 interrupted upload late success cannot reattach receipt after role switch',async()=>{
 const h=harness(),p=d();let n=0;
 const api={replaySafe:false,upload:()=>p.promise};
 const c=h.q.upload.createPcapController({api,makeId:()=>String(++n)});
 c.setContext({authenticated:true,principal:'synthetic-a',role:'analyst'});assert(c.selectFile({name:'x.pcap',size:24}));
 const work=c.upload();c.setContext({authenticated:true,principal:'synthetic-b',role:'viewer'});
 p.resolve({sourceId:'synthetic',packetCount:1});assert.equal(await work,false);assert.equal(c.getState().receipt,null);assert.equal(c.getState().file,null);
});
test('A17 canceled analysis before creation response must not issue status request afterward',async()=>{
 const h=harness(),p=d();let calls=[];
 const api=h.q.upload.createPcapApi(async req=>{calls.push(req.operation);if(req.operation==='run')return p.promise;return {status:200,body:{status:'ready',run_id:'run-a',capture_id:'cap-a'}}},{getAuth:()=>({token:'synthetic',role:'analyst'})});
 const abort=new AbortController();const run=api.run({sourceId:'cap-a',signal:abort.signal});abort.abort();p.resolve({status:200,body:{run_id:'run-a',capture_id:'cap-a'}});
 await run.catch(()=>{});assert.deepEqual(calls,['run']);
});
test('A18 incomplete upload analysis ready status without identity must fail closed',async()=>{
 const h=harness();const api=h.q.upload.createPcapApi(async()=>({status:200,body:{status:'ready'}}));
 await assert.rejects(api.pollRun({runId:'run-a',sourceId:'cap-a'}));
});
test('A19 repeated pagination clear/dispose removes rows and prevents further provider calls',async()=>{
 const h=harness();let n=0;const p=d();const ctl=new h.q.r3.EvidenceController({loadPage:()=>{n++;return p.promise}});
 const work=ctl.select({runId:'a',captureId:'cap',snapshot:'s'});ctl.clear();ctl.dispose();p.resolve({scopeKey:'wrong',rows:[]});assert.equal(await work,false);assert.equal(await ctl.retry(),false);assert.equal(await ctl.next(),false);assert.equal(n,1);assert.equal(ctl.state.rows.length,0);
});
test('A20 context drafts remain bounded during many distinct selection changes',()=>{
 const h=harness();h.get('decision').value='needs_more_evidence';h.get('rationale').value='synthetic';
 for(let i=0;i<1001;i++){h.q.state.selected='synthetic-'+i;h.q.saveDraft()}
 assert(h.q.state.drafts.size<=1000,'No draft retention limit observed: '+h.q.state.drafts.size);
});

test('A21 repeated navigation without host provider does not accumulate R3 notice nodes',()=>{
 const h=harness();
 for(let i=0;i<100;i++){h.q.showPage('summary');h.q.showPage('evidence');h.q.showPage('report')}
 const parent=h.get('page-summary');assert.equal(parent.children.length,1);
 assert.match(parent.textContent,/unavailable/i);
 h.q.clearSelection();assert.equal(parent.children.length,0);
});
