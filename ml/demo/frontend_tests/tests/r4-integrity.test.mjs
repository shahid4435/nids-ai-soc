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

test('R4-01 null response preserves existing evidence',async()=>{
  const h=harness(async()=>response(null));
  const before=h.q.state.view;
  assert.equal(await h.q.refreshView('a'),false);
  assert.equal(h.q.state.view,before);
});

test('R4-02 malformed capture preserves existing evidence',async()=>{
  const h=harness(async()=>response({
    job:{run_id:'a'},selected_incident_id:'i-a',
    capture_evidence:{capture:{}}
  }));
  const before=h.q.state.view;
  assert.equal(await h.q.refreshView('a'),false);
  assert.equal(h.q.state.view,before);
});

test('R4-03 malformed investigation is rejected',async()=>{
  const h=harness(async()=>response({
    job:{run_id:'a'},selected_incident_id:'i-a',
    investigation:{},presentation:{}
  }));
  assert.equal(await h.q.refreshView('a'),false);
});

test('R4-04 delayed report failure cannot overwrite newer success',async()=>{
  const a=d(),b=d();let i=0;
  const h=harness(()=> (++i===1?a.promise:b.promise));
  const old=h.q.loadReportPreview('a');await tick();
  const fresh=h.q.loadReportPreview('a');await tick();
  b.resolve(response('new report'));await fresh;
  a.reject(Error('old failure'));await old;
  assert.equal(h.get('report-preview').textContent,'new report');
  assert.equal(h.get('error').textContent,'');
});

test('R4-05 stale report expiry cannot invalidate newer request',async()=>{
  const a=d(),b=d();let i=0;
  const h=harness(()=> (++i===1?a.promise:b.promise));
  const old=h.q.loadReportPreview('a');await tick();
  const fresh=h.q.loadReportPreview('a');await tick();
  b.resolve(response('new report'));await fresh;
  a.resolve(response({},401));await old;
  assert.equal(h.q.state.token,'synthetic-token-a');
  assert.equal(h.get('report-preview').textContent,'new report');
});

test('R4-06 cleared selection rejects pending report',async()=>{
  const p=d(),h=harness(()=>p.promise);
  const pending=h.q.loadReportPreview('a');await tick();
  h.q.clearSelection();
  h.get('report-preview').textContent='';
  p.resolve(response('obsolete report'));await pending;
  assert.equal(h.get('report-preview').textContent,'');
});

test('R4-07 incomplete identity-only response cannot verify evidence',async()=>{
  const h=harness(async()=>response({
    job:{run_id:'a'},selected_incident_id:'i-a'
  }));
  const before=h.q.state.view;
  assert.equal(await h.q.refreshView('a'),false);
  assert.equal(h.q.state.view,before);
});

function completeView(id,incident,marker){
 return {
  job:{run_id:id,capture:'cap',status:'ready',marker},
  selected_incident_id:incident,
  incidents:[{incident_id:incident}],
  capture_evidence:{capture:{capture_id:'cap'}},
  investigation:{
   incident:{incident_id:incident},
   capture:{capture_id:'cap'},
   alerts:[],observations:[],sessions:[],
   pipeline_status:[],packets:[]
  },
  presentation:{
   sections:{
    analysis:{data:{observed_facts:[],findings:[],unknowns:[]}},
    timeline:{data:{entries:[]}},
    attack_mappings:{data:{mappings:[]}},
    analyst_reviews:{data:{history:[]}}
   }
  }
 };
}

test('R4-08 structurally complete investigation is accepted',async()=>{
 const h=harness(async()=>response(completeView('a','i-a','valid')));
 assert.equal(await h.q.refreshView('a'),true);
 assert.equal(h.q.state.view.job.marker,'valid');
});

test('R4-09 rapid A-B-A accepts only latest complete evidence',async()=>{
 const a=d(),b=d(),last=d();let i=0;
 const h=harness(()=>[a.promise,b.promise,last.promise][i++]);
 const set=(id,incident)=>{
  h.q.state.selected=id;
  h.q.state.selectedIncident=incident;
  h.q.state.requestSerial++;
 };
 set('a','i-a');const old=h.q.refreshView('a');
 set('b','i-b');const mid=h.q.refreshView('b');
 set('a','i-a');const current=h.q.refreshView('a');
 last.resolve(response(completeView('a','i-a','current')));
 assert.equal(await current,true);
 a.resolve(response(completeView('a','i-a','old')));
 b.resolve(response(completeView('b','i-b','middle')));
 assert.equal(await old,false);
 assert.equal(await mid,false);
 assert.equal(h.q.state.view.job.marker,'current');
});

test('R4-10 conflicting retained capture is rejected',async()=>{
 const v=completeView('a','i-a','invalid');
 v.capture_evidence.capture.capture_id='different-capture';
 const h=harness(async()=>response(v));
 const before=h.q.state.view;
 assert.equal(await h.q.refreshView('a'),false);
 assert.equal(h.q.state.view,before);
});

test('R4-11 capture-only evidence without incident is accepted',async()=>{
 const h=harness(async()=>response({
  job:{run_id:'a',capture:'cap',status:'ready'},
  selected_incident_id:null,
  incidents:[],
  capture_evidence:{capture:{capture_id:'cap'},packets:[]}
 }));
 h.q.state.selectedIncident=null;
 assert.equal(await h.q.refreshView('a'),true);
 assert.equal(h.q.state.selectedIncident,null);
});

test('R4-12 nested incident mismatch is rejected',async()=>{
 const v=completeView('a','i-a','invalid');
 v.investigation.incident.incident_id='i-b';
 const h=harness(async()=>response(v));
 const before=h.q.state.view;
 assert.equal(await h.q.refreshView('a'),false);
 assert.equal(h.q.state.view,before);
});

test('R4-13 logout rejects pending investigation response',async()=>{
 const p=d(),h=harness(()=>p.promise);
 const pending=h.q.refreshView('a');
 await tick();
 h.q.resetAccount();
 h.q.state.user=null;
 h.q.state.token=null;
 p.resolve(response(completeView('a','i-a','obsolete')));
 await pending.catch(e=>assert.equal(e.name,'StaleSessionError'));
 assert.equal(h.q.state.view,null);
});

