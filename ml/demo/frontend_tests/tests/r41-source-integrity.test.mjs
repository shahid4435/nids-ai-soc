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


function sourceView(source='cap',retained='retained-1'){
 return {
  job:{run_id:'a',capture:source,status:'ready'},
  selected_incident_id:null,
  incidents:[],
  capture_evidence:{
   capture:{capture_id:retained},
   events:[],packets:[],records:[]
  }
 };
}

test('R41-01 conflicting catalog source preserves verified evidence',async()=>{
 const h=harness(async()=>response(sourceView('wrong-source')));
 h.q.state.selectedIncident=null;
 const before=h.q.state.view;
 const catalog=h.q.state.runs;
 assert.equal(await h.q.refreshView('a'),false);
 assert.equal(h.q.state.view,before);
 assert.equal(h.q.state.runs,catalog);
});

test('R41-02 matching source with distinct retained ID is accepted',async()=>{
 const h=harness(async()=>response(sourceView()));
 h.q.state.selectedIncident=null;
 assert.equal(await h.q.refreshView('a'),true);
 assert.equal(h.q.state.view.job.capture,'cap');
 assert.equal(h.q.state.view.capture_evidence.capture.capture_id,'retained-1');
});

test('R41-03 missing known source identity is rejected',async()=>{
 const v=sourceView();
 delete v.job.capture;
 const h=harness(async()=>response(v));
 h.q.state.selectedIncident=null;
 const before=h.q.state.view;
 assert.equal(await h.q.refreshView('a'),false);
 assert.equal(h.q.state.view,before);
});

test('R41-04 malformed source identity is rejected',async()=>{
 const h=harness(async()=>response(sourceView(123)));
 h.q.state.selectedIncident=null;
 assert.equal(await h.q.refreshView('a'),false);
});

test('R41-05 historical source remains distinct from retained ID',async()=>{
 const source='auth:synthetic-ftp';
 const h=harness(async()=>response(sourceView(source,'retained-ftp')));
 h.q.state.runs[0].capture=source;
 h.q.state.selectedIncident=null;
 assert.equal(await h.q.refreshView('a'),true);
});

test('R41-06 empty evidence and no incident are accepted',async()=>{
 const h=harness(async()=>response(sourceView()));
 h.q.state.selectedIncident=null;
 assert.equal(await h.q.refreshView('a'),true);
 assert.equal(h.q.state.selectedIncident,null);
 assert.equal(h.q.state.view.capture_evidence.packets.length,0);
});

test('R41-07 previous verified source conflict is rejected',async()=>{
 const h=harness(async()=>response(sourceView()));
 h.q.state.selectedIncident=null;
 h.q.state.view.job.capture='previous-source';
 const before=h.q.state.view;
 assert.equal(await h.q.refreshView('a'),false);
 assert.equal(h.q.state.view,before);
});

