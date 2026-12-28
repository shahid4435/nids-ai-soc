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


const CAP='upload:'+'a'.repeat(32);
const RUN='b'.repeat(32);
const DIGEST='c'.repeat(64);
const receipt={capture_id:CAP,packet_count:1,bytes:24,sha256:DIGEST};
const ok=body=>({status:200,body});
const ready={run_id:RUN,capture:CAP,status:'ready'};

for(const [name,value,accepted] of [
 ['valid lowercase digest',DIGEST,true],
 ['valid uppercase digest',DIGEST.toUpperCase(),true],
 ['single-element array',[DIGEST],false],
 ['nested array',[[DIGEST]],false],
 ['empty array',[],false],
 ['object',{},false],
 ['coercible object',{toString:()=>DIGEST},false],
 ['number',123,false],
 ['boolean',true,false],
 ['null',null,false],
 ['missing',undefined,false],
 ['invalid string','not-a-digest',false]
]){
 test('R51 SHA256 '+name,()=>{
   const {q}=harness();
   const call=()=>q.upload.mapUpload(ok({...receipt,sha256:value}));
   if(accepted)assert.equal(call().sha256,value);
   else assert.throws(call);
 });
}

test('R51 A17 cancellation during pending creation',async()=>{
 const {q}=harness();
 const pending=d();
 const controller=new AbortController();
 const calls=[];
 const api=q.upload.createPcapApi(async req=>{
   calls.push(req.operation);
   if(req.operation==='run')return pending.promise;
   return ok(ready);
 });
 const result=api.run({sourceId:CAP,signal:controller.signal});
 controller.abort();
 pending.resolve(ok(ready));
 await assert.rejects(result,{name:'AbortError'});
 assert.deepEqual(calls,['run']);
});

test('R51 A17 already aborted creation sends no request',async()=>{
 const {q}=harness();
 const controller=new AbortController();
 controller.abort();
 let calls=0;
 const api=q.upload.createPcapApi(async()=>{
   calls++;return ok(ready);
 });
 await assert.rejects(
   ()=>api.run({sourceId:CAP,signal:controller.signal}),
   {name:'AbortError'}
 );
 assert.equal(calls,0);
});

test('R51 A17 already aborted polling sends no request',async()=>{
 const {q}=harness();
 const controller=new AbortController();
 controller.abort();
 let calls=0;
 const api=q.upload.createPcapApi(async()=>{
   calls++;return ok(ready);
 });
 await assert.rejects(
   ()=>api.pollRun({runId:RUN,sourceId:CAP,signal:controller.signal}),
   {name:'AbortError'}
 );
 assert.equal(calls,0);
});

test('R51 A17 normal creation and polling preserved',async()=>{
 const {q}=harness();
 const calls=[];
 const api=q.upload.createPcapApi(async req=>{
   calls.push(req.operation);return ok(ready);
 });
 const result=await api.run({sourceId:CAP});
 assert.equal(result.runId,RUN);
 assert.deepEqual(calls,['run','status']);
});

for(const [name,body] of [
 ['message',{message:'SYNTHETIC_PRIVATE_TOKEN'}],
 ['error',{error:'SYNTHETIC_PRIVATE_TOKEN'}],
 ['nested error',{error:{message:'SYNTHETIC_PRIVATE_TOKEN'}}]
]){
 test('R51 A09 rejects sensitive '+name,async()=>{
   const deferred=d(),h=harness(()=>deferred.promise);
   const pending=h.q.authenticatedRequest('/api/runs',{
     method:'POST',body:'{}'
   });
   assert.equal(h.calls.length,1);
   deferred.resolve(response(body,500));
   await assert.rejects(pending,error=>{
     assert.equal(error.status,500);
     assert.equal(error.message,'Request failed (500)');
     assert.equal(error.details,null);
     assert(!JSON.stringify(error).includes('SYNTHETIC_PRIVATE_TOKEN'));
     return true;
   });
 });
}

test('R51 A09 successful authenticated write preserved',async()=>{
 const deferred=d(),h=harness(()=>deferred.promise);
 const pending=h.q.authenticatedRequest('/api/runs',{
   method:'POST',body:'{}'
 });
 assert.equal(h.calls.length,1);
 deferred.resolve(response(ready,200));
 const result=await pending;
 assert.equal(result.status,200);
 assert.equal(result.body.run_id,RUN);
});

test('R51 A17 authenticated contract-compatible original audit scenario',async()=>{
 const h=harness(),p=d();let calls=[];
 const api=h.q.upload.createPcapApi(async req=>{
   calls.push(req.operation);
   if(req.operation==='run')return p.promise;
   return {status:200,body:{status:'ready',run_id:RUN,capture:CAP}};
 },{getAuth:()=>({token:'synthetic',role:'analyst'})});

 const abort=new AbortController();
 const run=api.run({sourceId:CAP,signal:abort.signal});
 assert.deepEqual(calls,['run']);
 abort.abort();
 p.resolve({status:200,body:{run_id:RUN,capture:CAP}});

 await assert.rejects(run,{name:'AbortError'});
 assert.deepEqual(calls,['run']);
});

test('R51 A17 legacy invalid source fails before transport',async()=>{
 const h=harness();let calls=[];
 const api=h.q.upload.createPcapApi(async req=>{
   calls.push(req.operation);
 },{getAuth:()=>({token:'synthetic',role:'analyst'})});

 await assert.rejects(
   api.run({sourceId:'cap-a'}),
   /Invalid source ID/
 );
 assert.deepEqual(calls,[]);
});
