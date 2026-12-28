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
const OTHER='upload:'+'b'.repeat(32);
const RUN='c'.repeat(32);
const receipt={capture_id:CAP,packet_count:1,bytes:24,sha256:'d'.repeat(64)};
const ok=body=>({status:200,body});
const ready={run_id:RUN,capture:CAP,status:'ready'};

for(const [name,patch] of [
 ['valid minimum',{packet_count:1}],
 ['valid maximum',{packet_count:100000}],
 ['zero packets',{packet_count:0}],
 ['excess packets',{packet_count:100001}],
 ['fractional packets',{packet_count:1.5}],
 ['missing packets',{packet_count:undefined}],
 ['null packets',{packet_count:null}],
 ['malformed capture',{capture_id:'upload:abc'}],
 ['uppercase capture',{capture_id:'upload:'+'A'.repeat(32)}],
 ['missing capture',{capture_id:undefined}],
 ['invalid SHA256',{sha256:'invalid'}],
 ['invalid bytes',{bytes:0}]
]){
 test('D11 '+name,()=>{
   const {q}=harness();
   const call=()=>q.upload.mapUpload(ok({...receipt,...patch}));
   if(name.startsWith('valid '))assert.equal(call().captureId,CAP);
   else assert.throws(call);
 });
}

for(const [name,creation,status,accepted] of [
 ['matching identities',ready,ready,true],
 ['missing creation capture',{run_id:RUN},ready,false],
 ['wrong creation capture',{...ready,capture:OTHER},ready,false],
 ['legacy creation field',{run_id:RUN,capture_id:CAP},ready,false],
 ['short run ID',{...ready,run_id:'abc'},ready,false],
 ['uppercase run ID',{...ready,run_id:'C'.repeat(32)},ready,false],
 ['missing poll run ID',ready,{capture:CAP,status:'ready'},false],
 ['wrong poll run ID',ready,{...ready,run_id:'e'.repeat(32)},false],
 ['missing poll capture',ready,{run_id:RUN,status:'ready'},false],
 ['wrong poll capture',ready,{...ready,capture:OTHER},false],
 ['legacy poll field',ready,{run_id:RUN,capture_id:CAP,status:'ready'},false],
 ['wrong running capture',ready,{...ready,capture:OTHER,status:'running'},false]
]){
 test('D09 '+name,async()=>{
   const {q}=harness();
   const api=q.upload.createPcapApi(async req=>{
     if(req.operation==='run'){
       assert.equal(req.body.capture_id,CAP);
       return ok(creation);
     }
     return ok(status);
   },{maxPolls:2,sleep:async()=>{}});
   const call=()=>api.run({sourceId:CAP,requestId:'synthetic'});
   if(accepted)assert.equal((await call()).runId,RUN);
   else await assert.rejects(call);
 });
}

test('D11 receipt byte mismatch rejected',async()=>{
 const {q}=harness();
 const api=q.upload.createPcapApi(async()=>ok({...receipt,bytes:25}));
 await assert.rejects(()=>api.upload({
   file:{name:'synthetic.pcap',size:24},
   requestId:'synthetic'
 }));
});
