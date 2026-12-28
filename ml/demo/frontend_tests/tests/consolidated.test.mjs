import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
import examples from '../inputs/r2/fixtures/examples.mjs';
import expected from '../inputs/r2/fixtures/expected-results.mjs';
import {makeLargeSummary,makeLargePage} from '../inputs/r2/fixtures/provider.mjs';
const code=readFileSync(new URL('../../static/app.js',import.meta.url),'utf8');
const cut=code.indexOf("document.querySelectorAll('[data-icon]').forEach");assert(cut>0);
const raw=examples.diagnostics;
const settle=async()=>{for(let i=0;i<5;i++)await new Promise(r=>setImmediate(r))};
function harness(){
  class N{
    constructor(doc,tag='div'){this.ownerDocument=doc;this.tagName=tag;this.children=[];this.attrs={};this.style={};this.dataset={};this.events={};this.parentNode=null;this._text='';this.classList={add(){},remove(){},toggle(){}};this.value='';}
    set textContent(x){this.replaceChildren();this._text=String(x)}get textContent(){return [this._text,...this.children.map(x=>typeof x==='string'?x:x.textContent)].join(' ')}
    append(...items){for(const item of items){if(item instanceof N){item.remove();item.parentNode=this}this.children.push(item)}}
    replaceChildren(...items){for(const x of this.children)if(x instanceof N)x.parentNode=null;this.children=[];this._text='';this.append(...items)}
    remove(){if(this.parentNode){this.parentNode.children=this.parentNode.children.filter(x=>x!==this);this.parentNode=null}}
    setAttribute(k,v){this.attrs[k]=String(v)}removeAttribute(k){delete this.attrs[k]}
    addEventListener(k,fn){this.events[k]=fn}focus(){this.ownerDocument.activeElement=this}close(){this.open=false}
    walk(){return [this,...this.children.filter(x=>x instanceof N).flatMap(x=>x.walk())]}
  }
  const nodes=new Map(),doc={activeElement:null,querySelectorAll:()=>[],createElement:tag=>new N(doc,tag),getElementById:id=>{if(!nodes.has(id))nodes.set(id,new N(doc));return nodes.get(id)}};
  const calls=[];const ctx=vm.createContext({document:doc,Node:N,AbortController,structuredClone,URLSearchParams,location:{hash:''},history:{replaceState(){}},setTimeout:()=>1,clearTimeout(){},fetch:async(...x)=>{calls.push(x);throw Error('Network forbidden')},console});
  vm.runInContext(code.slice(0,cut)+`
    renderOverview=()=>{};renderSystem=()=>{};indexReferences=()=>{};renderHeader=()=>{};renderDetections=()=>{};
    renderSummary=()=>$('page-summary').replaceChildren('Existing investigation');
    renderEvidence=()=>$('page-evidence').replaceChildren('Existing evidence links');
    renderTimeline=()=>{};renderAnalysis=()=>{};renderAttack=()=>{};renderReview=()=>{};
    renderReport=()=>$('page-report').replaceChildren('Existing JSON and Markdown exports');
    renderNoIncident=()=>{$('page-evidence').replaceChildren('Existing capture evidence');$('page-summary').replaceChildren('No rule-seeded incident');$('page-report').replaceChildren('No incident report')};
    renderAudit=()=>$('page-summary').replaceChildren('Existing audit');
    u03Sync=()=>{};
    globalThis.qa={state,r3Begin,r3Accept,r3Fail,r3Sync,r3Prune,r3Clear,clearSelection,resetAccount,render,showPage,adoptUser,busy,entry:()=>r3Entry};`,ctx);
  const q=ctx.qa,get=id=>doc.getElementById(id);
  function select(a=raw,{incident=true,role='analyst',kind='pcap',user='qa'}={}){
    Object.assign(q.state,{user:{username:user,role},token:'synthetic',connected:true,loading:false,selected:a.run_id,selectedIncident:incident?'incident-1':null,
      runs:[{run_id:a.run_id,capture:'test',status:'ready'}],view:{job:{run_id:a.run_id},capture_evidence:{capture:{capture_id:a.capture_id},source_kind:kind},...(incident?{investigation:{},presentation:{}}:{})}});
    q.state.requestSerial++;q.render();
  }
  function accept(a=raw,opts={}){return q.r3Accept(q.r3Begin(),a,{snapshot:'synthetic-immutable',...opts})}
  function button(label){return get('page-evidence').walk().find(x=>x.tagName==='button'&&x.textContent.trim()===label)}
  return {q,get,select,accept,button,calls};
}
test('actual R3 served navigation mounts only supplemental content, preserves legacy controls and selection',async()=>{
 const h=harness();h.select();assert(h.get('page-summary').textContent.includes('unavailable'));
 assert(h.accept());await settle();assert.match(h.get('page-summary').textContent,/Existing investigation.*Bounded investigation analytics/s);assert.match(h.get('page-evidence').textContent,/Existing evidence links.*Evidence page loaded/s);
 assert.match(h.get('page-report').textContent,/Existing JSON and Markdown exports.*not a saved export/s);
 assert.equal(h.get('page-report').walk().filter(n=>n.tagName==='button').length,0);
 const entry=h.q.entry();h.q.render();assert.equal(h.q.entry(),entry);assert.equal(h.get('page-summary').children.filter(x=>x===entry.roots.summary).length,1);
 h.q.showPage('evidence');assert.equal(h.q.state.selected,raw.run_id);assert.equal(h.calls.length,0);
});
test('bounded provider unavailable: no invented cursor, next disabled',async()=>{
 const h=harness(),a=makeLargeSummary(expected);h.select(a);assert(h.accept(a));await settle();
 assert(h.button('Next page').disabled);assert.match(h.get('page-evidence').textContent,/Further evidence unavailable/);
 assert.match(h.get('page-summary').textContent,/review limit/);assert.match(h.get('page-summary').textContent,/100,000/);
});
test('bounded page next previous, numeric ordinals and exact ns; scope passed only to injected provider',async()=>{
 const h=harness(),a=makeLargeSummary(expected);h.select(a);let calls=0;
 const provider={async loadPage({scope,cursor}){calls++;const after=Number(cursor),rows=makeLargePage(a.capture_id,after);return {scopeKey:JSON.stringify([scope.runId,scope.captureId,scope.snapshot,scope.filtersKey,scope.accountEpoch]),cursor,after,rows,status:'ready',next:String(rows.at(-1).ordinal)}}};
 assert(h.accept(a,{provider}));await settle();assert(!h.button('Next page').disabled);
 h.button('Next page').events.click();await settle();assert.equal(calls,1);assert.match(h.get('page-evidence').textContent,/packet=26/);assert.match(h.get('page-evidence').textContent,/1700000000000000026/);
 h.button('Previous page').events.click();await settle();assert.match(h.get('page-evidence').textContent,/packet=1\b/);assert.equal(calls,1);assert.equal(h.calls.length,0);
});
test('stale continuation after investigation switch cannot repopulate old DOM',async()=>{
 const h=harness(),a=makeLargeSummary(expected);h.select(a);let release;
 const provider={loadPage:()=>new Promise(resolve=>{release=resolve})};
 assert(h.accept(a,{provider}));await settle();const old=h.q.entry().roots.evidence;h.button('Next page').events.click();
 h.select(raw);assert.equal(old.parentNode,null);assert(h.accept(raw));release({scopeKey:'wrong',cursor:'25',rows:[]});await settle();
 assert.notEqual(h.q.entry().roots.evidence,old);assert(!h.get('page-evidence').textContent.includes(a.capture_id));
});
test('older same-run response rejected and wrong run/capture rejected',()=>{
 const h=harness();h.select();const t1=h.q.r3Begin(),t2=h.q.r3Begin();
 assert.equal(h.q.r3Accept(t1,raw,{snapshot:'s'}),false);
 assert.equal(h.q.r3Accept(t2,{...raw,run_id:'wrong'},{snapshot:'s'}),false);
 assert.equal(h.q.r3Accept(t2,raw,{snapshot:'s'}),false); // failed request ticket is consumed
 const t3=h.q.r3Begin();assert.equal(h.q.r3Accept(t3,{...raw,capture_id:'wrong'},{snapshot:'s'}),false);
 assert.equal(h.q.r3Accept(t3,raw,{snapshot:'s'}),false);
 const t4=h.q.r3Begin();assert(h.q.r3Accept(t4,raw,{snapshot:'s'}));assert.equal(h.q.r3Accept(t4,raw,{snapshot:'s'}),false);
});
test('account change or disconnect clears supplemental state, no mutation',async()=>{
 const h=harness();h.select();assert(h.accept());const t=h.q.entry().token;
 h.q.adoptUser({username:'other',role:'viewer'});assert.equal(h.q.entry(),null);assert.equal(h.q.state.selected,null);assert.equal(h.q.r3Accept(t,raw,{snapshot:'s'}),false);
 h.select(raw,{role:'viewer'});assert(h.accept());h.q.state.connected=false;h.q.busy(false);assert.equal(h.q.entry(),null);assert.equal(h.calls.length,0);
});
test('unknown role, unauthenticated, audit, wrong view identity rejected',()=>{
 const h=harness();h.select(raw,{role:'unknown'});assert.equal(h.q.r3Begin(),null);
 h.select(raw,{kind:'web_auth'});assert.equal(h.q.r3Begin(),null);
 h.select();h.q.state.view.job.run_id='wrong';assert.equal(h.q.r3Begin(),null);
 h.select();h.q.state.user=null;assert.equal(h.q.r3Begin(),null);
});
test('capture-only results never fabricate an incident report',()=>{
 const h=harness();h.select(raw,{incident:false});assert(h.accept());assert.equal(h.q.entry().roots.report,undefined);assert.match(h.get('page-report').textContent,/No incident report/);
});
test('unknown and zero remain separate, category separation, untrusted strings text-only',async()=>{
 const h=harness();const a=structuredClone(raw);a.traffic.bytes=null;a.traffic.missing_sizes=0;
 h.select(a);assert(h.accept(a,{context:{alerts:{count:0,items:[{ref:'<img src=x onerror=alert(1)>',description:'synthetic'}]},incidents:{count:null}}}));await settle();
 const root=h.q.entry().roots.summary;assert.match(root.textContent,/Measured bytes\s+Unavailable/);assert.match(root.textContent,/Missing sizes\s+0/);assert.match(root.textContent,/Validated alerts/);assert.match(root.textContent,/Existing incidents/);assert.match(root.textContent,/Experimental candidates/);assert.match(root.textContent,/Network diagnostics/);
 assert.match(root.textContent,/<img src=x onerror=alert\(1\)>/);assert(!root.walk().some(x=>x.tagName==='img'));
});
test('malformed page retry remains on same scope and rejects wrong continuation',async()=>{
 const h=harness(),a=makeLargeSummary(expected);h.select(a);let attempts=0;
 const provider={async loadPage({scope,cursor}){attempts++;const after=Number(cursor),rows=makeLargePage(a.capture_id,after);return {scopeKey:attempts===1?'wrong':JSON.stringify([scope.runId,scope.captureId,scope.snapshot,scope.filtersKey,scope.accountEpoch]),cursor,after,rows,status:'ready',next:String(rows.at(-1).ordinal)}}};
 assert(h.accept(a,{provider}));await settle();h.button('Next page').events.click();await settle();assert.match(h.get('page-evidence').textContent,/Evidence request failed/);assert(!h.button('Retry page').disabled);
 h.button('Retry page').events.click();await settle();assert.match(h.get('page-evidence').textContent,/packet=26/);assert.equal(attempts,2);
});
test('malformed bounded initial data fails closed and no new endpoints added',()=>{
 const h=harness();h.select();assert.equal(h.accept({...raw,evidence:[{ordinal:1,ref:'wrong'}]}),false);assert.equal(h.q.entry(),null);assert.equal(h.calls.length,0);
});

test('pending response invalidated across disconnect and reconnect without a view change',()=>{
 const h=harness();h.select();const token=h.q.r3Begin();assert.match(h.get('page-summary').textContent,/Loading bounded/);
 h.q.state.connected=false;h.q.busy(false);
 h.q.state.connected=true;h.q.busy(false);assert.equal(h.q.r3Accept(token,raw,{snapshot:'s'}),false);
});

test('failed host read clears loading without replay or cross-scope errors',()=>{
 const h=harness();h.select();const old=h.q.r3Begin(),current=h.q.r3Begin();
 assert.equal(h.q.r3Fail(old),false);assert.match(h.get('page-summary').textContent,/Loading bounded/);
 assert.equal(h.q.r3Fail(current),true);assert.match(h.get('page-summary').textContent,/unavailable/);
 assert.equal(h.q.r3Accept(current,raw,{snapshot:'s'}),false);assert.equal(h.calls.length,0);
});
