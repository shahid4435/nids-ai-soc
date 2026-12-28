import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const served=readFileSync(new URL('../../static/app.js',import.meta.url),'utf8');
const cut=served.indexOf("document.querySelectorAll('[data-icon]').forEach");
assert(cut>0);
const settle=async()=>{for(let i=0;i<5;i++)await new Promise(r=>setImmediate(r));};
test('actual served app panels: injected synthetic fetch, auth gate, explicit operations, selected run preserved until Open',async()=>{
 class FakeNode{
  constructor(){this.children=[];this.dataset={};this.attrs={};this.value='';this.hidden=false;this.textContent='';this.open=false;this.disabled=false;this.events={};this.nodes=new Map();this.classList={add(){},remove(){},toggle(){}};}
  append(...a){this.children.push(...a);}replaceChildren(...a){this.children=a;}add(a){this.children.push(a);}
  setAttribute(k,v){this.attrs[k]=v;}removeAttribute(k){delete this.attrs[k];}
  querySelector(k){if(!this.nodes.has(k))this.nodes.set(k,new FakeNode());return this.nodes.get(k);}
  addEventListener(k,fn){this.events[k]=fn;}focus(){}close(){this.open=false;}
  fire(k,extra={}){return this.events[k]?.({target:this,preventDefault(){},...extra});}
 }
 const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new FakeNode());return nodes.get(id);};
 const calls=[];let session=null;let seq=0;
 const status=()=>({schema_version:'monitoring-status-v1',capability:'available',can_start:!session||session.state==='stopped',session});
 const file=new File([new Uint8Array(24)],'synthetic.pcap');
 const receipt={capture_id:'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',bytes:24,packet_count:1,sha256:'a'.repeat(64)};
 async function fetch(path,opts={}){
  calls.push({path,...opts});
  const body=typeof opts.body==='string'?JSON.parse(opts.body):opts.body;
  let payload,code=200;
  if(path==='/api/monitoring/interfaces')payload={schema_version:'interfaces-v1',interfaces:[{id:'i',label:'Synthetic interface'}]};
  else if(path==='/api/monitoring/status')payload=status();
  else if(path==='/api/monitoring/sessions'){assert.equal(body.interface_id,'i');assert(body.request_id);session={session_id:'s',interface_id:'i',state:'running',can_stop:true,latest_completed_run_id:null};payload=status();}
  else if(path==='/api/monitoring/sessions/s/stop'){assert.deepEqual(body,{});session={...session,state:'stopped',can_stop:false,latest_completed_run_id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'};payload=status();}
  else if(path==='/api/pcap/uploads'){assert.equal(opts.body,file);payload=receipt;code=201;}
  else if(path==='/api/runs'){assert.deepEqual(body,{capture_id:'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',ai_mode:'unavailable'});payload={run_id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',capture:'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'};code=202;}
  else if(path==='/api/runs/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/status')payload={run_id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',capture:'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',status:'ready'};
  else if(path==='/api/runs/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')payload={job:{run_id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',capture:'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',status:'ready'},selected_incident_id:null,incidents:[],capture_evidence:{capture:{capture_id:'retained-synthetic'},events:[],packets:[],records:[]}};
  else throw Error('Unexpected synthetic path '+path);
  return {status:code,ok:true,headers:{get:()=>null},json:async()=>structuredClone(payload)};
 }
 const ctx=vm.createContext({Node:FakeNode,Option:class{constructor(text,value){this.text=text;this.value=value;}},document:{getElementById:get,querySelectorAll:()=>[],createElement:()=>new FakeNode(),activeElement:null},fetch,URLSearchParams,location:{hash:''},setTimeout:()=>1,clearTimeout(){},structuredClone,AbortController,crypto:{randomUUID:()=>String(++seq)},console});
 vm.runInContext(served.slice(0,cut)+'\nrender=()=>{};renderOverview=()=>{};renderSystem=()=>{};navigate=()=>{};showPage=()=>{};saveDraft=()=>{};u03RenderPreview=()=>{};globalThis.qa={state,adoptBootstrap,adoptUser,connection,busy,u03Sync};',ctx);
 const d=ctx.qa,mon=id=>get('monitoring-api-root').querySelector('#monitoring-'+id),pcap=id=>get('pcap-api-root').querySelector('#pcap-'+id);
 d.connection(true);d.adoptBootstrap({user:{username:'viewer',role:'viewer'},token:'synthetic-view',runs:[],captures:[]});await settle();
 assert.equal(calls.length,0);assert(get('monitoring-api-panel').hidden);assert(get('pcap-api-panel').hidden);
 d.adoptBootstrap({user:{username:'qa',role:'analyst'},token:'synthetic-token',runs:[{run_id:'existing'},{run_id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',capture:'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}],captures:[]});d.state.selected='existing';await settle();
 assert.equal(calls.filter(r=>r.method==='POST').length,0);assert(!get('monitoring-api-panel').hidden);
 mon('interface').value='i';mon('interface').fire('change');mon('start').fire('click');await settle();
 assert.equal(mon('capture').textContent,'running');mon('stop').fire('click');await settle();assert.equal(mon('capture').textContent,'stopped');assert.equal(d.state.selected,'existing');
 pcap('file').files=[file];pcap('file').fire('change');await pcap('upload').fire('click');assert.equal(pcap('source').textContent,'upload:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');assert.equal(pcap('hash').textContent,receipt.sha256);await pcap('analyze').fire('click');
 assert.equal(pcap('run').textContent,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');assert.equal(d.state.selected,'existing');pcap('open').fire('click');await settle();assert.equal(d.state.selected,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
 for(const r of calls.filter(r=>r.method==='POST')){assert.equal(r.credentials,'same-origin');assert.equal(r.headers['X-PeelSight-Token'],'synthetic-token');}
 d.adoptBootstrap({user:{username:'other',role:'viewer'},token:'synthetic-other',runs:[],captures:[]});await settle();
 assert.equal(d.state.selected,null);assert(get('monitoring-api-panel').hidden);assert(get('pcap-api-panel').hidden);
 assert.equal(calls.filter(r=>r.method==='POST').length,4);
});
