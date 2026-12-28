import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createPcapApi,mapUpload} from '../subjects/l06/pcap-api.mjs';
import {createPcapController} from '../subjects/l06/pcap-controller.mjs';
import {createMonitoringClient} from '../subjects/monitoring/ml/demo/static/monitoring-api.mjs';
import {createMonitoringController} from '../subjects/monitoring/ml/demo/static/monitoring-controller.mjs';
import {createMonitoringMock} from '../subjects/monitoring/ml/demo/static/monitoring-mock.mjs';
const auth=()=>({token:'synthetic-token',role:'analyst'});
const context={authenticated:true,principal:'synthetic',role:'analyst'};
const file=new File([new Uint8Array(24)],'synthetic.pcap');
const receipt={capture_id:'capture-local',bytes:24,packet_count:0,sha256:'a'.repeat(64)};
const response=(status,body,headers={})=>({status,body,headers});
test('strict receipt rejects legacy, malformed bytes/hash/count; zero retained',()=>{
 for(const body of [{source_id:'old',packet_count:0},{...receipt,bytes:0},{...receipt,sha256:'bad'},{...receipt,packet_count:100001},{...receipt,packet_count:null}])
  assert.throws(()=>mapUpload(response(201,body)));
 assert.equal(mapUpload(response(201,receipt)).packetCount,0);
});
test('strict raw File and authenticated header; analysis POST once, GET running then ready',async()=>{
 const calls=[];let reads=0;const api=createPcapApi(async r=>{calls.push(r);if(r.operation==='upload')return response(201,receipt);if(r.operation==='run')return response(202,{run_id:'r',capture_id:receipt.capture_id});return response(200,{run_id:'r',status:++reads===1?'running':'ready'});},{getAuth:auth,sleep:async()=>{}});
 const c=createPcapController({api,makeId:()=> 'synthetic-id'});c.setContext(context);assert(c.selectFile(file));assert(await c.upload());
 assert.deepEqual(c.getState().receipt,receipt);assert(await c.analyze());
 assert.equal(calls[0].body,file);assert.equal(calls[0].headers['Content-Type'],'application/octet-stream');assert.equal(calls[0].headers['X-PeelSight-Token'],'synthetic-token');
 assert.deepEqual(calls[1].body,{capture_id:receipt.capture_id,ai_mode:'unavailable'});assert.deepEqual(calls.map(r=>r.method),['POST','POST','GET','GET']);assert.equal(c.getState().runId,'r');
});
test('strict uncertain upload and run creation never replay on retry or background',async()=>{
 let uploads=0,runs=0;
 const api=createPcapApi(async r=>{if(r.operation==='upload'){uploads++;throw Error('response lost');}runs++;throw Error('response lost');},{getAuth:auth});
 const c=createPcapController({api,makeId:()=> 'r'});c.setContext(context);c.selectFile(file);assert.equal(await c.upload(),false);assert.equal(await c.retry(),false);assert.equal(uploads,1);assert.equal(runs,0);
 const api2=createPcapApi(async r=>{if(r.operation==='upload')return response(201,receipt);runs++;throw Error('response lost');},{getAuth:auth});
 const d=createPcapController({api:api2,makeId:()=> 'r'});d.setContext(context);d.selectFile(file);assert(await d.upload());assert.equal(await d.analyze(),false);assert.equal(await d.retry(),false);assert.equal(runs,1);assert.deepEqual(d.getState().receipt,receipt);
});
test('known run polling network failure resumes GET only; receipt retained',async()=>{
 let posts=0,reads=0;
 const api=createPcapApi(async r=>{if(r.operation==='upload')return response(201,receipt);if(r.operation==='run'){posts++;return response(202,{run_id:'known'});}if(++reads===1)throw Error('lost read');return response(200,{run_id:'known',status:'ready'});},{getAuth:auth,sleep:async()=>{}});
 const c=createPcapController({api,makeId:()=> 'id'});c.setContext(context);c.selectFile(file);assert(await c.upload());assert.equal(await c.analyze(),false);
 assert.equal(c.getState().runId,'known');assert(await c.retry());assert.equal(posts,1);assert.equal(reads,2);assert.deepEqual(c.getState().receipt,receipt);
});
test('terminal analysis failure retains receipt and no creation retry',async()=>{
 const calls=[];const api=createPcapApi(async r=>{calls.push(r);return r.operation==='upload'?response(201,receipt):r.operation==='run'?response(202,{run_id:'r'}):response(200,{run_id:'r',status:'failed',error:'fixture failure'});},{getAuth:auth});
 const c=createPcapController({api,makeId:()=> 'id'});c.setContext(context);c.selectFile(file);assert(await c.upload());assert.equal(await c.analyze(),false);assert.equal(await c.retry(),false);assert.deepEqual(c.getState().receipt,receipt);assert.equal(calls.length,3);
});
test('strict 429 Retry-After only schedules status GET, not writes',async()=>{
 const delays=[],calls=[];let reads=0;
 const api=createPcapApi(async r=>{calls.push(r.method);return r.operation==='run'?response(202,{run_id:'r'}):++reads===1?response(429,{error:'rate limit'},{'retry-after':'5'}):response(200,{run_id:'r',status:'ready'});},{getAuth:auth,sleep:async ms=>delays.push(ms)});
 await api.run({sourceId:'capture-local'});assert.deepEqual(calls,['POST','GET','GET']);assert.deepEqual(delays,[5000]);
});
test('strict auth gate rejects missing token and viewer before transport',async()=>{
 for(const a of [{role:'analyst'},{role:'analyst',token:' '},{role:'viewer',token:'synthetic'}]){
  let calls=0;const transport=async()=>{calls++;throw Error('unexpected');};
  const upload=createPcapApi(transport,{getAuth:()=>a});await assert.rejects(upload.upload({file}),{status:403});
  const mon=createMonitoringClient(transport,{getAuth:()=>a});await assert.rejects(mon.start('i','r'),{status:403});assert.equal(calls,0);
 }
});
test('strict receipt size mismatch rejects successful status; run status identity mismatch rejects',async()=>{
 const api=createPcapApi(async r=>r.operation==='upload'?response(201,{...receipt,bytes:23}):r.operation==='run'?response(202,{run_id:'r'}):response(200,{run_id:'other',status:'ready'}),{getAuth:auth});
 await assert.rejects(api.upload({file}),/byte count/);await assert.rejects(api.run({sourceId:'capture-local'}),/Mismatched/);
});
test('served source bundles modules in existing app.js without runtime import, preserves original routes',()=>{
 const base='../../../../static/';
 const src=readFileSync(new URL(base+'app.js',import.meta.url),'utf8'),html=readFileSync(new URL(base+'index.html',import.meta.url),'utf8');
 assert(!src.includes("import('./monitoring-ui.mjs')"));assert(!src.includes('createMonitoringMock()'));
 for(const x of ['/api/pcap/uploads','/api/runs/','/api/monitoring/status','X-PeelSight-Token','function syncUploadCompatibility','function syncMonitoringCompatibility','function openCompatibleRun'])assert(src.includes(x),x);
 assert.match(html,/id="pcap-api-root"/);assert.match(html,/id="monitoring-api-root"/);
 assert(src.includes("runPath(id,'report',incident"));
});
test('real-mode controller refuses unknown role even if direct handlers called',async()=>{
 let calls=0;const c=createPcapController({api:{upload:async()=>{calls++;}}});c.setContext({authenticated:true,principal:'x',role:'unknown'});assert.equal(c.selectFile(file),false);assert.equal(await c.upload(),false);assert.equal(calls,0);
});
test('lost Start and Stop responses reconcile via status before fresh Start ID',async()=>{
 const mock=createMonitoringMock();let seq=0,loseStart=true,loseStop=true;
 const client=createMonitoringClient(async r=>{
  const result=await mock.transport(r);
  if(r.path==='/api/monitoring/sessions'&&loseStart){loseStart=false;throw Error('lost accepted start');}
  if(r.path.endsWith('/stop')&&loseStop){loseStop=false;throw Error('lost accepted stop');}
  return result;
 });
 const c=createMonitoringController({client,makeRequestId:()=>String(++seq),pollMs:60000});
 try{
  assert(await c.connect());assert(c.selectInterface('mock-eth0'));assert.equal(await c.start(),false);
  assert(await c.refresh());assert.equal(c.snapshot().status.captureState,'running');assert.equal(await c.stop(),false);
  assert(await c.refresh());assert.equal(c.snapshot().status.captureState,'stopped');assert(await c.start());
  const starts=mock.getRequests().filter(x=>x.path==='/api/monitoring/sessions');assert.equal(starts.length,2);assert.notEqual(starts[0].body.request_id,starts[1].body.request_id);
 }finally{c.disconnect();}
});
test('new strict API refuses legacy receipt response despite successful HTTP',async()=>{
 const api=createPcapApi(async()=>response(201,{source_id:'s',packet_count:0}),{getAuth:auth});
 await assert.rejects(api.upload({file}),/source ID/);
});
