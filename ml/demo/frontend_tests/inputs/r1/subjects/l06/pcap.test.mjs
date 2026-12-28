import test from 'node:test';
import assert from 'node:assert/strict';
import {createPcapApi, mapUpload, mapRun, MAX_BYTES, MAX_PACKETS} from './pcap-api.mjs';
import {createPcapController} from './pcap-controller.mjs';
import {createMockTransport} from './pcap-mock.mjs';
const sample={name:'sample.pcap',size:4096};
const context={authenticated:true,principal:'synthetic',role:'analyst'};
function setup(opts={}){
  const mock=createMockTransport({stepMs:0,...opts});let id=0;const opened=[],states=[];
  const c=createPcapController({api:createPcapApi(mock.transport,{fixtureMode:true}),makeId:()=>String(++id),navigate:r=>opened.push(r),onChange:s=>states.push(s)});
  c.setContext(context);return {mock,c,opened,states,S:()=>c.getState()};
}
test('successful two-step upload and analysis; navigation only after completion',async()=>{
  const {c,S,opened,mock}=setup();assert(c.selectFile(sample));assert.equal(c.openInvestigation(),false);
  assert(await c.upload());assert.equal(S().phase,'uploaded');assert.equal(S().uploadProgress,100);
  assert.equal(S().analysisProgress,0);assert.equal(S().runId,null);assert.equal(c.openInvestigation(),false);
  assert(await c.analyze());assert.equal(S().phase,'ready');assert.equal(S().analysisProgress,100);
  assert(c.openInvestigation());assert.deepEqual(opened,[S().runId]);assert.equal(mock.requests[1].sourceId,S().sourceId);
});
test('rejects oversized file without a request; accepts exact 16 MiB',async()=>{
  const {c,S,mock}=setup();assert.equal(c.selectFile({name:'large.pcap',size:MAX_BYTES+1}),false);
  assert.match(S().message,/16 MiB/);assert.equal(await c.upload(),false);assert.equal(mock.requests.length,0);
  assert(c.selectFile({name:'edge.pcap',size:MAX_BYTES}));assert(await c.upload());
});
test('empty and unsupported files rejected',()=>{
  const {c}=setup();assert.equal(c.selectFile({name:'empty.pcap',size:0}),false);
  assert.equal(c.selectFile({name:'other.txt',size:1}),false);assert(c.selectFile({name:'CAP.PCAP',size:1}));
});
test('file selection never reads PCAP contents',async()=>{
  const {c}=setup();const f={...sample,arrayBuffer(){throw Error('read forbidden');},stream(){throw Error('read forbidden');}};
  assert(c.selectFile(f));assert(await c.upload());
});
test('server-side synthetic packet count rejection and boundary',async()=>{
  const {c,S,mock}=setup({packetCount:MAX_PACKETS+1});c.selectFile(sample);assert.equal(await c.upload(),false);
  assert.equal(S().phase,'upload_error');assert.match(S().message,/100,000/);assert.equal(S().sourceId,null);
  mock.setPacketCount(MAX_PACKETS);assert(await c.retry());assert.equal(S().packetCount,MAX_PACKETS);
});
test('failed upload retries same ID without starting analysis',async()=>{
  const {c,S,mock}=setup();c.selectFile(sample);mock.failNext('upload');
  assert.equal(await c.upload(),false);assert.equal(S().phase,'upload_error');assert.equal(await c.analyze(),false);
  assert(await c.retry());assert.equal(mock.requests[0].requestId,mock.requests[1].requestId);
});
test('upload interruption retries same ID and ignores aborted completion',async()=>{
  const {c,S,mock}=setup({stepMs:5});c.selectFile(sample);const p=c.upload();assert(c.cancel());
  assert.equal(S().phase,'upload_interrupted');assert.equal(await p,false);assert.equal(S().sourceId,null);
  assert(await c.retry());assert.equal(mock.requests[0].requestId,mock.requests[1].requestId);
});
test('double upload clicks and file changes while uploading blocked',async()=>{
  const {c,mock}=setup();c.selectFile(sample);const p=c.upload();assert.equal(await c.upload(),false);
  assert.equal(c.selectFile({name:'two.pcap',size:1}),false);assert(await p);assert.equal(mock.counts().uploads,1);
});
test('double analysis clicks blocked, upload and run have distinct IDs',async()=>{
  const {c,mock}=setup();c.selectFile(sample);await c.upload();const p=c.analyze();assert.equal(await c.analyze(),false);
  assert(await p);assert.equal(mock.counts().runs,1);assert.notEqual(mock.requests[0].requestId,mock.requests[1].requestId);
});
test('lost response after accepted upload retries without duplicate source',async()=>{
  const {c,mock,S}=setup();c.selectFile(sample);mock.failNext('upload','after');assert.equal(await c.upload(),false);
  assert.equal(S().sourceId,null);assert.equal(mock.counts().uploads,1);assert(await c.retry());assert.equal(mock.counts().uploads,1);
});
test('analysis failure retry preserves source and upload completion',async()=>{
  const {c,S,mock}=setup();c.selectFile(sample);await c.upload();const source=S().sourceId;
  mock.failNext('run');assert.equal(await c.analyze(),false);assert.equal(S().phase,'analysis_error');
  assert.equal(S().sourceId,source);assert.equal(S().uploadProgress,100);assert.equal(S().runId,null);
  assert(await c.retry());assert.equal(mock.requests[1].requestId,mock.requests[2].requestId);assert.equal(mock.counts().uploads,1);
});
test('lost analysis response safely retries without duplicate run',async()=>{
  const {c,mock}=setup();c.selectFile(sample);await c.upload();mock.failNext('run','after');
  assert.equal(await c.analyze(),false);assert.equal(mock.counts().runs,1);assert(await c.retry());assert.equal(mock.counts().runs,1);
});
test('analysis interruption preserves source and retries same ID',async()=>{
  const {c,S,mock}=setup();c.selectFile(sample);await c.upload();const source=S().sourceId;
  const p=c.analyze();assert(c.cancel());assert.equal(await p,false);assert.equal(S().phase,'analysis_interrupted');
  assert.equal(S().sourceId,source);assert(await c.retry());assert.equal(mock.requests[1].requestId,mock.requests[2].requestId);
});
test('unauthenticated and viewer cannot upload; admin can',async()=>{
  const {c,mock}=setup();for(const ctx of [null,{...context,role:'viewer'}]){
    c.setContext(ctx);assert.equal(c.selectFile(sample),false);assert.equal(await c.upload(),false);assert.equal(c.openInvestigation(),false);
  }assert.equal(mock.requests.length,0);c.setContext({...context,role:'admin'});assert(c.selectFile(sample));assert(await c.upload());
});
test('logout during upload discards even a transport that ignores abort',async()=>{
  let finish;const api={upload:()=>new Promise(resolve=>{finish=resolve;})};
  const c=createPcapController({api,makeId:()=> 'id'});c.setContext(context);c.selectFile(sample);
  const p=c.upload();c.setContext(null);finish({sourceId:'late',packetCount:1});
  assert.equal(await p,false);assert.equal(c.getState().sourceId,null);assert.equal(c.getState().allowed,false);
});
test('principal switch during analysis removes old source and ignores late response',async()=>{
  let finish;const api={upload:async()=>({sourceId:'old',packetCount:1}),run:()=>new Promise(resolve=>{finish=resolve;})};
  const c=createPcapController({api,makeId:()=> 'id'});c.setContext(context);c.selectFile(sample);await c.upload();const p=c.analyze();
  c.setContext({...context,principal:'other'});finish({runId:'late'});assert.equal(await p,false);assert.equal(c.getState().sourceId,null);
});
test('authentication denial fails closed',async()=>{
  const c=createPcapController({api:createPcapApi(async()=>({status:403,body:{}})),makeId:()=> 'id'});c.setContext(context);c.selectFile(sample);
  assert.equal(await c.upload(),false);assert.equal(c.getState().allowed,false);assert.equal(c.getState().file,null);
});
test('response mapping rejects malformed IDs and cross-source results',()=>{
  assert.throws(()=>mapUpload({status:201,body:{source_id:'../../path'}}),/source ID/);
  assert.throws(()=>mapRun({status:200,body:{source_id:'other',run_id:'id',state:'completed'}},'source'),/matching/);
  assert.throws(()=>mapRun({status:202,body:{source_id:'source',run_id:'id',state:'queued'}},'source'),/completed/);
});
test('null and confirmed zero packet count remain distinct',()=>{
  assert.equal(mapUpload({status:201,body:{source_id:'s',packet_count:null}},{fixtureMode:true}).packetCount,null);
  assert.equal(mapUpload({status:201,body:{source_id:'s',packet_count:0}},{fixtureMode:true}).packetCount,0);
});
test('progress values monotonic and clamped, upload and analysis independent',async()=>{
  const c=createPcapController({makeId:()=> 'id',api:{upload:async({progress})=>{
    progress(80);progress(10);progress(-1);progress(NaN);assert.equal(c.getState().uploadProgress,80);progress(150);
    assert.equal(c.getState().uploadProgress,100);return {sourceId:'s',packetCount:0};
  }}});c.setContext(context);c.selectFile(sample);await c.upload();assert.equal(c.getState().analysisProgress,0);
});
