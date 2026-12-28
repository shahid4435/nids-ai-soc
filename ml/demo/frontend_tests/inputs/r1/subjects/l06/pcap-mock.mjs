import {MAX_PACKETS} from './pcap-api.mjs';
const abortError=()=>Object.assign(new Error('Interrupted'),{name:'AbortError'});
function delay(ms,signal){
  return new Promise((resolve,reject)=>{
    if(signal.aborted){reject(abortError());return;}
    const stop=()=>{clearTimeout(timer);reject(abortError());};
    const timer=setTimeout(()=>{signal.removeEventListener('abort',stop);resolve();},ms);
    signal.addEventListener('abort',stop,{once:true});
  });
}
export function createMockTransport({stepMs=120,packetCount=42}={}){
  const uploads=new Map(),runs=new Map(),sources=new Set(),requests=[];
  let fault=null, count=packetCount;
  async function transport(req){
    const {operation,requestId,signal,progress}=req;
    requests.push({operation,requestId,sourceId:req.sourceId});
    if(!['upload','run'].includes(operation))throw new Error('Unknown mock operation.');
    const cache=operation==='upload'?uploads:runs;
    const fingerprint=operation==='upload'?JSON.stringify(req.file):req.sourceId;
    const saved=cache.get(requestId);
    if(saved){
      if(saved.fingerprint!==fingerprint)return {status:409,body:{message:'Request ID conflict.'}};
      return structuredClone(saved.response);
    }
    const failure=fault?.stage===operation?fault:null;
    if(failure)fault=null;
    for(const p of [10,35,65,90]){
      await delay(stepMs,signal);progress(p);
      if(p===35&&failure?.mode==='before')throw new Error('Simulated request failure. Try again.');
    }
    if(operation==='upload'&&(!Number.isSafeInteger(count)||count<0||count>MAX_PACKETS))
      return {status:422,body:{message:'PCAP exceeds 100,000 packets or has invalid packet metadata.'}};
    if(operation==='run'&&!sources.has(req.sourceId))return {status:404,body:{message:'Source not found.'}};
    const body=operation==='upload'?{source_id:'synthetic-source-'+(uploads.size+1),packet_count:count}
      :{source_id:req.sourceId,run_id:'synthetic-run-'+(runs.size+1),state:'completed'};
    const response={status:operation==='upload'?201:200,body};
    cache.set(requestId,{fingerprint,response});
    if(operation==='upload')sources.add(body.source_id);
    if(failure?.mode==='after')throw new Error('Simulated lost response after acceptance. Retry safely.');
    if(signal.aborted)throw abortError();
    return structuredClone(response);
  }
  return {transport,requests,failNext:(stage,mode='before')=>{fault={stage,mode};},
    clearFault:()=>{fault=null;},setPacketCount:n=>{count=n;},counts:()=>({uploads:uploads.size,runs:runs.size})};
}
