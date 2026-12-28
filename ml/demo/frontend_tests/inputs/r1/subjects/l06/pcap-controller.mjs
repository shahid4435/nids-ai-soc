import {validateFile} from './pcap-api.mjs';
const blank = allowed => ({allowed, file:null, phase:'idle', uploadProgress:0, analysisProgress:0,
  sourceId:null, captureId:null, receipt:null, runId:null, packetCount:null, retryAllowed:false, message:allowed?'Select a PCAP file.':'Upload access unavailable.'});
const busy = s => ['uploading','analyzing'].includes(s.phase);
const permitted = c => Boolean(c?.authenticated && typeof c.principal==='string' && c.principal && ['analyst','admin'].includes(c.role));
export function createPcapController({api, onChange=()=>{}, navigate=()=>{}, canOperate=()=>true, makeId=()=>globalThis.crypto.randomUUID()}){
  let contextKey=null, state=blank(false), generation=0, active=null, uploadId=null, runRequestId=null;
  const getState=()=>({...state});
  const publish=(changes={})=>{state={...state,...changes};onChange(getState());};
  const invalidate=()=>{generation++; const old=active; active=null;old?.abort();};
  function setContext(context){
    const allowed=permitted(context);
    const key=allowed?JSON.stringify([context.principal,context.role]):null;
    if(key===contextKey)return;
    contextKey=key; invalidate();uploadId=null;runRequestId=null;
    state=blank(allowed);publish();
  }
  function selectFile(file){
    if(!state.allowed||!canOperate()||busy(state))return false;
    invalidate();uploadId=null;runRequestId=null;state=blank(true);
    try{
      state.file=validateFile(file);uploadId=makeId();
      publish({phase:'selected',message:'File selected. Ready for upload.'});return true;
    }catch(e){publish({phase:'invalid',message:e.message});return false;}
  }
  async function execute(stage){
    const uploading=stage==='upload';
    const eligible=uploading?['selected','upload_error','upload_interrupted']:['uploaded','analysis_error','analysis_interrupted'];
    if(!state.allowed||!canOperate()||busy(state)||!eligible.includes(state.phase))return false;
    if(!['selected','uploaded'].includes(state.phase)&&!state.retryAllowed)return false;
    if(uploading&&!state.file||!uploading&&!state.sourceId)return false;
    const aborter=new AbortController();active=aborter;const ticket=++generation;
    const current=()=>ticket===generation&&active===aborter;
    const key=uploading?'uploadProgress':'analysisProgress';
    if(!uploading&&!runRequestId)runRequestId=makeId();
    publish({phase:uploading?'uploading':'analyzing',[key]:0,
      retryAllowed:false,message:uploading?'Uploading selected file…':'Analyzing capture…'});
    const progress=value=>{
      if(current()&&Number.isFinite(value))publish({[key]:Math.max(state[key],Math.min(100,Math.max(0,value)))});
    };
    try{
      const result=uploading
        ?await api.upload({file:state.file,requestId:uploadId,signal:aborter.signal,progress})
        :await (!api.replaySafe&&state.runId&&api.pollRun
          ?api.pollRun({runId:state.runId,sourceId:state.sourceId,signal:aborter.signal,progress})
          :api.run({sourceId:state.sourceId,requestId:runRequestId,signal:aborter.signal,progress,onRunId:id=>{if(current())publish({runId:id});}}));
      if(!current())return false;
      active=null;
      if(uploading)publish({phase:'uploaded',uploadProgress:100,sourceId:result.sourceId,captureId:result.captureId??result.sourceId,receipt:{capture_id:result.captureId??result.sourceId,bytes:result.bytes??null,packet_count:result.packetCount,sha256:result.sha256??null},packetCount:result.packetCount,message:'Upload validated. Start analysis to create an investigation.'});
      else publish({phase:'ready',analysisProgress:100,runId:result.runId,message:'Analysis completed. Investigation ready to open.'});
      return true;
    }catch(error){
      if(!current())return false;
      active=null;
      if(error?.status===401||error?.status===403){
        setContext(null);
        publish({message:'Authentication or permission required. Sign in again.'});return false;
      }
      const interrupted=error?.name==='AbortError';
      publish({phase:uploading?(interrupted?'upload_interrupted':'upload_error'):(interrupted?'analysis_interrupted':'analysis_error'),
        runId:error?.runId??state.runId,
        retryAllowed:Boolean(api.replaySafe||(!uploading&&(error?.runId||state.runId)&&!error?.terminal)),
        message:api.replaySafe?(interrupted?'Interrupted. Retry to resume the same request.':String(error?.message||'Request failed.')):
          String(error?.message||'Request failed.')+(!uploading&&(error?.runId||state.runId)?' Receipt retained. Refresh known run if available.':' Result may be uncertain. No automatic write retry; verify with coordinator before selecting a new file.')});
      return false;
    }
  }
  function cancel(){
    if(!busy(state))return false;
    const stage=state.phase==='uploading'?'upload':'analysis';invalidate();
    publish({phase:stage+'_interrupted',retryAllowed:Boolean(api.replaySafe||stage==='analysis'&&state.runId),message:api.replaySafe?'Interrupted. Retry to resume the same request.':'Interrupted. No automatic write retry; refresh a known run or verify outcome first.'});return true;
  }
  function retry(){
    if(['upload_error','upload_interrupted'].includes(state.phase))return execute('upload');
    if(['analysis_error','analysis_interrupted'].includes(state.phase))return execute('analysis');
    return Promise.resolve(false);
  }
  function openInvestigation(){
    if(!state.allowed||state.phase!=='ready'||!state.runId)return false;
    navigate(state.runId);return true;
  }
  return {getState,setContext,selectFile,upload:()=>execute('upload'),analyze:()=>execute('analysis'),cancel,retry,openInvestigation};
}
