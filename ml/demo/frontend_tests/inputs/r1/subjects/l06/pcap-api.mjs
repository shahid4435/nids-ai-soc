// Injected transport. The dashboard supplies the same-origin authenticated adapter.
// Legacy receipt/replay semantics are available only in explicitly selected fixtures.
export const MAX_BYTES = 16 * 1024 * 1024;
export const MAX_PACKETS = 100000;
export const validId = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(value);
const validCaptureId=value=>typeof value==="string"&&/^[a-zA-Z0-9_:-]{1,128}$/.test(value);
export function validateFile(file) {
  if (!file || typeof file.name !== 'string' || !Number.isSafeInteger(file.size) || file.size < 1)
    throw new Error('Select a non-empty PCAP file.');
  if (!/\.pcap$/i.test(file.name)) throw new Error('Select a .pcap file.');
  if (file.size > MAX_BYTES) throw new Error('File exceeds the 16 MiB limit.');
  return file;
}
function unpack(response) {
  if (!response || !Number.isInteger(response.status)) throw new Error('Invalid API response.');
  if (response.status < 200 || response.status >= 300) {
    const b=response.body;
    const message=[401,403].includes(response.status)?'Authentication or permission required.':
      typeof b?.message==='string'?b.message:typeof b?.error==='string'?b.error:typeof b?.error?.message==='string'?b.error.message:'Request failed.';
    throw Object.assign(new Error(message),{status:response.status,details:b,
      retryAfter:response.headers?.get?.('Retry-After')??response.headers?.['retry-after']??response.headers?.['Retry-After']??null});
  }
  return response.body;
}
export function mapUpload(response,{fixtureMode=false}={}) {
  const b=unpack(response);
  const captureId=fixtureMode?b?.capture_id??b?.source_id:b?.capture_id;
  if (!validCaptureId(captureId)) throw new Error('Upload response has no valid source ID.');
  if (b.packet_count!==null && b.packet_count!==undefined &&
      (!Number.isSafeInteger(b.packet_count)||b.packet_count<0||b.packet_count>MAX_PACKETS))
    throw new Error('Packet count outside the accepted limit.');
  if (!fixtureMode && (!Number.isSafeInteger(b.bytes)||b.bytes<1||b.bytes>MAX_BYTES||
      !Number.isSafeInteger(b.packet_count)||!/^([a-f0-9]{64})$/i.test(b.sha256??'')))
    throw new Error('Invalid upload receipt.');
  return {captureId,sourceId:captureId,packetCount:b.packet_count??null,bytes:b.bytes??null,sha256:b.sha256??null};
}
export function mapRun(response, sourceId) {
  const b=unpack(response);
  if (b?.source_id!==sourceId || !validId(b?.run_id) || b.state!=='completed')
    throw new Error('No completed, matching investigation was returned.');
  return {runId:b.run_id};
}
function delayPoll(ms,signal){
  return new Promise((resolve,reject)=>{
    if(signal?.aborted){reject(Object.assign(new Error('Interrupted'),{name:'AbortError'}));return;}
    const done=()=>{signal?.removeEventListener('abort',abort);resolve();};
    const timer=setTimeout(done,ms);
    const abort=()=>{clearTimeout(timer);reject(Object.assign(new Error('Interrupted'),{name:'AbortError'}));};
    signal?.addEventListener('abort',abort,{once:true});
  });
}
function retryDelay(hint,fallback){
  if(hint==null)return fallback;
  const ms=/^\d+$/.test(String(hint))?Number(hint)*1000:Date.parse(hint)-Date.now();
  return Number.isFinite(ms)?Math.min(2147483647,Math.max(fallback,ms)):fallback;
}
export function createPcapApi(transport,{fixtureMode=false,getAuth,pollMs=800,maxPolls=300,sleep=delayPoll}={}) {
  if(typeof transport!=='function')throw new TypeError('An injected transport is required.');
  function headers(type){
    const auth=getAuth?.();
    if(getAuth&&(typeof auth?.token!=='string'||!auth.token.trim()||!['analyst','admin'].includes(auth.role)))
      throw Object.assign(new Error('Authorized session required.'),{status:403});
    return {'Content-Type':type,...(auth?.token?{'X-PeelSight-Token':auth.token}:{})};
  }
  async function pollRun({runId,sourceId,signal,progress,onRunId=()=>{}}){
    if(!validId(runId))throw new Error('Invalid analysis run ID.');
    onRunId(runId);
    for(let i=0;i<maxPolls;i++){
      let response,job;
      try{
        response=await transport({operation:'status',path:'/api/runs/'+encodeURIComponent(runId)+'/status',method:'GET',signal});
        job=unpack(response);
      }catch(e){
        if([429,503].includes(e.status)){await sleep(retryDelay(e.retryAfter,pollMs),signal);continue;}
        throw Object.assign(e,{runId});
      }
      if(job?.run_id!==undefined && job.run_id!==runId || job?.capture_id!==undefined && job.capture_id!==sourceId)
        throw Object.assign(new Error('Mismatched analysis status.'),{runId});
      if(job?.status==='ready'){progress?.(100);return {runId};}
      if(job?.status==='failed')throw Object.assign(new Error(typeof job.error==='string'?job.error:'Analysis failed.'),{runId,terminal:true,details:job});
      if(job?.status!=='running'&&job?.status!=='queued')throw Object.assign(new Error('Unrecognized analysis status. Refresh known run later.'),{runId});
      await sleep(pollMs,signal);
    }
    throw Object.assign(new Error('Analysis still pending. Refresh the known run; do not create another.'),{runId});
  }
  return {
    replaySafe:fixtureMode,
    async upload({file,requestId,signal,progress}){
      validateFile(file);
      const result=mapUpload(await transport({operation:'upload',path:'/api/pcap/uploads',method:'POST',headers:headers('application/octet-stream'),body:file,file:fixtureMode?{name:file.name,size:file.size}:undefined,requestId,signal,progress}),{fixtureMode});
      if(!fixtureMode&&result.bytes!==file.size)throw new Error('Upload receipt byte count does not match selected file.');
      return result;
    },
    async run({sourceId,requestId,signal,progress,onRunId=()=>{}}){
      if(!validCaptureId(sourceId))throw new Error('Invalid source ID.');
      const response=await transport({operation:'run',path:'/api/runs',method:'POST',headers:headers('application/json'),body:{capture_id:sourceId,ai_mode:'unavailable'},sourceId,requestId,signal,progress});
      if(fixtureMode)return mapRun(response,sourceId);
      const job=unpack(response);
      if(!validId(job?.run_id)||job.capture_id!==undefined&&job.capture_id!==sourceId)throw new Error('No valid matching run ID returned.');
      return pollRun({runId:job.run_id,sourceId,signal,progress,onRunId});
    },
    pollRun
  };
}
