import {createPcapApi} from './pcap-api.mjs';
import {createPcapController} from './pcap-controller.mjs';
export function mountPcapPanel(root,{transport,navigate=()=>{},fixtureMode=false,getAuth,canOperate=()=>true}){
  root.innerHTML=`
  <section class="upload-card" aria-labelledby="upload-title">
    <header class="card-head"><div><h2 id="upload-title">Upload PCAP</h2><p>${fixtureMode?"Simulated upload and analysis · no file contents are read or sent.":"Upload a retained PCAP file, then explicitly start analysis."}</p></div><span class="tag">${fixtureMode?"Mock only":"Local service"}</span></header>
    <div class="dropzone" id="pcap-drop"><label for="pcap-file">Select or drop a PCAP file</label><p>Maximum 16 MiB · 100,000 packets (server validation)</p><input id="pcap-file" type="file" accept=".pcap" aria-describedby="pcap-name"><p id="pcap-name">No file selected</p></div>
    <div class="actions"><button id="pcap-upload" type="button">Upload file</button><button id="pcap-analyze" type="button" class="secondary">Start analysis</button><button id="pcap-cancel" type="button" class="secondary">Cancel</button><button id="pcap-retry" type="button" class="secondary">Retry</button></div>
    <div class="progress-grid">
      <div><label for="pcap-up-progress">Upload progress <span id="pcap-up-value">0%</span></label><progress id="pcap-up-progress" max="100" value="0"></progress></div>
      <div><label for="pcap-run-progress">Analysis progress <span id="pcap-run-value">0%</span></label><progress id="pcap-run-progress" max="100" value="0"></progress></div>
    </div>
    <dl class="details"><div><dt>Capture ID</dt><dd id="pcap-source">Unavailable</dd></div><div><dt>Packet count</dt><dd id="pcap-packets">Unavailable</dd></div><div><dt>Run ID</dt><dd id="pcap-run">Unavailable</dd></div><div><dt>Receipt bytes</dt><dd id="pcap-bytes">Unavailable</dd></div><div><dt>Receipt SHA-256</dt><dd id="pcap-hash">Unavailable</dd></div></dl>
    <p id="pcap-status" class="notice" role="status" aria-live="polite" tabindex="-1" aria-atomic="true">Upload access unavailable.</p>
    <button type="button" id="pcap-open" class="secondary">Open investigation</button>
  </section>`;
  const q=id=>root.querySelector('#'+id);
  let previousMessage;
  function render(s){
    const running=['uploading','analyzing'].includes(s.phase);
    const allowed=s.allowed&&canOperate();
    q('pcap-file').disabled=!allowed||running;
    q('pcap-drop').classList.toggle('disabled',!allowed||running);
    q('pcap-name').textContent=s.file?s.file.name+' · '+s.file.size.toLocaleString()+' bytes':'No file selected';
    q('pcap-upload').disabled=!allowed||s.phase!=='selected';
    q('pcap-analyze').disabled=!allowed||s.phase!=='uploaded';
    q('pcap-cancel').disabled=!s.allowed||!running;
    q('pcap-retry').disabled=!allowed||!s.retryAllowed;
    q('pcap-open').disabled=!allowed||s.phase!=='ready';
    q('pcap-up-progress').value=s.uploadProgress;q('pcap-up-value').textContent=Math.floor(s.uploadProgress)+'%';
    q('pcap-run-progress').value=s.analysisProgress;q('pcap-run-value').textContent=Math.floor(s.analysisProgress)+'%';
    q('pcap-source').textContent=s.sourceId??'Unavailable';
    q('pcap-run').textContent=s.runId??'Unavailable';
    q('pcap-packets').textContent=s.packetCount??'Unavailable';
    q('pcap-bytes').textContent=s.receipt?.bytes??'Unavailable';q('pcap-hash').textContent=s.receipt?.sha256??'Unavailable';
    if(s.message!==previousMessage){q('pcap-status').textContent=s.message;previousMessage=s.message;}
    if(!s.allowed)q('pcap-file').value='';
  }
  const controller=createPcapController({api:createPcapApi(transport,{fixtureMode,getAuth}),onChange:render,navigate,canOperate});
  q('pcap-file').addEventListener('change',event=>{
    const file=event.target.files[0];if(file)controller.selectFile(file);event.target.value='';
  });
  const drop=q('pcap-drop');
  for(const name of ['dragenter','dragover','dragleave','drop'])drop.addEventListener(name,event=>{
    event.preventDefault();
    if(name==='drop'){drop.classList.remove('dragging');const f=event.dataTransfer?.files;
      if(f?.length===1)controller.selectFile(f[0]);
      else if(f?.length>1)controller.selectFile(null);
    }else if(name==='dragleave')drop.classList.remove('dragging');
    else if(!q('pcap-file').disabled)drop.classList.add('dragging');
  });
  for(const [id,method] of [['upload','upload'],['analyze','analyze'],['cancel','cancel'],['retry','retry'],['open','openInvestigation']])
    q('pcap-'+id).addEventListener('click',()=>{const button=q('pcap-'+id);const result=controller[method]();if(button.disabled&&typeof document!=='undefined'&&document.activeElement===button)q('pcap-status').focus();return result;});
  render(controller.getState());
  return Object.assign(controller,{render:()=>render(controller.getState())});
}
