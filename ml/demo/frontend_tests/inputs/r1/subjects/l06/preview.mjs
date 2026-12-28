import {createMockTransport} from './pcap-mock.mjs';
import {mountPcapPanel} from './pcap-ui.mjs';
const mock=createMockTransport({stepMs:320});
const q=id=>document.getElementById(id);
const controller=mountPcapPanel(q('pcap-root'),{transport:mock.transport,fixtureMode:true,navigate(runId){
  q('demo-run').textContent=runId;
  q('demo-investigation').hidden=false;
  q('demo-investigation').focus();
}});
function updateRole(){
  const role=q('demo-role').value;
  controller.setContext({authenticated:role!=='signed out',role,principal:'synthetic-preview'});
  q('demo-investigation').hidden=true;q('demo-run').textContent='';
  q('demo-file').disabled=!controller.getState().allowed;
}
q('demo-role').addEventListener('change',updateRole);
q('demo-file').addEventListener('click',()=>controller.selectFile({name:'sample.pcap',size:4096}));
q('demo-fault').addEventListener('change',event=>{
  const v=event.target.value;
  mock.setPacketCount(v==='packet'?100001:42);
  if(v.includes(':'))mock.failNext(...v.split(':'));
  else mock.clearFault();
});
window.addEventListener('pagehide',()=>controller.setContext(null));
updateRole();
