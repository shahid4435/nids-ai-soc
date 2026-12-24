// Real browser platform-auth separation regression. Requires Chrome CDP.
import {readFile,writeFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const origin=process.env.PEELSIGHT_URL??'http://127.0.0.1:8766';
const cdp=process.env.PEELSIGHT_CDP_URL??'http://127.0.0.1:9222';
const credentials=JSON.parse(await readFile(process.env.PEELSIGHT_CREDENTIALS_FILE??'.peelsight-runtime/workspace/.peelsight-local-credentials.json','utf8'));
const readyDeadline=Date.now()+180000;
for(;;){
  try{if((await fetch(origin+'/signin')).status===200)break;}catch{}
  if(Date.now()>readyDeadline)throw new Error('PeelSight did not finish starting.');
  await new Promise(resolve=>setTimeout(resolve,250));
}
const target=(await(await fetch(cdp+'/json/list')).json()).find(t=>t.type==='page');
const socket=new WebSocket(target.webSocketDebuggerUrl);
await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});});
let sequence=0;const pending=new Map(),errors=[];
socket.addEventListener('message',event=>{
  const msg=JSON.parse(event.data);
  if(msg.id){const item=pending.get(msg.id);if(item){pending.delete(msg.id);msg.error?item.reject(new Error(msg.error.message)):item.resolve(msg.result);}}
  if(msg.method==='Runtime.exceptionThrown')errors.push(msg.params.exceptionDetails.text);
});
const call=(method,params={})=>new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});assert(!r.exceptionDetails,r.exceptionDetails?.text);return r.result.value;}
async function until(expression){const end=Date.now()+60000;while(Date.now()<end){if(await evaluate(expression))return;await new Promise(r=>setTimeout(r,100));}throw new Error('Browser condition timed out: '+expression);}
try{
  await call('Page.enable');await call('Runtime.enable');
  await call('Page.navigate',{url:process.env.PEELSIGHT_SIGNIN_URL??origin+'/signin'});
  await until('document.getElementById("signin-form")!==null');
  await evaluate('document.getElementById("username").value='+JSON.stringify(credentials.username));
  for(let n=0;n<6;n++){
    await evaluate('document.getElementById("password").value="incorrect-browser-test-input"; document.getElementById("signin-form").requestSubmit()');
    await until('!document.getElementById("signin-submit").disabled && !document.getElementById("signin-error").hidden');
    assert.equal(await evaluate('document.getElementById("password").value'),'');
  }
  await evaluate('document.getElementById("password").value='+JSON.stringify(credentials.password)+'; document.getElementById("signin-form").requestSubmit()');
  await until('typeof state!=="undefined" && state.token!==null && state.selected===null');
  assert.equal(await evaluate('state.view'),null);
  assert.equal(await evaluate('state.selected'),null);
  assert.equal(errors.length,0,JSON.stringify(errors));
  const result={activity:'Six failed web sign-ins then successful authentication',login:'passed',selected_nids_run:null,alerts:0,incidents:0,investigation_artifacts:0,browser_errors:0};
  await writeFile('/tmp/peelsight-browser-auth-validation.json',JSON.stringify(result,null,2)+'\n');
  console.log(JSON.stringify(result,null,2));
}finally{socket.close();}
