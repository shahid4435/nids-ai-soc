import assert from 'node:assert/strict';
import {readFile,writeFile} from 'node:fs/promises';
// Disposable workspace with pre-created Alice/Bob accounts and an Alice-owned run.
// Shares the existing CDP/browser regression setup; never prints credentials.
const root=process.env.PEELSIGHT_ACCESS_WORKSPACE??'/tmp/peelsight-access-browser-validation';
const origin=process.env.PEELSIGHT_URL??'http://127.0.0.1:8766';
const cdp=process.env.PEELSIGHT_CDP_URL??'http://127.0.0.1:9222';
const runs=JSON.parse(await readFile(root+'/browser-runs.json','utf8'));
const alice=JSON.parse(await readFile(root+'/alice-credentials.json','utf8')),bob=JSON.parse(await readFile(root+'/bob-credentials.json','utf8'));
const auth=c=>'Basic '+Buffer.from(c.username+':'+c.password).toString('base64');
const pages=await(await fetch(cdp+'/json/list')).json();
const ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
await new Promise(r=>ws.addEventListener('open',r,{once:true}));
let seq=0;const pending=new Map(),errors=[];
ws.addEventListener('message',event=>{const m=JSON.parse(event.data);if(m.id){pending.get(m.id)(m);pending.delete(m.id);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params);});
function call(method,params={}){return new Promise(resolve=>{const id=++seq;pending.set(id,resolve);ws.send(JSON.stringify({id,method,params}));});}
async function ev(expression){const result=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});assert(!result.result.exceptionDetails,JSON.stringify(result));return result.result.result.value;}
async function until(expression){const until=Date.now()+60000;while(Date.now()<until){if(await ev(expression))return;await new Promise(r=>setTimeout(r,100));}throw Error(expression);}
try{
 await call('Runtime.enable');await call('Page.enable');await call('Network.enable');
 await call('Network.setExtraHTTPHeaders',{headers:{Authorization:auth(alice)}});
 await call('Page.navigate',{url:origin+'/#page=overview&run='+runs.alice.run_id});
 await call('Page.reload',{ignoreCache:true});
 await until('typeof state!=="undefined" && state.user?.username==="alice" && state.view?.job.status==="ready"');
 assert.equal(await ev('state.runs.length'),1);
 await ev('navigate("review")');
 assert.equal(await ev('document.getElementById("reviewer").value'),'alice');
 assert.equal(await ev('document.getElementById("reviewer").readOnly'),true);
 assert.equal(await ev(`(async()=>{const target=state.view.review_target;const r=await fetch('/api/runs/'+state.selected+'/review',{method:'POST',headers:{'Content-Type':'application/json','X-PeelSight-Token':state.token},body:JSON.stringify({decision:'needs_more_evidence',reviewer:'bob',rationale:'Rejected spoof regression',expected_target_sha256:target.target_sha256,mapping_id:target.target.mapping_id,expected_latest_review_id:state.view.latest_review_id})});return r.status;})()`),403);
 await ev('document.getElementById("rationale").value="Alice private browser draft";saveDraft();document.getElementById("review-form").requestSubmit();inspect(state.view.investigation.capture.capture_id)');
 assert.equal(await ev('state.drafts.size'),1);
 await call('Network.setExtraHTTPHeaders',{headers:{Authorization:auth(bob)}});
 await ev('reconnect()');
 await until('state.user?.username==="bob" && state.view===null');
 assert.equal(await ev('state.runs.length'),0);
 assert.equal(await ev('state.selected'),null);
 assert.equal(await ev('state.drafts.size'),0);
 assert.equal(await ev('state.refs.size'),0);
 assert.equal(await ev('document.getElementById("inspector").open'),false);
 assert.equal(await ev('document.getElementById("inspect-record").textContent'),'');
 assert.equal(await ev('document.getElementById("confirm-context").textContent'),'');
 assert.equal(await ev(`(async()=>{const r=await fetch('/api/runs/${runs.alice.run_id}');return r.status;})()`),404);
 assert(!await ev('document.body.innerText.includes("Alice private browser draft")'));
 assert.deepEqual(errors,[]);
 const result={authenticated_accounts:2,alice_owned_workflow:'passed',reviewer_read_only_and_spoof_rejected:'passed',bob_enumeration_and_direct_id_denied:'passed',account_switch_draft_and_evidence_clear:'passed',page_errors:0};
 await writeFile(root+'/identity-browser-result.json',JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result,null,2));
}finally{ws.close();}
