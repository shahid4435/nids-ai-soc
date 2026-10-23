// Optional browser regression against disposable, pre-created capture runs.
// Uses the existing Chrome CDP setup; creates no packets, labels or ML results.
// PEELSIGHT_SOURCE_RUNS points to JSON with zero_supported/zero_unsupported/multi
// entries, each containing run_id. Run against an isolated test workspace only:
// this records one explicit test judgment and incident report in that workspace.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const origin=process.env.PEELSIGHT_URL??'http://127.0.0.1:8766';
const cdp=process.env.PEELSIGHT_CDP_URL??'http://127.0.0.1:9222';
const runs=JSON.parse(await readFile(process.env.PEELSIGHT_SOURCE_RUNS??'/tmp/peelsight-p0-1-ui-runs.json','utf8'));
for(const key of ['zero_supported','zero_unsupported','multi'])assert.match(runs[key]?.run_id??'',/^[a-f0-9]{32}$/);
const credentials=JSON.parse(await readFile(process.env.PEELSIGHT_CREDENTIALS_FILE??'/tmp/peelsight-workspace/.peelsight-local-credentials.json','utf8'));
const authorization='Basic '+Buffer.from(credentials.username+':'+credentials.password).toString('base64');
const targets=await (await fetch(cdp+'/json/list')).json(),page=targets.find(t=>t.type==='page');
assert(page,'Open an isolated Chrome debugging tab first');
const socket=new WebSocket(page.webSocketDebuggerUrl);
await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});});
const pending=new Map(),errors=[],requests=[];let sequence=0;
socket.addEventListener('message',event=>{
  const message=JSON.parse(event.data);
  if(message.id){const entry=pending.get(message.id);if(entry){pending.delete(message.id);message.error?entry.reject(new Error(JSON.stringify(message.error))):entry.resolve(message.result);}}
  if(message.method==='Runtime.exceptionThrown')errors.push(message.params.exceptionDetails);
  if(message.method==='Log.entryAdded'&&message.params.entry.level==='error')errors.push(message.params.entry);
  if(message.method==='Network.requestWillBeSent')requests.push(message.params.request);
});
function call(method,params={}){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}));});}
async function evaluate(expression){const result=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(result.exceptionDetails)throw new Error(JSON.stringify(result.exceptionDetails));return result.result.value;}
async function until(expression,timeout=45000){const deadline=Date.now()+timeout;while(Date.now()<deadline){if(await evaluate(expression))return;await new Promise(r=>setTimeout(r,100));}throw new Error('Timed out: '+expression);}
async function select(id,incident=null){await evaluate(`select(${JSON.stringify(id)},${JSON.stringify(incident)})`);await until(`state.selected===${JSON.stringify(id)} && state.view!==null && !state.loading`);}
async function modes(){assert.equal(await evaluate('$(' + JSON.stringify('mode-local') + ').getAttribute("aria-pressed")'),'true');assert.equal(await evaluate('$("mode-live").disabled'),true);}
const pages=['overview','detections','summary','evidence','timeline','analysis','attack','review','report','system'];
async function layouts(){
  for(const theme of ['dark','light']){
    if(await evaluate('PeelSightTheme.theme')!==theme)await evaluate('document.querySelector("[data-theme-toggle]").click()');
    for(const width of [1440,390]){
      await call('Emulation.setDeviceMetricsOverride',{width,height:900,deviceScaleFactor:1,mobile:width===390});
      for(const name of pages){await evaluate(`navigate(${JSON.stringify(name)})`);assert(await evaluate(`document.documentElement.scrollWidth<=${width}`),`${theme}/${width}/${name} overflow`);await modes();}
    }
  }
}
try{
  await call('Network.enable');await call('Network.setExtraHTTPHeaders',{headers:{Authorization:authorization}});await call('Runtime.enable');await call('Log.enable');await call('Network.enable');await call('Page.enable');
  await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
  await call('Page.navigate',{url:origin});await until('typeof state!=="undefined" && state.token!==null && !state.loading');
  for(const kind of ['zero_supported','zero_unsupported']){
    await select(runs[kind].run_id);
    assert.equal(await evaluate('hasIncident()'),false);assert.equal(await evaluate('state.selectedIncident'),null);
    assert.equal(await evaluate('state.view.capture_evidence.ml.status'),'pcap_unvalidated');
    assert.equal(await evaluate('state.view.capture_evidence.ml.inference_attempted'),false);
    assert.equal(await evaluate('$("alert-count").textContent'),'0');
    await evaluate('navigate("evidence")');
    assert(await evaluate('$("page-evidence").textContent.includes(state.view.capture_evidence.capture.sha256)'));
    assert.match(await evaluate('$("page-evidence").textContent'),/not.*benign|does not establish benign/i);
    await evaluate('inspect(state.view.capture_evidence.capture.capture_id)');assert.equal(await evaluate('$("inspector").open'),true);
    assert.match(await evaluate('$("inspect-record").textContent'),/sha256/);await evaluate('$("close-inspector").click()');
    assert.equal(await evaluate('$("review-form")'),null);assert.equal(await evaluate('$("generate-report")'),null);
    await layouts();
  }
  await select(runs.multi.run_id);
  const incidents=await evaluate('incidentList().map(row=>row.incident_id)');assert(incidents.length>=2);
  const [first,second]=incidents;
  await evaluate('navigate("summary")');assert.equal(await evaluate('$("incident-selector").options.length'),incidents.length);
  await evaluate('navigate("review"); $("rationale").value="First incident draft; explicit test evidence only."; saveDraft()');
  await evaluate(`selectIncident(${JSON.stringify(second)})`);
  assert.equal(await evaluate('state.selectedIncident'),second);assert.equal(await evaluate('$("rationale").value'),'');
  await evaluate('$("rationale").value="Second incident draft"; saveDraft()');
  await evaluate(`selectIncident(${JSON.stringify(first)})`);
  assert.equal(await evaluate('$("rationale").value'),'First incident draft; explicit test evidence only.');
  assert.equal(await evaluate('new URLSearchParams(location.hash.slice(1)).get("incident")'),first);
  await layouts();

  // Deliberately delay the first incident response, then switch context. A late
  // response for the same run must not overwrite the newly selected incident.
  await evaluate(`window.originalSourceFetch=window.fetch; window.fetch=async(...args)=>{const response=await window.originalSourceFetch(...args);const url=new URL(args[0],location.href);if(url.pathname==='/api/runs/${runs.multi.run_id}'&&url.searchParams.get('incident_id')===${JSON.stringify(first)})await new Promise(resolve=>window.releaseSourceResponse=resolve);return response;}; void(window.delayedSourceSelection=select(${JSON.stringify(runs.multi.run_id)},${JSON.stringify(first)}))`);
  await until('typeof window.releaseSourceResponse==="function"');
  await select(runs.multi.run_id,second);
  await evaluate('window.releaseSourceResponse(); window.delayedSourceSelection');
  assert.equal(await evaluate('state.selectedIncident'),second);await evaluate('window.fetch=window.originalSourceFetch');

  await evaluate(`selectIncident(${JSON.stringify(first)})`);
  await evaluate('navigate("review"); $("rationale").value="Disposable browser-test exchanges only. Malicious intent remains unestablished."; $("review-form").requestSubmit(); $("confirm-review").click()');
  await until('!state.busy && state.view.latest_review_id!==null');
  await evaluate('navigate("report"); $("generate-report").click()');
  await until('!state.busy && state.view.job.report_id!==null');
  await until('$("report-preview").textContent.includes("## Observed facts")');
  const reportLink=await evaluate('document.querySelector("#page-report a[download]").href');
  assert.equal(new URL(reportLink).searchParams.get('incident_id'),first);
  const exported=await (await fetch(origin+'/api/runs/'+runs.multi.run_id+'/report?format=json&incident_id='+encodeURIComponent(first),{headers:{Authorization:authorization}})).json();
  assert.equal(exported.incident_id,first);assert.equal(exported.execution_authorized,false);
  await evaluate(`selectIncident(${JSON.stringify(second)})`);
  assert.equal(await evaluate('state.view.latest_review_id'),null);assert.equal(await evaluate('state.view.job.report_id'),null);
  assert.equal(await evaluate('$("generate-report").disabled'),true);
  await call('Page.reload',{ignoreCache:true});await until(`typeof state!=="undefined" && state.view!==null && state.selectedIncident===${JSON.stringify(second)}`);
  assert.equal(await evaluate('state.selected'),runs.multi.run_id);
  await evaluate('navigate("evidence"); inspect(state.view.investigation.capture.capture_id)');
  assert.match(await evaluate('$("inspect-summary").textContent'),/Acquisition provenance/);await evaluate('$("close-inspector").click()');
  for(const action of ['review','report']){
    const request=requests.find(r=>r.method==='POST'&&new URL(r.url).pathname===`/api/runs/${runs.multi.run_id}/${action}`);
    assert(request,action+' request missing');assert.equal(new URL(request.url).searchParams.get('incident_id'),first);
  }
  assert.deepEqual(errors,[],'Browser errors');
  assert.deepEqual(requests.filter(r=>!r.url.startsWith(origin)&&!r.url.startsWith('data:')),[],'Unexpected external request');
  console.log(JSON.stringify({zero_incident_runs:2,multi_incident_count:incidents.length,capture_provenance:'passed',incident_queries:'passed',draft_isolation:'passed',stale_response_guard:'passed',scoped_review_report:'passed',hash_reload:'passed',theme_layout_checks:120,local_mode:'active',live_mode:'disabled',console_errors:0,external_requests:0},null,2));
}finally{socket.close();}
