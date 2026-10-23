// Optional real-browser regression. Node >=22 and a running Chrome CDP endpoint.
// No npm packages, external services, model calls or browser automation libraries.
import {readFile,writeFile} from 'node:fs/promises';
import assert from 'node:assert/strict';

const origin=process.env.PEELSIGHT_URL??process.env.NIDS_DEMO_URL??'http://127.0.0.1:8766';
const cdp=process.env.PEELSIGHT_CDP_URL??process.env.NIDS_CDP_URL??'http://127.0.0.1:9222';
const credentials=JSON.parse(await readFile(process.env.PEELSIGHT_CREDENTIALS_FILE??'/tmp/peelsight-workspace/.peelsight-local-credentials.json','utf8'));
const authorization='Basic '+Buffer.from(credentials.username+':'+credentials.password).toString('base64');
const targets=await (await fetch(cdp+'/json/list')).json();
const page=targets.find(t=>t.type==='page');
assert(page,'Open a Chrome tab with remote debugging enabled first');
const socket=new WebSocket(page.webSocketDebuggerUrl);
await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});});
let sequence=0;
const pending=new Map(), errors=[], requests=[];
socket.addEventListener('message',event=>{
  const message=JSON.parse(event.data);
  if(message.id){const entry=pending.get(message.id);if(entry){pending.delete(message.id);message.error?entry.reject(new Error(JSON.stringify(message.error))):entry.resolve(message.result);}}
  if(message.method==='Runtime.exceptionThrown')errors.push(message.params.exceptionDetails);
  if(message.method==='Log.entryAdded'&&message.params.entry.level==='error')errors.push(message.params.entry);
  if(message.method==='Network.requestWillBeSent')requests.push(message.params.request.url);
});
function call(method,params={}){return new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}));});}
async function evaluate(expression){const result=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(result.exceptionDetails)throw new Error(JSON.stringify(result.exceptionDetails));return result.result.value;}
async function until(expression,timeout=90000){const deadline=Date.now()+timeout;while(Date.now()<deadline){if(await evaluate(expression))return;await new Promise(r=>setTimeout(r,200));}throw new Error('Timed out: '+expression);}
async function assertModes(){
  assert.equal(await evaluate('document.getElementById("mode-local").getAttribute("aria-pressed")'), 'true');
  assert.equal(await evaluate('document.getElementById("mode-local").classList.contains("active")'), true);
  assert.equal(await evaluate('document.getElementById("mode-live").disabled'), true);
  assert.match(await evaluate('document.getElementById("live-mode-explanation").textContent'), /not implemented/);
  const page=await evaluate('state.page');await evaluate('document.getElementById("mode-live").click()');
  assert.equal(await evaluate('state.page'),page,'Disabled Live mode must not navigate or start monitoring');
  assert.doesNotMatch(await evaluate('document.body.innerText'), /\b(demo|mock|prototype|college project)\b/i);
}
async function reloadReady(){
  await call('Page.reload',{ignoreCache:true});
  await until('typeof state!=="undefined" && state.token!==null && (!state.selected || state.view!==null)');
}
async function assertTheme(theme){
  assert.equal(await evaluate('document.documentElement.dataset.theme'),theme);
  assert.equal(await evaluate('document.querySelector("[data-theme-toggle]").dataset.currentTheme'),theme);
  assert.match(await evaluate('document.querySelector("[data-theme-toggle]").title'),new RegExp('Switch to '+(theme==='dark'?'Light':'Dark')));
}
async function themePreferences(){
  await evaluate('localStorage.removeItem("peelsight.theme")');
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});
  await reloadReady();await assertTheme('dark');
  assert.equal(await evaluate('PeelSightTheme.preference'),null);
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
  await until('document.documentElement.dataset.theme==="light"');await assertTheme('light');
  assert.equal(await evaluate('localStorage.getItem("peelsight.theme")'),null);
  await screenshot('/tmp/peelsight-light-initial.png');
  await evaluate('document.querySelector(".theme-toggle-desktop").click()');
  await assertTheme('dark');await reloadReady();await assertTheme('dark');
  await evaluate('document.querySelector(".theme-toggle-desktop").click()');
  await assertTheme('light');
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});
  await assertTheme('light');await reloadReady();await assertTheme('light');
  await evaluate('document.querySelector(".theme-toggle-desktop").click()');await assertTheme('dark');
}
async function themePages(){
  const names=['overview','detections','summary','evidence','timeline','analysis','attack','review','report','system'];
  for(const theme of ['dark','light']){
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1050,deviceScaleFactor:1,mobile:false});
    if(await evaluate('PeelSightTheme.theme')!==theme)await evaluate('document.querySelector(".theme-toggle-desktop").click()');
    await assertTheme(theme);
    for(const name of names){await evaluate(`navigate('${name}')`);await assertModes();assert(await evaluate('document.documentElement.scrollWidth<=1440'),theme+' desktop '+name);}
    await evaluate('navigate("summary")');await screenshot('/tmp/peelsight-'+theme+'-investigation.png');
    await evaluate('inspect(state.view.investigation.capture.capture_id)');
    await screenshot('/tmp/peelsight-'+theme+'-evidence-drawer.png');await evaluate('document.getElementById("close-inspector").click()');
    await evaluate('navigate("review"); document.getElementById("rationale").value="Inspect appearance without recording another judgment."; document.getElementById("review-form").requestSubmit()');
    assert(await evaluate('document.getElementById("review-confirm").open'));await screenshot('/tmp/peelsight-'+theme+'-confirmation.png');await evaluate('document.getElementById("cancel-review").click()');
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    assert.equal(await evaluate('getComputedStyle(document.querySelector(".theme-toggle-desktop")).display'),'none');
    await evaluate('document.getElementById("menu-toggle").click(); document.querySelector(".mobile-appearance [data-theme-toggle]").scrollIntoView({block:"center"})');
    await screenshot('/tmp/peelsight-'+theme+'-mobile-appearance.png');
    // Both mobile and desktop controls address the same persisted preference.
    await evaluate('document.querySelector(".mobile-appearance [data-theme-toggle]").click()');
    await assertTheme(theme==='dark'?'light':'dark');
    await evaluate('document.querySelector(".mobile-appearance [data-theme-toggle]").click()');await assertTheme(theme);
    for(const name of names){await evaluate(`navigate('${name}')`);assert(await evaluate('innerWidth===390 && document.documentElement.scrollWidth<=390'),theme+' mobile '+name);await assertModes();}
    await evaluate('navigate("overview")');await screenshot('/tmp/peelsight-'+theme+'-mobile.png');
    await reloadReady();await assertTheme(theme);
  }
}
async function screenshot(path){await new Promise(r=>setTimeout(r,250));const {data}=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await writeFile(path,Buffer.from(data,'base64'));}

try{
  await call('Network.enable');await call('Network.setExtraHTTPHeaders',{headers:{Authorization:authorization}});await call('Runtime.enable');await call('Log.enable');await call('Network.enable');await call('Page.enable');
  await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1050,deviceScaleFactor:1,mobile:false});
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});
  await call('Page.navigate',{url:origin});
  await until('typeof state!==\"undefined\" && state.token !== null');
  await themePreferences();
  await assertModes();
  assert.equal(await evaluate('getComputedStyle(document.body).backgroundColor === \"rgb(11, 17, 23)\" || getComputedStyle(document.documentElement).backgroundColor === \"rgb(11, 17, 23)\"'),true);
  assert.match(await evaluate('document.querySelector(\".brand\").textContent'),/PeelSight/);
  await screenshot('/tmp/nids-dashboard-landing.png');
  assert.equal(await evaluate("utc('2026-10-19T00:00:00.123456+00:00')"),'2026-10-19 00:00:00.123456 UTC');
  const fingerprints=[],ids=[];
  for(let run=0;run<2;run++){
    if(run===1)await evaluate('document.querySelector(\".theme-toggle-desktop\").click()');
    await assertTheme(run===0?'dark':'light');
    await until('!document.getElementById("run").disabled');
    const previous=await evaluate('state.selected');
    await evaluate('document.getElementById("run").click()');
    await until(`state.view !== null && state.view.job.status === "ready" && state.selected !== ${JSON.stringify(previous)}`);
    assert.equal(await evaluate('state.view.investigation.alerts.length'),2);
    assert.equal(await evaluate('state.view.presentation.sections.observables.data.candidates.length'),16);
    for(const name of ['detections','summary','evidence','timeline','analysis','attack','review','report','system']){
      await evaluate(`document.querySelector('[data-page="summary"]').click(); document.querySelector('[data-page="${name}"]').click()`);
      assert.equal(await evaluate(`document.getElementById('page-${name}').hidden`),false);
      await assertModes();
    }
    await evaluate('document.querySelector("[data-page=report]").click()');
    assert.equal(await evaluate('document.getElementById("generate-report").disabled'),true);
    await evaluate('navigate(\"summary\")');
    if(run===0)await screenshot('/tmp/peelsight-investigation.png');
    await evaluate('document.querySelector(\"#page-summary [data-ref]\").click()');
    assert.equal(await evaluate('document.getElementById(\"inspector\").open'),true);
    await evaluate('document.getElementById(\"close-inspector\").click()');
    await evaluate('document.querySelector("[data-page=evidence]").click(); document.querySelector("#page-evidence [data-ref]").click()');
    assert.equal(await evaluate('document.getElementById("inspector").open'),true);
    assert.match(await evaluate('document.getElementById("inspect-record").textContent'),/sha256/);
    await evaluate('document.getElementById("close-inspector").click(); document.querySelector("[data-page=review]").click()');
    await evaluate(` document.getElementById('rationale').value='Evidence review; intent and compromise remain unestablished.'; document.getElementById('review-form').requestSubmit()`);
    await until('document.getElementById(\"review-confirm\").open');
    assert.match(await evaluate('document.getElementById(\"review-confirm\").textContent'),/does not authorize/);
    await evaluate('document.getElementById(\"back-review\").click()');
    assert.match(await evaluate('document.getElementById(\"rationale\").value'),/intent and compromise/);
    await evaluate('document.getElementById(\"review-form\").requestSubmit(); document.getElementById(\"confirm-review\").click()');
    await until('!state.busy && state.view.latest_review_id !== null');
    assert.equal(await evaluate('state.view.presentation.sections.response_recommendations.data.collections[0].data.recommendations.length'),3);
    await evaluate('document.querySelector("[data-page=report]").click(); document.getElementById("generate-report").click()');
    await until('!state.busy && state.view.job.report_id !== null');
    await until('document.getElementById("report-preview").textContent.includes("## Observed facts")');
    assert.equal(await evaluate('state.view.job.audit.cross_stage_validation'),'passed');
    assert.equal(await evaluate('state.view.job.ml.status'),'pcap_unvalidated');
    const exported=await evaluate(`(async()=>{const response=await fetch('/api/runs/'+state.selected+'/report?format=json'); return {status:response.status,disposition:response.headers.get('Content-Disposition'),model:await response.json()};})()`);
    assert.equal(exported.status,200);assert.match(exported.disposition,/attachment/);assert.equal(exported.model.execution_authorized,false);
    fingerprints.push(await evaluate('state.view.job.audit.substantive_sha256'));
    ids.push(await evaluate('state.view.job.audit.stable_ids'));
    if(run===0){await evaluate('document.querySelector("[data-page=report]").click()');await screenshot('/tmp/nids-dashboard-report.png');}
  }
  assert.equal(fingerprints[0],fingerprints[1]);assert.deepEqual(ids[0],ids[1]);
  await evaluate('document.querySelector("[data-page=overview]").click(); window.scrollTo(0,0)');
  await screenshot('/tmp/nids-dashboard-desktop.png');
  await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
  await screenshot('/tmp/nids-dashboard-mobile.png');
  await assertModes();
  assert.equal(await evaluate('document.documentElement.scrollWidth <= 390 && window.innerWidth === 390'),true);
  await evaluate('document.querySelector("[data-page=evidence]").click()');
  assert.equal(await evaluate('document.documentElement.scrollWidth <= 390 && window.innerWidth === 390'),true);
  for(const name of ['summary','timeline','analysis','attack','review','report','system']){await evaluate(`showPage('${name}')`);assert.equal(await evaluate('document.documentElement.scrollWidth <= 390 && window.innerWidth === 390'),true,'Mobile overflow: '+name);}
  await evaluate('showPage(\"review\"); document.getElementById(\"rationale\").value=\"Draft to preserve during refresh\"; saveDraft(); window.originalFetch=window.fetch; window.fetch=()=>Promise.reject(new Error(\"controlled connection failure\")); reconnect()');
  await until('!state.connected');
  assert.equal(await evaluate('document.getElementById(\"run\").disabled'),true);
  await evaluate('window.fetch=window.originalFetch; reconnect()');
  await until('state.connected && document.getElementById(\"rationale\").value === \"Draft to preserve during refresh\"');
  await themePages();
  assert.deepEqual(errors,[],'Browser errors');
  assert.deepEqual(requests.filter(url=>!url.startsWith(origin)&&!url.startsWith('data:')),[],'Dashboard made external requests');
  console.log(JSON.stringify({browser:'Chrome headless',complete_workflows:2,consistent_substantive_sha256:fingerprints[0],core_ids_identical:true,alerts:2,observables:16,report_download:'passed',desktop_and_mobile:'passed',local_mode:'active',live_mode:'disabled and explained',product_terminology:'passed',themes:'dark and light',theme_page_checks:40,system_preference:'passed',explicit_choice_and_reload:'passed',responsive_theme_controls:'passed',console_errors:errors.length,external_requests:0,screenshots:'/tmp/nids-dashboard-{landing,desktop,mobile,report}.png'},null,2));
}finally{socket.close();}
