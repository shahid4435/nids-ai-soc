'use strict';

const $=id=>document.getElementById(id);
const pages={overview:'Overview',detections:'Alerts',summary:'Investigation',evidence:'Evidence',timeline:'Timeline',analysis:'Analysis',attack:'ATT&CK',review:'Decision & actions',report:'Reports',system:'System & sources'};
const incidentPages=['summary','evidence','timeline','analysis','attack','review'];
const stageNames={capture:'Capture & sessions',incidents:'Alerts & correlation',observables:'Contextual observables',timeline:'Evidence timeline',analysis:'Evidence analysis',ai:'Guarded analysis adapter',attack:'ATT&CK candidates'};
const state={authEpoch:0,bootstrapSerial:0,token:null,user:null,runs:[],captures:[],selected:null,selectedIncident:null,view:null,refs:new Map(),busy:false,poll:null,requestSerial:0,routeSerial:0,requestedRun:null,page:'overview',loading:false,connected:false,checked:null,trail:[],pendingReview:null,drafts:new Map(),selectedAlert:null};
const iconPaths={overview:'M3 3h6v6H3z M13 3h6v6h-6z M3 13h6v6H3z M13 13h6v6h-6z',alert:'M11 3 21 19H1L11 3z M11 9v4 M11 16v.1',layers:'m11 2 10 5-10 5L1 7 11 2z M2 12l9 5 9-5 M2 17l9 5 9-5',report:'M5 2h9l5 5v14H5V2z M14 2v6h5 M9 12h6 M9 16h6',system:'M3 4h16v12H3z M8 20h6 M11 16v4 M7 8h8 M7 12h4',info:'M11 20a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M11 10v6 M11 6v.1',clock:'M11 20a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M11 5v6l4 2',link:'m8 14 6-6 M6 10l-2 2a4 4 0 0 0 6 6l2-2 M10 6l2-2a4 4 0 0 1 6 6l-2 2'};
function icon(name){const node=document.createElementNS('http://www.w3.org/2000/svg','svg');node.setAttribute('viewBox','0 0 22 24');node.setAttribute('class','icon');node.setAttribute('aria-hidden','true');const path=document.createElementNS(node.namespaceURI,'path');path.setAttribute('d',iconPaths[name]??iconPaths.layers);node.append(path);return node;}
function claimLabel(kind){return {observed_fact:'Observed fact',finding:'Supported finding',hypothesis:'Hypothesis · not established',unknown:'Unknown · insufficient evidence'}[kind]??human(kind);}
function el(tag, attrs={}, ...children) {
  const node=document.createElement(tag);
  for (const [key,value] of Object.entries(attrs)) {
    if (key==='class') node.className=value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value!==false && value!==null) node.setAttribute(key, value===true?'':String(value));
  }
  for (const child of children.flat(Infinity)) if (child!==null && child!==undefined) node.append(child instanceof Node?child:String(child));
  return node;
}
const tag=(text,kind='')=>el('span',{class:'tag '+kind},text);
const human=text=>String(text??'Not recorded').replaceAll('_',' ');
const short=value=>String(value).length>36?String(value).slice(0,23)+'…'+String(value).slice(-7):String(value);
const endpoint=value=>value?`${value.ip}:${value.port??'—'}`:'Not recorded';
const ref=id=>el('button',{class:'id-button',title:id,'data-ref':id},short(id));
const jsonDetails=(title,data)=>el('details',{class:'citations'},el('summary',{},title),el('pre',{class:'report-body'},JSON.stringify(data,null,2)));
const panel=(title,...children)=>el('div',{class:'panel'},el('div',{class:'panel-top'},el('h2',{},title)),...children);
const heading=(title,subtitle)=>[el('div',{class:'eyebrow'},title===auditLabel?'READ-ONLY ARCHIVE':'INCIDENT INVESTIGATION'),el('div',{class:'page-heading'},el('div',{},el('h1',{},title),el('p',{class:'subtitle'},subtitle)))];
function table(headers,rows) {
  return el('div',{class:'table-wrap'},el('table',{},el('thead',{},el('tr',{},headers.map(x=>el('th',{scope:'col'},x)))),el('tbody',{},rows.map(row=>el('tr',{},row.map(x=>el('td',{},x)))))));
}
function citations(value,title='Evidence & source references') {
  const refs=[];
  if (Array.isArray(value)) refs.push(...value);
  else for (const values of Object.values(value??{})) if (Array.isArray(values)) refs.push(...values.filter(x=>typeof x==='string'));
  return el('details',{class:'citations'},el('summary',{},`${title} · ${new Set(refs).size}`),el('div',{class:'ref-list'},[...new Set(refs)].map(ref)));
}
function claims(rows,empty='No claims in this category.') {
  return rows.length?el('div',{class:'stack'},rows.map(row=>el('article',{class:'claim','data-kind':row.category},tag(claimLabel(row.category),row.category==='hypothesis'?'amber':row.category==='observed_fact'?'blue':''),el('p',{},row.statement),ref(row.claim_id),citations(row.references)))):el('p',{class:'pending'},empty);
}
function indexReferences() {
  const {investigation:i,presentation:p}=state.view; state.refs.clear();
  const bundle=captureEvidence();
  if(bundle){state.refs.set(bundle.capture.capture_id,bundle.capture);for(const row of bundle.events??[])state.refs.set(row.event_id,row);for(const row of bundle.packets??[])state.refs.set(row.packet_ref,row);for(const row of bundle.records??[])state.refs.set(row.source_ref,row);}
  for(const incident of incidentList())state.refs.set(incident.incident_id,incident);
  if(!i||!p)return;
  state.refs.set(i.incident.incident_id,i.incident);state.refs.set(i.capture.capture_id,i.capture);
  for (const row of [...i.alerts,...i.observations,...i.sessions,...i.pipeline_status]) state.refs.set(row.event_id,row);
  for (const row of i.packets) state.refs.set(row.packet_ref,row);
  const a=p.sections.analysis.data;
  for (const row of [...a.observed_facts,...a.findings,...a.unknowns]) state.refs.set(row.claim_id,row);
  for (const row of p.sections.observables.data?.candidates??[]) state.refs.set(row.observable_id,row);
  for (const row of p.sections.timeline.data.entries) state.refs.set(row.timeline_event_id,row);
  for (const row of p.sections.attack_mappings.data.mappings) state.refs.set(row.mapping_id,row);
  for (const row of p.sections.analyst_reviews.data.history) state.refs.set(row.review_id,row);
}

const auditLabel='Historical Platform Authentication Audit';
function historical(job){return job?.capture?.startsWith('auth:')===true;}
function initialRun(runs,requested){
  return requested?runs.find(row=>row.run_id===requested):runs.find(row=>!historical(row));
}
function currentJob(){return state.runs.find(j=>j.run_id===state.selected)??null;}
function hasIncident(){return Boolean(state.view?.investigation&&state.view?.presentation);}
function incidentList(){return state.view?.incidents??(state.view?.investigation?[state.view.investigation.incident]:[]);}
function captureEvidence(){return state.view?.capture_evidence??null;}
function webEvidence(){return captureEvidence()?.source_kind==='web_auth';}
function isSession(row){return ['ftp_session','web_auth_session'].includes(row.event_type);}
function retainedCapture(){return captureEvidence()?.capture??state.view?.investigation?.capture??null;}
function sourceFor(job=currentJob()){return state.captures.find(c=>c.id===job?.capture)??null;}
function chosenSource(){return state.captures.find(c=>c.id===$('capture').value)??null;}
function acquisitionProvenance(){return state.view?.source_provenance??currentJob()?.source_provenance??sourceFor()?.provenance??null;}
function sourceName(job){if(historical(job))return auditLabel;return sourceFor(job)?.name??job?.capture??'Saved capture';}
function draftKey(id=state.selected,incident=state.selectedIncident){return JSON.stringify([id,incident]);}
// A run ID is server data. Encoded, it stays one path segment. A value that cannot be one
// (empty, '.', '..', a broken character) becomes a segment that the service rejects.
function runSegment(id){const rejected='%EF%BF%BD';try{const text=encodeURIComponent(id);return ['','.','..'].includes(text)?rejected:text;}catch(e){return rejected;}}
function runPath(id,action='',incident=state.selectedIncident,extra={}){const query=new URLSearchParams(extra);if(incident)query.set('incident_id',incident);return `runs/${runSegment(id)}${action?'/'+action:''}${query.size?'?'+query:''}`;}
function onSelectedRun(path){const own='/api/'+runPath(state.selected,'',null);return path.startsWith(own+'/')||path.split('?')[0]===own;}
function data(key){return state.view?.presentation?.sections[key]?.data??null;}
function sectionData(key){return data(key);}
function utc(value){if(!value)return 'Not recorded';const text=String(value);return /(?:Z|\+00:00)$/.test(text)?text.replace('T',' ').replace(/(?:Z|\+00:00)$/,' UTC'):text.replace('T',' ')+' (recorded offset)';}
function severity(value){return value===null||value===undefined?'Not assessed':human(value);}
function navigate(name){showPage(name);$('main').focus({preventScroll:true});window.scrollTo({top:0,behavior:'instant'});}
function routeHash(){const query=new URLSearchParams(location.hash.slice(1));const legacy=location.hash.slice(1);return {page:query.get('page')??(pages[legacy]?legacy:'overview'),run:query.get('run'),incident:query.get('incident')};}
function showPage(name){
  if(!pages[name])name='overview';state.page=name;
  for(const key of Object.keys(pages))$('page-'+key).hidden=key!==name;
  $('investigation-shell').hidden=!incidentPages.includes(name)||!hasIncident();
  document.querySelectorAll('[data-page]').forEach(button=>{if(button.id==='mode-local')return;const active=button.dataset.page===name||(button.closest('.sidebar')&&button.dataset.page==='summary'&&incidentPages.includes(name));button.classList.toggle('active',active);if(active)button.setAttribute('aria-current','page');else button.removeAttribute('aria-current');});
  $('breadcrumb').textContent=historical(currentJob())?auditLabel:incidentPages.includes(name)?'Investigations / '+pages[name]:pages[name];document.title=pages[name]+' · PeelSight';
  const query=new URLSearchParams({page:name});if(state.selected??state.requestedRun)query.set('run',state.selected??state.requestedRun);if(state.selectedIncident)query.set('incident',state.selectedIncident);history.replaceState(null,'','#'+query);
  $('sidebar').classList.remove('open');$('menu-toggle').setAttribute('aria-expanded','false');
  r3Sync();
}
function message(text,kind='error'){$(kind).textContent=text;$(kind).hidden=!text;}
function permittedUser(user=state.user){return Boolean(user&&typeof user.username==='string'&&user.username.trim()&&['analyst','admin','viewer'].includes(user.role));}
function canWrite(){return permittedUser()&&['analyst','admin'].includes(state.user.role)&&typeof state.token==='string'&&state.token.trim().length>0&&state.connected;}
function busy(value){state.busy=value;const available=chosenSource()?.available;$('run').disabled=!canWrite()||value||!available||state.runs.some(r=>!historical(r)&&r.status==='running');for(const id of ['submit-review','generate-report','confirm-review'])if($(id))$(id).disabled=!canWrite()||value||$(id).dataset.unavailable==='true';for(const selector of document.querySelectorAll('[data-incident-selector]'))selector.disabled=value||state.loading;u03Sync();r3Prune();}
function connection(connected){state.connected=connected;$('connection-state').hidden=connected;busy(state.busy);if(connected){state.checked=new Date().toISOString();$('checked-at').textContent='SERVICE CHECKED '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});}}
function clearSelection(){r3Clear();clearTimeout(state.poll);state.poll=null;state.requestSerial++;state.selected=null;state.requestedRun=null;state.selectedIncident=null;state.view=null;state.loading=false;state.refs.clear();state.trail=[];state.pendingReview=null;state.selectedAlert=null;closeContext();}
function resetAccount(){state.authEpoch++;state.routeSerial++;state.busy=false;clearSelection();state.runs=[];state.captures=[];state.drafts.clear();message('');message('','notice');for(const id of ['inspect-title','inspect-trail','inspect-summary','inspect-links','inspect-record','confirm-context'])$(id).replaceChildren();}
function invalidateAuth(){state.token=null;state.user=null;resetAccount();updateCatalog();connection(false);render();}
function blockedWrite(){return Object.assign(new Error('Authorized analyst or administrator session required. Reconnect before making changes.'),{status:403});}
function staleResponse(){return Object.assign(new Error('Session changed; response ignored.'),{name:'StaleSessionError'});}
function httpError(status,body,headers){const text=typeof body?.message==='string'?body.message:typeof body?.error==='string'?body.error:typeof body?.error?.message==='string'?body.error.message:`Request failed (${status})`;return Object.assign(new Error(text),{status,details:body,retryAfter:headers?.get?.('Retry-After')??headers?.get?.('retry-after')??headers?.['retry-after']??headers?.['Retry-After']??null});}
async function authenticatedRequest(path,{method='GET',body,headers={},signal}={}){
  const epoch=state.authEpoch, bootstrapSerial=state.bootstrapSerial;
  const stillCurrent=()=>epoch===state.authEpoch&&(path!=='/api/bootstrap'||bootstrapSerial===state.bootstrapSerial);
  if(method!=='GET'&&!canWrite())throw blockedWrite();
  // Bootstrap is the only read allowed before a known account exists.
  if(method==='GET'&&path!=='/api/bootstrap'&&!permittedUser())throw blockedWrite();
  let response;try{response=await fetch(path,{method,credentials:'same-origin',headers:{...headers,...(method==='GET'?{}:{'X-PeelSight-Token':state.token})},...(body===undefined?{}:{body}),...(signal?{signal}:{})});}
  catch(error){if(!stillCurrent())throw staleResponse();if(error?.name==='AbortError')throw error;connection(false);throw new Error('The local service could not be reached. Reconnect before making changes.');}
  if(!stillCurrent())throw staleResponse();
  let result;try{result=await response.json();}catch(e){if(!stillCurrent())throw staleResponse();if(response.ok)throw new Error('Invalid service response.');result=null;}
  if(!stillCurrent())throw staleResponse();
  if(!response.ok){const error=method==='GET'
    ?httpError(response.status,result,response.headers)
    :httpError(response.status,null,response.headers);if(response.status===401){invalidateAuth();message('Session expired. Reconnect to authenticate.');}else if(response.status===403&&method!=='GET'){state.token=null;state.authEpoch++;state.requestSerial++;clearTimeout(state.poll);state.busy=false;state.pendingReview=null;closeContext();state.loading=false;busy(false);message('Write permission or token denied. Reconnect before making changes.');}else if(response.status===403&&state.selected&&onSelectedRun(path)){clearSelection();render();message('Investigation is no longer accessible.');}else connection(true);throw error;}
  connection(true);return {status:response.status,body:result,headers:response.headers};
}
async function api(path,body){return (await authenticatedRequest('/api/'+path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).body;}
function nextAction(){
  const job=currentJob();
  if(historical(job))return {title:auditLabel,description:'Read-only platform history. Excluded from network alerts and incident totals.',label:'View audit records',action:()=>navigate('evidence')};
  if(!job&&state.runs.length&&!initialRun(state.runs))return {title:'No network analyses yet.',description:'Historical platform audits are available below. Choose a network capture to begin.',label:'Choose capture',action:()=>$('capture').focus()};
  if(!job)return {title:'Your first investigation starts here.',description:'Analyze an available capture to see supported activity, evidence and what remains unknown.',label:'Choose capture',action:()=>{$('capture').focus();}};
  if(job.status==='running')return {title:'Building the evidence trail.',description:'Processing the capture and verifying the evidence. Completed stages are recorded below.',label:'View progress',action:()=>{$('processing').open=true;$('processing').scrollIntoView({block:'center'});}};
  if(job.status!=='ready')return {title:job.status==='interrupted'?'Analysis interrupted.':'Analysis could not complete.',description:job.error??'Artifacts were preserved. Start a new analysis to continue.',label:'Inspect source status',action:()=>navigate('system')};
  if(state.loading)return {title:'Verifying saved evidence.',description:'Checking the source records and integrity before opening this investigation.',label:'View system',action:()=>navigate('system')};
  if(!state.view)return {title:'Evidence verification required.',description:'The current detail could not be verified. Do not rely on a previously loaded record.',label:'Refresh evidence',action:()=>select(job.run_id)};
  if(!hasIncident())return networkFindings()?.length?{title:'Experimental findings need review.',description:noIncidentReason(),label:'Review findings',action:()=>navigate('detections')}:{title:'Capture evidence is ready.',description:noIncidentReason(),label:'Inspect capture evidence',action:()=>navigate('evidence')};
  const latest=data('analyst_reviews').history.at(-1);
  if(job.report_id)return {title:'Your investigation is documented.',description:'The current report binds evidence, limitations and the recorded analyst judgment.',label:'View report',action:()=>navigate('report')};
  if(latest?.decision==='needs_more_evidence')return {title:'More evidence is needed.',description:'The recorded judgment remains unresolved. Review unknowns and conservative investigation proposals.',label:'Inspect unknowns',action:()=>{navigate('analysis');$('analysis-unknowns').scrollIntoView({block:'center'});}};
  if(latest)return {title:'A judgment is recorded.',description:'Generate a report that includes the current evidence, decision and qualified recommendations.',label:'Prepare report',action:()=>navigate('report')};
  return {title:'This evidence needs your attention.',description:data('analysis').incident_summary.statement,label:'Open investigation',action:()=>navigate('summary')};
}
function renderOverview(){
  const job=currentJob(),next=nextAction(),view=state.view,available=chosenSource(),i=view?.investigation,bundle=captureEvidence();
  const onboarding=!job;
  $('attention').replaceChildren(el('div',{},el('div',{class:'attention-kicker'},el('span',{},onboarding?'START WITH CONTEXT':job?.status==='running'?'ANALYSIS IN PROGRESS':'WHAT TO LOOK AT NEXT'),icon(onboarding?'layers':'link')),el('h2',{class:'attention-title'},next.title),el('p',{},next.description),...(onboarding?[
    el('div',{class:'onboarding'},el('span',{class:'step-number'},'01'),el('p',{},el('strong',{},'Understand your coverage'),'Analyze a saved capture with clear source scope and traceable evidence.')),
    el('div',{class:'onboarding'},el('span',{class:'step-number'},'02'),el('p',{},el('strong',{},'Follow the evidence'),'Trace alerts to sessions, packet references and the original capture.')),
    el('div',{class:'onboarding'},el('span',{class:'step-number'},'03'),el('p',{},el('strong',{},'Make an informed decision'),'Separate observed facts from hypotheses before recording judgment.'))
  ]:[])),el('div',{class:'attention-footer'},el('span',{},job?'Selected analysis · '+short(job.run_id):'Local evidence. Explicit decisions.'),el('button',{class:'primary',onclick:next.action},next.label,' →')));
  const values=[['Rule alerts',i?.alerts.length??bundle?.summary.rule_alerts??'—',i?'Selected incident · rule evidence':'Selected capture · supported rules','alert'],[i?'Supporting sessions':'Observed sessions',i?.sessions.length??bundle?.summary.sessions??'—',i?'Related to this incident only':'Supported FTP sessions in this capture','layers'],['Evidence consistency',view?'Verified':state.loading?'Checking':'Not checked',view?'Verified against retained capture':'Awaiting verified evidence','link']];
  if(historical(job))values.length=0;
  $('metrics').replaceChildren(...values.map(([label,value,foot,name])=>el('div',{class:'metric'},el('div',{class:'metric-label'},label,icon(name)),el('div',{class:'metric-value'+(typeof value==='string'&&value!=='—'?' word':'')},value),el('div',{class:'metric-foot'},foot))));
  $('alert-count').textContent=historical(job)?'—':bundle?.summary.rule_alerts??i?.alerts.length??'—';
  $('capture-availability').textContent=available?.available?`Available locally · ${(available.bytes/1024).toFixed(1)} KiB · integrity checked at analysis`:'Source unavailable';
  const completed=historical(job)?[]:job?.stages??[];$('pipeline-status').textContent=historical(job)?'Read-only audit':job?human(job.status):'Awaiting capture';
  $('stages').replaceChildren(...Object.entries(stageNames).map(([id,name],i)=>el('li',{class:completed.includes(id)?'done':job?.status==='running'&&i===completed.length?'current':''},el('span',{class:'stage-dot'},completed.includes(id)?'✓':String(i+1).padStart(2,'0')),name)));
  if(job?.status==='running')$('processing').open=true;
  $('runs').replaceChildren(...(state.runs.length?[
    el('div',{class:'run-row history-heading'},'Analysis / source','Created at','Source scope','State'),
    ...state.runs.map(row=>el('div',{class:'run-row'+(row.run_id===state.selected?' selected':'')},el('div',{},el('button',{class:'text-button',onclick:()=>select(row.run_id)},sourceName(row)),el('small',{class:'mono'},short(row.run_id))),el('span',{class:'small'},utc(row.created_at)),el('span',{class:'small muted run-scope'},historical(row)?'Read-only audit':'One saved capture'),tag(human(row.status),row.status==='failed'?'orange':row.status==='running'?'amber':'neutral')))
  ]:[el('div',{class:'empty'},el('h3',{},'No saved analyses yet'),el('p',{},'Choose the available capture to begin. Results and supporting evidence will stay in this local workspace.'))]));
  const list=historical(job)?[]:incidentList();$('incident-list').hidden=!view||!list.length;
  $('incident-list').replaceChildren(...(list.length?[panel('Incidents in this capture',el('p',{class:'small muted'},'Each incident keeps its own evidence, analyst judgment and report context. Grouping does not establish malicious intent.'),table(['Incident','Lifecycle','Scope','Investigation'],list.map(row=>[ref(row.incident_id),tag(human(row.status)),el('span',{class:'small'},`${row.related_event_ids?.length??0} related events · ${row.related_session_ids?.length??0} sessions`),el('button',{class:'text-button',onclick:async()=>{if(await selectIncident(row.incident_id))navigate('summary');}},row.incident_id===state.selectedIncident?'Open selected incident →':'Open incident →')])) )]:[]));
  $('scope-text').textContent=historical(job)?auditLabel:view?'SELECTED CAPTURE / '+short(retainedCapture().capture_id):'SAVED CAPTURE ANALYSIS';busy(state.busy);
}
function noIncidentReason(){
  const found=networkFindings(),unsupported=(captureEvidence()?.events??[]).some(row=>row.event_type==='unsupported_traffic');
  if(found?.length)return `No incident was created by the supported FTP rules. The experimental network rules reported ${found.length} finding${found.length===1?'':'s'} to review, listed under “Experimental network rules” on the Alerts page. Findings are candidates, not incidents, and are not classified as malicious or benign.`;
  if(found&&unsupported)return 'No supported FTP control traffic was found, and the experimental network rules reported no finding at their thresholds. The traffic is not classified as benign.';
  return unsupported?'No supported FTP control traffic was found. Other traffic is outside the current rule coverage; it is not classified as benign.':'No rule-seeded incident was created by the supported rules. Absence of an alert does not establish benign traffic.';
}
function incidentPicker(){
  const list=incidentList();if(list.length<2)return null;
  return el('div',{class:'form-row'},el('label',{for:'incident-selector'},'INCIDENT IN THIS CAPTURE'),el('select',{id:'incident-selector','data-incident-selector':true,onchange:e=>selectIncident(e.target.value)},list.map(row=>el('option',{value:row.incident_id,selected:row.incident_id===state.selectedIncident},short(row.incident_id)+' · '+human(row.status)))));
}
function capturePanel(){const capture=retainedCapture(),provenance=acquisitionProvenance();return panel(webEvidence()?'Retained authentication evidence':'Retained capture',tag('Consistency verified','green'),el('p',{class:'small muted'},webEvidence()?'References resolve to server-recorded sign-in results. Passwords and session cookies are not retained.':'References resolve to the retained PCAP. Digests verify consistency; they do not establish maliciousness or authenticate a collection operator.'),el('div',{class:'integrity-grid'},el('div',{},'SHA-256',el('code',{},capture.sha256)),ref(capture.capture_id)),jsonDetails('Capture metadata',capture),...(provenance?[jsonDetails('Acquisition provenance',provenance)]:[]));}
function renderCaptureEvidence(){
  const bundle=captureEvidence();if(!bundle){$('page-evidence').replaceChildren(...pendingPage('evidence'));return;}
  const sessions=bundle.events.filter(isSession),observations=bundle.events.filter(row=>row.category==='observed_fact'&&!isSession(row)),status=bundle.events.filter(row=>row.category==='pipeline_status'),packets=bundle.packets??[];
  $('page-evidence').replaceChildren(...heading('Capture evidence.','Verified source records remain available even when no incident is created.'),el('div',{class:'callout'},noIncidentReason()),capturePanel(),el('div',{class:'wide'},panel('Supported session observations',el('p',{class:'scope-note'},`${sessions.length} supported sessions · ${observations.length} observations · ${packets.length} retained packet references. No model prediction or maliciousness label is assigned.`),table(['Observed record','Timing basis','Evidence'],[...sessions,...observations].slice(0,100).map(row=>[ref(row.event_id),el('span',{},human(row.timing_basis)),citations(row.evidence_refs)])),...((sessions.length+observations.length)>100?[el('p',{class:'scope-note'},'Showing the first 100 observed records in source order.')]:[]))),panel('Coverage and pipeline status',...status.map(row=>el('article',{class:'review-entry'},el('strong',{},human(row.detection_name)),el('p',{class:'small muted'},human(row.details?.interpretation??row.details?.status)),ref(row.event_id),jsonDetails('Recorded status',row))),jsonDetails('Capture summary and exclusions',{summary:bundle.summary,packet_statistics:bundle.capture.packet_statistics,limitations:bundle.limitations,ml:bundle.ml})),el('div',{class:'wide'},panel('Original packet references',el('p',{class:'scope-note'},`Showing ${Math.min(packets.length,100)} of ${packets.length} retained packet references in source order.`),table(['Packet','Recorded timestamp','Endpoints'],packets.slice(0,100).map(row=>[ref(row.packet_ref),utc(row.timestamp),el('span',{class:'endpoint'},endpoint(row.source)+' → '+endpoint(row.destination))])))));
}
function renderWebEvidence(){
  const rows=captureEvidence().records;
  $('page-evidence').replaceChildren(...heading(auditLabel,'Read-only account verifier records. Excluded from network detection.'),capturePanel(),
    el('div',{class:'button-row'},...['summary','review','report'].map(name=>
      el('button',{class:'secondary',onclick:()=>navigate(name)},'Saved '+pages[name]))),
    incidentPicker(),
    panel('Server authentication records',table(['Time observed','Account','Result','Source / endpoint','Evidence'],rows.map(row=>[
      utc(row.timestamp),row.username,row.outcome==='failure'?'Login failed · HTTP 401':'Sign-in succeeded · HTTP 200',
      endpoint(row.source)+' → '+endpoint(row.destination),ref(row.source_ref)]))));
}
function renderNoIncident(){
  renderHeader();renderDetections();renderCaptureEvidence();
  for(const name of ['summary','timeline','analysis','attack','review','report'])$('page-'+name).replaceChildren(...heading(pages[name],'No incident is selected for this capture.'),el('div',{class:'pending'},el('h3',{},'No rule-seeded incident'),el('p',{},noIncidentReason()),el('p',{},'Incident analysis, ATT&CK candidates, analyst review and incident reports are not generated without a supported incident.'),...(networkFindings()?.length?[el('button',{class:'secondary',onclick:()=>navigate('detections')},'Review experimental findings →')]:[]),el('button',{class:'secondary',onclick:()=>navigate('evidence')},'Inspect retained capture →')));
}
function pendingPage(name){return [...heading(pages[name],state.loading?'Verifying retained evidence and source relationships.':'Select a completed analysis to investigate its evidence.'),el('div',{class:'pending'},state.loading?'Verifying saved investigation…':currentJob()?.error??'No verified investigation is currently selected.',el('br'),el('button',{class:'text-button',onclick:()=>navigate('overview')},'Return to overview →'))];}
function renderHeader(){
  if(!hasIncident()){$('incident-header').replaceChildren();return;}
  const i=state.view.investigation,history=data('analyst_reviews').history,last=history.at(-1);
  $('incident-header').replaceChildren(el('div',{class:'incident-top'},el('div',{class:'split-heading'},el('div',{},el('div',{class:'eyebrow'},'BOUNDED INCIDENT / '+short(i.incident.incident_id)),el('h1',{},'Investigation workspace'),el('p',{class:'incident-lead'},data('analysis').incident_summary.statement)),el('div',{class:'header-actions'},el('button',{class:'secondary',onclick:refreshEvidence},'Refresh evidence'),el('button',{class:'primary',onclick:()=>navigate(last?'report':'review')},last?'View report':'Record judgment →'))),incidentPicker(),el('div',{class:'badge-row'},tag('Lifecycle: '+i.incident.status),tag('Review: '+(last?human(last.decision):'not recorded'),last?'neutral':'amber'),tag('Severity: Not assessed'),tag('Evidence verified','green')),el('div',{class:'stat-strip'},el('span',{},el('strong',{},i.alerts.length),'rule alerts'),el('span',{},el('strong',{},i.sessions.length),'supporting sessions'),el('span',{},el('strong',{},i.packets.length),'packet references'),ref(i.capture.capture_id))));
}
function renderSummary(){
  const a=data('analysis'),i=state.view.investigation,next=state.view.latest_review_id?nextAction():{description:'Inspect the supporting observations and sessions before recording your judgment.',label:'Examine evidence',action:()=>navigate('evidence')};
  const sources=[...new Set(i.sessions.map(s=>endpoint(s.source)))],destinations=[...new Set(i.sessions.map(s=>endpoint(s.destination)))];
  $('page-summary').replaceChildren(...(state.selectedAlert?[el('div',{class:'callout'},'Selected alert: ',ref(state.selectedAlert),el('span',{},' · Supporting sessions and source evidence remain linked below.'))]:[]),el('div',{class:'next-step'},icon('link'),el('div',{},el('strong',{},'Next useful step'),el('p',{},next.description)),el('button',{class:'secondary',onclick:next.action},next.label,' →')),
    el('div',{class:'two-col'},panel('What the evidence supports',claims(a.findings.filter(f=>f.category==='finding'))),panel('What remains unknown',claims(a.unknowns.slice(0,1)),el('button',{class:'text-button',onclick:()=>navigate('analysis')},'Read all findings & limitations →'))),
    panel('Observed endpoint context',el('p',{class:'small muted'},'Addresses observed in supporting sessions. No device identity, malicious role or network topology is inferred.'),el('div',{class:'endpoint-flow'},el('div',{class:'endpoint-node'},el('small',{},'OBSERVED SOURCES'),...sources.map(s=>el('div',{class:'endpoint'},s))),el('span',{class:'flow-link'},'linked by sessions →'),el('div',{class:'endpoint-node'},el('small',{},'OBSERVED DESTINATIONS'),...destinations.map(s=>el('div',{class:'endpoint'},s)))),citations(i.incident.related_session_ids,'Inspect the supporting sessions')),
    el('div',{class:'wide'},panel('Rule evidence',table(['Detection','Qualification','Supporting references'],i.alerts.map(row=>[el('div',{},el('strong',{},ruleName(row)),el('br'),ref(row.event_id)),el('div',{},tag('Rule · requires review','amber'),el('p',{class:'scope-note'},'Severity and confidence are not assessed.')),citations(row.evidence_refs)])),el('button',{class:'text-button',onclick:()=>navigate('detections')},'Open alert details →'))));
}
// Experimental packet rules. The server shows a result only after replaying it from the retained capture.
// Their results are candidates for analyst review: never alerts, incidents or verdicts.
const networkRules={
  N03:{name:'Port scan',looks:'One source tried many different ports on one target.',unit:'different ports',minimum:'min_ports'},
  N04:{name:'Packet flood',looks:'Many packets reached one target in a short time.',unit:'packets',minimum:'min_packets'},
  HOST_SWEEP:{name:'Host sweep',looks:'One source tried many different machines.',unit:'different machines',minimum:'min_hosts'},
  CONNECTION_RATE:{name:'Connection rate',looks:'One source opened many new connections in a short time.',unit:'new connections',minimum:'min_connections',needsConnections:true},
  SYN_FLOOD:{name:'Connection flood',looks:'Many connection requests reached one target in a short time.',unit:'connection requests',minimum:'min_requests'},
  STEALTH_SCAN:{name:'Stealth scan',looks:'One source probed different ports with TCP flag sets that ordinary connections never use.',unit:'different ports',minimum:'min_ports'},
  LOGIN_PORT_BURST:{name:'Remote-login attempts',looks:'One source sent many connection requests to an SSH, Telnet or Remote Desktop port on one target.',unit:'connection requests',minimum:'min_requests'}
};
function networkReview(){const value=state.view?.network_review;return value!==null&&typeof value==='object'&&!Array.isArray(value)?value:null;}
function networkFindings(){
  const review=networkReview();
  if(review?.status!=='verified')return null;
  return Object.entries(review.review?.outcomes??{}).flatMap(([rule,outcome])=>(Array.isArray(outcome?.candidates)?outcome.candidates:[]).map(row=>({rule,row})));
}
function networkWindow(ns){const seconds=Number(ns)/1e9;return Number.isFinite(seconds)&&seconds>0?seconds.toLocaleString('en-US')+' s':'an unrecorded window';}
function networkThreshold(rule,settings){
  const meta=networkRules[rule],value=settings?.[meta?.minimum];
  return settings?.enabled===true&&Number.isSafeInteger(value)?`${value.toLocaleString('en-US')} ${meta.unit} within ${networkWindow(settings.window_ns)}`:'Off';
}
function networkTime(ns){const ms=Number(ns)/1e6;return Number.isFinite(ms)&&Math.abs(ms)<=8.64e15?new Date(ms).toISOString().replace('T',' ').replace('Z',' UTC'):'Not recorded';}
function networkPackets(refs){
  const numbers=(Array.isArray(refs)?refs:[]).map(ref=>/#packet=([1-9][0-9]*)$/.exec(String(ref))?.[1]).filter(Boolean).map(Number);
  if(!numbers.length)return el('span',{class:'scope-note'},'No packet reference');
  return el('div',{},`${numbers.length.toLocaleString('en-US')} packet${numbers.length===1?'':'s'} · number ${Math.min(...numbers).toLocaleString('en-US')} to ${Math.max(...numbers).toLocaleString('en-US')}`,el('details',{class:'citations'},el('summary',{},'Packet numbers in the retained capture'),el('p',{class:'small mono'},numbers.join(', '))));
}
function networkPanel(){
  if(!state.view||webEvidence())return null;
  const review=networkReview(),title='Experimental network rules';
  const unavailable=text=>panel(title,el('div',{id:'network-findings'},el('p',{class:'pending'},text+' This is not a clean result.')));
  if(!review)return unavailable('This analysis was saved before these rules were connected. Analyze the capture again to run them.');
  if(review.status==='unavailable')return unavailable('These rules could not run on this capture.');
  if(review.status!=='verified')return unavailable('The stored rule results could not be verified against the retained capture, so none are shown.');
  const outcomes=review.review?.outcomes??{},settings=review.review?.configuration?.rules??{},found=networkFindings();
  const label=rule=>networkRules[rule]?.name??human(rule);
  const findings=found.length?table(['Finding','Review / severity','Observed endpoints','What was counted','Supporting packets'],found.map(({rule,row})=>[
    el('div',{},el('strong',{},label(rule)),el('div',{class:'scope-note mono'},rule),tag('Experimental rule','blue')),
    el('div',{},tag('Requires review','amber'),el('div',{class:'scope-note'},'Severity: '+severity(row.severity))),
    el('div',{class:'endpoint'},row.source?.ip??'Any source',el('br'),'→ '+(row.destination?.ip??'Many destinations'),el('div',{class:'scope-note'},human(row.protocol))),
    el('div',{},`${Number(row.observed_value).toLocaleString('en-US')} ${networkRules[rule]?.unit??'units'} within ${networkWindow(row.threshold?.window_ns)}`,el('div',{class:'scope-note'},'Threshold reached at '+networkTime(row.window_end_ns))),
    networkPackets(row.evidence_refs)
  ])):el('p',{class:'pending'},'No rule reported a finding at these thresholds. This does not establish benign traffic.');
  // A rule that found no packet of the kind it counts is not the same as a rule that cannot run at all.
  const status=rule=>({evaluated:['Checked','neutral'],partial:['Checked','neutral'],insufficient_evidence:networkRules[rule]?.needsConnections?['Cannot run on packets alone','amber']:['No matching packets','neutral'],unsupported:['Not supported for this capture','amber'],failed:['Failed','orange'],disabled:['Off','neutral']});
  const rules=table(['Rule','Reports when it sees','Result','Packets checked','Notes'],Object.entries(outcomes).map(([rule,outcome])=>{
    const [text,kind]=status(rule)[outcome?.status]??['Unavailable','orange'],count=Array.isArray(outcome?.candidates)?outcome.candidates.length:0,checked=Number(outcome?.evaluated_count),skipped=Number(outcome?.excluded_count);
    return [
      el('div',{},el('strong',{},label(rule)),el('div',{class:'scope-note mono'},rule)),
      networkThreshold(rule,settings[rule]),
      el('div',{},tag(text,kind),...(count?[tag(`${count} finding${count===1?'':'s'}`,'amber')]:[])),
      Number.isSafeInteger(checked)&&Number.isSafeInteger(skipped)?`${checked.toLocaleString('en-US')} of ${(checked+skipped).toLocaleString('en-US')}`:'Not recorded',
      el('div',{class:'scope-note'},[networkRules[rule]?.looks,...(Array.isArray(outcome?.limitations)?outcome.limitations:[])].filter(Boolean).join(' '))
    ];
  }));
  return panel(title,el('div',{id:'network-findings'},
    el('p',{class:'small muted'},'Recomputed from the retained capture and matched with the stored result before being shown. A finding is a candidate for review, not an alert or an incident: it has no severity, analyst decision or report yet. Packets alone cannot establish intent, a successful connection or service disruption. The thresholds are starting values and are not tuned on real traffic.'),
    el('h3',{},found.length?`${found.length} finding${found.length===1?'':'s'} to review`:'No findings'),findings,
    el('h3',{},'What each rule checked'),rules));
}
function ruleName(row){return row.detection_name==='WEB_AUTH_FAILURE_BURST_V1'?'Repeated failed login attempts':row.detection_name==='FTP_PASS_FAILURE_BURST_V1'?'Repeated FTP authentication failures':row.detection_name==='FTP_LOGIN_SESSION_BURST_V1'?'FTP authentication session pattern':human(row.detection_name);}
function incidentForAlert(id){return incidentList().find(row=>row.related_event_ids?.includes(id))??null;}
async function openAlert(id){const incident=incidentForAlert(id);if(!incident){inspect(id);return;}if(incident.incident_id!==state.selectedIncident&&!await selectIncident(incident.incident_id))return;if(!hasIncident())return;state.selectedAlert=id;renderSummary();navigate('summary');}
function renderDetections(){
  const rows=captureEvidence()?.events.filter(row=>row.category==='rule_alert')??state.view?.investigation?.alerts??[];
  const list=el('div',{id:'alert-table'});
  function fill(filter=''){const filtered=rows.filter(row=>[row.detection_name,endpoint(row.source),endpoint(row.destination)].join(' ').toLowerCase().includes(filter.toLowerCase()));list.replaceChildren(filtered.length?table(['Detection / source','Review / severity','Observed endpoints','Recorded timing','Incident / evidence'],filtered.map(row=>[el('div',{},el('button',{class:'text-button',onclick:()=>inspect(row.event_id)},ruleName(row)),el('div',{class:'scope-note mono'},row.detection_name),tag('Rule','blue')),el('div',{},tag('Requires review','amber'),el('div',{class:'scope-note'},'Severity: '+severity(row.severity))),el('div',{class:'endpoint'},endpoint(row.source),el('br'),'→ '+endpoint(row.destination)),el('div',{},row.timestamp?utc(row.timestamp):'No exact timestamp',el('div',{class:'scope-note'},human(row.timing_basis)),String(row.timing_basis).includes('proxy')?tag('Session timing only','amber'):tag('Recorded capture time')),el('div',{},...(incidentForAlert(row.event_id)?[ref(incidentForAlert(row.event_id).incident_id)]:[]),citations(row.evidence_refs),el('button',{class:'text-button',onclick:()=>openAlert(row.event_id)},'Investigate →'))])):el('div',{class:'empty'},el('h3',{},filter?'No matching rule alerts':'No rule alerts in this capture'),el('p',{},filter?'Try a different detection or endpoint filter.':noIncidentReason())));}
  fill();
  $('page-detections').replaceChildren(...heading('Alerts with a traceable source.','Supported rule alerts in the selected capture. Rule matches identify behavior to review, not confirmed malicious activity.'),el('div',{class:'context-line'},tag('PCAP ML unavailable'),...(retainedCapture()?[ref(retainedCapture().capture_id)]:[])),panel('Rule alerts',el('label',{class:'scope-note',for:'alert-filter'},'Filter loaded alerts by detection or endpoint'),el('input',{id:'alert-filter',type:'search',class:'filter-input',placeholder:'Filter this capture’s alerts',oninput:e=>fill(e.target.value)}),list),...[networkPanel()].filter(Boolean),u03ActualDiagnostics());
}
function renderEvidence(){
  const i=state.view.investigation,o=data('observables');
  $('page-evidence').replaceChildren(el('div',{class:'two-col'},capturePanel(),panel('Supporting sessions',el('p',{class:'small muted'},'Session references link observations to original packet ordinals.'),table(['Session','Endpoints','Evidence'],i.sessions.map(s=>[ref(s.event_id),el('span',{class:'endpoint'},endpoint(s.source)+' → '+endpoint(s.destination)),citations(s.evidence_refs)])))),
    panel('Contextual observables',el('p',{class:'small muted'},'Observed values / IOC candidates. Maliciousness and reputation are not assessed.'),table(['Type / value','Observation bounds','Provenance'],(o?.candidates??[]).map(c=>[el('div',{},tag(human(c.observable_type)),el('p',{class:'mono'},String(c.normalized_value)),ref(c.observable_id)),el('div',{class:'small'},utc(c.first_observed),el('br'),utc(c.last_observed),el('div',{class:'scope-note'},'Bounds as supported by source evidence')),citations([...c.source_event_ids,...c.source_session_ids,...c.source_evidence_refs])]))),
    el('div',{class:'wide'},panel('Underlying authentication observations',table(['Observed event','Recorded timing','Session / evidence'],i.observations.map(row=>[el('div',{},human(row.event_type),el('br'),ref(row.event_id)),el('div',{},utc(row.timestamp),el('div',{class:'scope-note'},human(row.timing_basis))),citations([row.session_ref,...row.evidence_refs].filter(Boolean))])))));
}
function renderTimeline(){
  const t=data('timeline');
  $('page-timeline').replaceChildren(panel('Recorded activity, with its uncertainty',el('p',{class:'small muted'},'Capture observations are not exact server action times. Original timezone and clock accuracy remain unverified.'),el('div',{class:'badge-row'},tag('● Recorded point','blue'),tag('▯ Bounded interval','amber'),tag('┄ Open session bound','amber'),tag('◌ Unknown time')),el('div',{class:'callout'},'Overlapping or touching ranges: order indeterminate. Display order does not imply a causal sequence.'),el('div',{class:'timeline'},t.entries.map(entry=>{
    const relationships=t.pairwise_ordering.filter(r=>r.left===entry.timeline_event_id||r.right===entry.timeline_event_id);
    return el('article',{class:'timeline-row'},el('div',{class:'timeline-symbol'},el('span',{class:'time-mark '+entry.timing.state,'aria-hidden':'true'})),el('div',{},tag(human(entry.timing.state),entry.timing.state==='exact_timestamp'?'blue':'amber'),el('div',{class:'time mono'},entry.timing.timestamp?utc(entry.timing.timestamp):`${entry.timing.earliest?utc(entry.timing.earliest):'Unknown lower bound'} → ${entry.timing.latest?utc(entry.timing.latest):'Unknown upper bound'}`),el('p',{},entry.description),ref(entry.timeline_event_id),el('div',{class:'scope-note'},entry.timing.basis),citations([...entry.source_event_ids,...entry.related_session_ids,...entry.related_observable_ids,...entry.evidence_refs]),jsonDetails('Why this ordering?',{policy:t.ordering_policy,relations:relationships})));
  }))));
}
function renderAnalysis(){
  const a=data('analysis'),ai=data('ai_analysis');
  $('page-analysis').replaceChildren(el('div',{class:'context-line'},tag('Deterministic evidence analysis','blue'),tag('External AI not connected')),el('p',{class:'small muted'},'Explore existing evidence-grounded claims. These prompts navigate the analysis; no external provider is called.'),el('div',{class:'prompt-row'},...[
    ['What happened?','analysis-facts'],['Why is this suspicious?','analysis-findings'],['Show supporting evidence','analysis-facts'],['What remains unknown?','analysis-unknowns'],['What should I investigate next?','analysis-unknowns']
  ].map(([label,id])=>el('button',{class:'secondary',onclick:()=>{if(label.startsWith('What should')&&state.view.latest_review_id)navigate('review');else $(id).scrollIntoView({block:'start',behavior:'instant'});}},label))),
    el('div',{class:'two-col'},el('div',{id:'analysis-facts'},panel('Observed facts',claims(a.observed_facts))),el('div',{id:'analysis-findings'},panel('Supported findings',claims(a.findings.filter(f=>f.category==='finding'))))),
    el('div',{class:'two-col'},panel('Hypotheses · not established',claims(a.findings.filter(f=>f.category==='hypothesis'))),el('div',{id:'analysis-unknowns'},panel('Unknowns & limitations',claims(a.unknowns)))),
    panel('Analysis provenance',el('p',{class:'small muted'},'The deterministic baseline is authoritative. The guarded adapter can select supported baseline claims; it does not establish intent or compromise.'),tag(({validated_baseline_selection:'Baseline selections validated',needs_review:'Selection requires review',rejected:'Selection rejected · baseline retained',unavailable:'Provider unavailable · baseline retained'})[ai?.status]??'Adapter status unavailable',['unavailable','rejected','needs_review'].includes(ai?.status)?'amber':'neutral'),jsonDetails('Versions and evidence binding',{engine_version:a.engine_version,analysis_id:a.analysis_id,integrity_reference:a.integrity_reference,provider_available:false,external_provider_connected:false,guarded_status:ai?.status}),jsonDetails('Uncertainty and coverage',[...a.uncertainty,...a.limitations])));
}
function renderAttack(){
  const collection=data('attack_mappings');
  $('page-attack').replaceChildren(el('p',{class:'subtitle'},'Evidence-supported associations, with explicit qualification.'),...collection.mappings.map(m=>el('div',{class:'wide'},panel(`${m.technique_id} · ${m.technique_name}`,el('div',{class:'badge-row'},tag('Candidate · requires review','amber'),tag('Confidence: Not assessed')),el('p',{class:'small'},m.rationale),citations(m.references),ref(m.mapping_id),el('div',{class:'callout'},m.limitations.join(' ')),jsonDetails('Supporting pattern and confirmation',{supporting_pattern:m.supporting_pattern,confirmation:m.confirmation,analysis_claim_ids:m.analysis_claim_ids}),el('button',{class:'primary',onclick:()=>navigate('review')},'Review candidate →')))),...(collection.mappings.length?[]:[el('div',{class:'pending'},'No technique candidate is supported by this evidence.')]),panel('Knowledge & policy',el('p',{class:'knowledge'},'A pinned local knowledge set supports the current bounded mapping policy. Candidate review does not confirm a technique.'),jsonDetails('Knowledge version and provenance',{knowledge:collection.knowledge,provenance:collection.provenance})));
}
function saveDraft(){if(state.user&&$('reviewer')&&state.selected&&state.selectedIncident)state.drafts.set(draftKey(),{reviewer:state.user.username,decision:$('decision').value,rationale:$('rationale').value});}
function renderReview(){
  const history=data('analyst_reviews').history,recs=data('response_recommendations'),latest=recs?.collections.filter(c=>c.is_latest_review)??[],target=state.view.review_target,draft=state.drafts.get(draftKey());
  const form=el('form',{id:'review-form',onsubmit:submitReview},el('div',{class:'form-row'},el('label',{for:'reviewer'},'Reviewer · authenticated account'),el('input',{id:'reviewer',required:true,maxlength:256,value:state.user?.username??'',readonly:true,autocomplete:'off'})),el('div',{class:'form-row'},el('label',{for:'decision'},'Judgment on the referenced analysis / candidate'),el('select',{id:'decision',onchange:saveDraft},el('option',{value:'needs_more_evidence'},'Needs more evidence'),el('option',{value:'approved'},'Approve'),el('option',{value:'rejected'},'Reject'))),el('div',{class:'form-row'},el('label',{for:'rationale'},'Rationale · required'),el('textarea',{id:'rationale',required:true,maxlength:8192,placeholder:'Explain your judgment using the evidence and its limitations.',oninput:saveDraft})),el('div',{class:'button-row'},el('button',{id:'submit-review',class:'primary',type:'submit'},'Review & record judgment →'),el('button',{class:'secondary',type:'button',onclick:()=>{saveDraft();refreshEvidence();}},'Refresh evidence')));
  $('page-review').replaceChildren(el('div',{class:'two-col'},panel('Analyst judgment',el('p',{class:'small muted'},'Your decision applies to the exact evidence-bound target. It does not approve a response action or change candidate qualification.'),jsonDetails('Referenced target',target),form),panel('Recommended investigation actions',el('p',{class:'small muted'},'Recommendations require separate analyst approval. This installation does not record action approval or execute recommendations.'),...(latest.length?latest.flatMap(item=>item.data.recommendations.map(r=>el('article',{class:'claim'},tag('Requires analyst approval','amber'),el('h3',{class:'analysis-label'},human(r.action_type)),el('p',{},r.rationale),citations(r.references),el('div',{class:'scope-note'},'Proposal only · Not executed')))):[el('div',{class:'pending'},'Record an analyst judgment to view the existing evidence-preservation and investigation proposals.')]))),panel('Recorded decision history',...(history.length?history.map(r=>el('article',{class:'review-entry'},tag(human(r.decision),r.decision==='needs_more_evidence'?'amber':'neutral'),el('div',{class:'context-line'},r.reviewer,utc(r.decision_timestamp),ref(r.review_id)),el('p',{},r.rationale),el('div',{class:'scope-note'},'Judgment only · execution not authorized'))):[el('p',{class:'small muted'},'No analyst judgment has been recorded.')])),el('div',{class:'button-row'},el('button',{class:'secondary',onclick:()=>navigate('report')},'Continue to report →')));
  if(draft){$('decision').value=draft.decision;$('rationale').value=draft.rationale;}
}
function renderReport(){
  const job=state.view.job,p=state.view.presentation,a=data('analysis'),reviewed=data('analyst_reviews').history.length>0;
  const reportContext=el('details',{class:'citations'},el('summary',{},'Supporting observables and recorded timeline'),table(['Observed type','Value','Evidence'],(data('observables')?.candidates??[]).map(row=>[human(row.observable_type),String(row.normalized_value),ref(row.observable_id)])),el('h3',{class:'analysis-label'},'Recorded timeline · bounds retain their uncertainty'),table(['Timing state','Recorded range','Source'],data('timeline').entries.map(row=>[human(row.timing.state),row.timing.timestamp?utc(row.timing.timestamp):`${row.timing.earliest?utc(row.timing.earliest):'Unknown lower bound'} → ${row.timing.latest?utc(row.timing.latest):'Unknown upper bound'}`,ref(row.timeline_event_id)])));
  const reportMappings=el('div',{},...data('attack_mappings').mappings.map(row=>el('article',{class:'claim'},tag(row.technique_id+' · Candidate','amber'),el('p',{},row.rationale),citations(row.references))),...(data('attack_mappings').mappings.length?[]:[el('p',{class:'small muted'},'No technique candidate supported by this evidence.')]));
  const reportRecommendations=el('div',{},...(data('response_recommendations')?.collections.filter(c=>c.is_latest_review).flatMap(item=>item.data.recommendations.map(row=>el('article',{class:'review-entry'},el('h3',{},human(row.action_type)),el('p',{class:'small'},row.rationale),tag('Requires analyst approval · Not executed','amber'),citations(row.references))))??[el('p',{class:'small muted'},'Recommendations require a recorded analyst judgment.')]),el('p',{class:'scope-note'},'Retained capture SHA-256: '+state.view.investigation.capture.sha256));
  const controls=el('div',{class:'button-row'},el('button',{id:'generate-report',class:'primary','data-unavailable':String(!reviewed),disabled:!reviewed,onclick:generateReport},job.report_id?'Verify current report':'Generate reviewed report →'),...(job.report_id?['markdown','json'].map(format=>el('a',{class:'secondary',href:'/api/'+runPath(job.run_id,'report',state.selectedIncident,{format}),download:`peelsight-incident.${format==='json'?'json':'md'}`},`Download ${format==='json'?'JSON':'Markdown'} ↓`)):[]));
  $('page-report').replaceChildren(...heading('An investigation you can account for.','Evidence, uncertainty and analyst judgment in one versioned report.'),panel('Report controls',controls,el('div',{class:'badge-row'},tag(job.report_id?'Current snapshot available':reviewed?'Report needs generation':'Review not recorded',job.report_id?'green':'amber'),tag('Response: Not executed'),tag(p.ml.status)),el('p',{class:'scope-note'},job.report_id?'Source consistency audit: '+job.audit.cross_stage_validation:'Record a judgment before generating the final report. The investigation summary below is not a saved report.')),
    el('div',{class:'wide'},el('article',{class:'panel report-reader'},el('header',{},el('div',{class:'eyebrow'},'PEELSIGHT / INCIDENT RECORD'),el('h2',{},job.report_id?'Reviewed incident report':'Investigation summary'),el('p',{class:'report-meta'},state.view.investigation.incident.incident_id),el('p',{class:'subtitle'},a.incident_summary.statement)),el('h2',{},'Supported findings'),claims(a.findings.filter(f=>f.category==='finding')),el('h2',{},'Evidence scope'),el('p',{class:'small muted'},`${p.technical_summary.session_count} supporting sessions · ${p.technical_summary.observation_count} observations · ${p.technical_summary.rule_alert_count} rule alerts. Context is limited to this incident.`),citations(a.incident_summary.references),reportContext,el('h2',{},'ATT&CK candidates'),reportMappings,el('h2',{},'Hypotheses · not established'),claims(a.findings.filter(row=>row.category==='hypothesis')),el('h2',{},'Unknowns & qualifications'),claims(a.unknowns),el('h2',{},'Analyst decisions'),...(data('analyst_reviews').history.length?data('analyst_reviews').history.map(r=>el('div',{class:'review-entry'},tag(human(r.decision)),el('p',{class:'small'},r.rationale),el('p',{class:'scope-note'},r.reviewer+' · '+utc(r.decision_timestamp)))):[el('p',{class:'small muted'},'No analyst judgment recorded.')]),el('h2',{},'Recommended actions'),reportRecommendations,el('p',{class:'small muted'},'Deterministic evidence analysis. External AI not connected. ATT&CK associations remain candidates; recommendations remain unexecuted proposals.'),...(job.report_id?[el('details',{class:'citations'},el('summary',{},'View complete original Markdown export'),el('pre',{id:'report-preview',class:'report-body'},'Loading verified report…'))]:[]))));
  if(job.report_id)loadReportPreview(job.run_id);
}
let reportRevision=0;
async function loadReportPreview(id){
  const incident=state.selectedIncident;
  const serial=state.requestSerial;
  const epoch=state.authEpoch;
  const bootstrap=state.bootstrapSerial;
  const revision=++reportRevision;

  const current=()=>revision===reportRevision
    && epoch===state.authEpoch
    && bootstrap===state.bootstrapSerial
    && serial===state.requestSerial
    && state.selected===id
    && state.selectedIncident===incident;

  try{
    const response=await fetch(
      '/api/'+runPath(id,'report',incident,{format:'markdown'}),
      {credentials:'same-origin'}
    );

    if(!current())return;

    if(response.status===401){
      invalidateAuth();
      return;
    }

    if(response.status===403){
      clearSelection();
      render();
      message('Investigation is no longer accessible.');
      return;
    }

    if(!response.ok)
      throw new Error('The saved report could not be verified. Refresh the investigation.');

    const text=await response.text();

    if(current()&&$('report-preview'))
      $('report-preview').textContent=text;

  }catch(e){
    if(current())
      message('The saved report could not be verified. Refresh the investigation.');
  }
}
function renderSystem(){
  const job=currentJob(),view=state.view,capture=sourceFor()??chosenSource(),ai=hasIncident()?data('ai_analysis'):null,ml=view?.investigation?.ml??captureEvidence()?.ml??job?.ml;
  const rows=[
    ['Account',state.user?state.user.username+' · '+state.user.role:'Authentication required','Runs and acquired sources are account-scoped; administrators can inspect all retained records.'],
    ['Operating mode','Local · Active','Capture processing and investigations run in this workspace.'],
    ['Live mode','Unavailable','Continuous monitoring is not implemented. No live source is connected.'],
    ['Capture source',capture?.available?'Available locally':'Not available','Catalog file availability only. Capture integrity is checked when analysis starts.'],
    ['Processing',human(job?.status??'not started'),job?'Completed stages: '+job.stages.length+' of '+Object.keys(stageNames).length+'. No execution time estimate is implied.':'No analysis is selected.'],
    ['Detection coverage','FTP alerts · experimental packet rules','Plaintext FTP rules raise alerts. Experimental packet rules for scans, sweeps, floods and repeated remote-login connections report candidates for review on the Alerts page; they do not raise alerts or incidents. No continuous network monitoring.'],
    ['Evidence consistency',view?'Verified for selected evidence':state.loading?'Checking retained records':'Not checked',view?(view.investigation?.integrity.scope??'Capture and stored record digests verified. No incident is required to retain source evidence.'):'A completed analysis must validate before evidence can be trusted.'],
    ['Analysis',hasIncident()?'Deterministic baseline available':view?'No incident to analyze':'Awaiting verified evidence','External AI is not connected. '+(ai?.status==='unavailable'?'The guarded provider is unavailable; baseline claims are retained.':'The guarded adapter selects baseline claims only.')],
    ['PCAP Random Forest',ml?.status??'Unavailable for PCAP',(ml?.model_reference??'Historical RF compatibility is unvalidated')+' · '+(ml?.inference_attempted===false?'inference not attempted.':'No operational PCAP inference configured.')+' No prediction or attack score is available.'],
    ['ATT&CK',hasIncident()?'Qualified candidates only':'Not assessed','Local versioned knowledge. Candidate association does not confirm malicious intent.'],
    ['Response execution','Not available','Recommendations are proposals; candidate judgment is not action approval.'],
    ['Local API',state.connected?'Reachable at last check':'Connection unavailable','Last service check: '+(state.checked?utc(state.checked):'Not checked')+'. No uptime or heartbeat measurement.']
  ];
  $('page-system').replaceChildren(...heading('Know what PeelSight can see.','Operational scope and source availability for this local installation.'),panel('Capability & integrity status',el('div',{class:'health-list'},rows.map(([name,status,description])=>el('div',{class:'health-row'},el('strong',{},name),el('div',{},tag(status,name==='Evidence consistency'&&view?'green':'neutral')),el('p',{},description))))),el('div',{class:'two-col'},panel('Selected capture source',el('p',{class:'small'},capture?.name??'No source selected'),el('p',{class:'scope-note'},'Catalog fingerprint — capture integrity is checked when analysis starts'),el('code',{},capture?.sha256??'Not available'),el('p',{class:'small muted'},capture?.bytes?`${capture.bytes.toLocaleString()} bytes · catalog capture`:'Source bytes unavailable'),...(capture?.provenance?[jsonDetails('Acquisition provenance',capture.provenance)]:[]),el('button',{class:'secondary',onclick:()=>navigate('overview')},'Inspect available sources →')),panel('Coverage boundaries',el('p',{class:'small muted'},'Bounded captures registered through the command-line acquisition workflow appear in the source catalog. This interface does not start packet capture or continuous monitoring.'),el('p',{class:'small muted'},'Uploads accept PCAP captures only, up to 16 MiB and 100,000 packets, and the service validates each one before analysis. External AI configuration is unavailable. Account roles and ownership protect local records; external immutable audit storage and automatic response are not provided.'),el('button',{class:'secondary',onclick:reconnect},'Check service & sources'))),...(job?.error?[el('div',{class:'error'},job.error)]:[]));
}
function inspect(id,reset=true){
  if(!$('inspector').open)dialogOrigin.set($('inspector'),document.activeElement);
  if(reset)state.trail=[];if(state.trail.at(-1)!==id)state.trail.push(id);
  const row=state.refs.get(id),capture=retainedCapture(),provenance=acquisitionProvenance();
  $('inspect-title').textContent=row?.event_type?human(row.event_type):row?.observable_type?human(row.observable_type):id.includes('#packet=')?'Original packet reference':id.startsWith('capture:')?'Retained capture':'Source record';
  $('inspect-trail').replaceChildren(...state.trail.map((key,index)=>el('button',{onclick:()=>{state.trail=state.trail.slice(0,index);inspect(key,false);}},short(key)+(index<state.trail.length-1?' ›':''))));
  $('inspect-record').textContent=JSON.stringify(row??{reference:id,status:'Retained source reference; consult the original record/export.'},null,2);
  $('inspect-summary').replaceChildren(el('code',{},id),...(row?[el('div',{class:'badge-row'},tag(row.category?claimLabel(row.category):'Evidence reference'),tag('Source consistency verified','green')),...(row.statement?[el('p',{},row.statement)]:[]),...(row.source?[el('p',{class:'endpoint'},endpoint(row.source)+' → '+endpoint(row.destination))]:[]),...(row.packet_index?[el('p',{},'Original packet ordinal: '+row.packet_index)]:[])]:[]),...(capture?[el('div',{class:'scope-note'},'Retained capture SHA-256'),el('code',{},capture.sha256)]:[]),...(id===capture?.capture_id&&provenance?[jsonDetails('Acquisition provenance',provenance)]:[]));
  const linked=[...(row?.evidence_refs??[]),...(row?.source_evidence_refs??[]),...(row?.source_event_ids??[]),...(row?.source_session_ids??[]),...(row?.related_session_ids??[]),...(row?.related_observable_ids??[]),...Object.values(row?.references??{}).flat().filter(x=>typeof x==='string')];
  if(row?.session_ref)linked.push(row.session_ref);if(row?.capture_id)linked.push(row.capture_id);if(row?.original_capture_reference?.capture_id)linked.push(row.original_capture_reference.capture_id);if(id.includes('#packet='))linked.push(id.split('#')[0]);
  $('inspect-links').replaceChildren(citations([...new Set(linked)].filter(x=>x!==id),'Follow supporting evidence'));
  if(row?.category==='rule_alert'&&incidentForAlert(id))$('inspect-links').append(el('button',{class:'secondary',onclick:()=>{$('inspector').close();openAlert(id);}},'Investigate this alert →'));
  if(!$('inspector').open)$('inspector').showModal();
}
function renderAudit(){
  indexReferences();
  renderHeader();
  renderWebEvidence();
  const {job,investigation,sidecars,reviews,responses}=state.view;
  const details={summary:investigation,timeline:sidecars?.timeline,analysis:sidecars?.analysis,
    attack:sidecars?.attack_mappings,review:reviews};
  for(const name of ['detections',...incidentPages,'report']){
    if(name==='evidence')continue;
    const page=$('page-'+name);
    page.replaceChildren(...heading(auditLabel,'Read-only history. Excluded from network detection.'),
      el('button',{class:'secondary',onclick:()=>navigate('evidence')},'View audit records'));
    if(details[name])page.append(jsonDetails('Saved '+pages[name],details[name]));
    if(name==='summary'&&sidecars)page.append(jsonDetails('Saved supporting records',sidecars));
    if(name==='review'&&responses)page.append(jsonDetails('Saved recommendations',responses));
    if(name==='report'){
      if(!job.report_id)page.append(el('p',{},'No saved report for this record.'));
      else for(const format of ['markdown','json'])page.append(el('a',{class:'secondary',
        href:'/api/'+runPath(job.run_id,'report',state.selectedIncident,{format}),download:true},
        'Download saved '+format.toUpperCase()));
    }
  }
}
function render(){
  renderOverview();renderSystem();
  if(webEvidence())renderAudit();
  else if(hasIncident()){indexReferences();renderHeader();renderDetections();renderSummary();renderEvidence();renderTimeline();renderAnalysis();renderAttack();renderReview();renderReport();}
  else if(state.view){indexReferences();renderNoIncident();}
  else{state.refs.clear();renderHeader();for(const name of Object.keys(pages).filter(n=>!['overview','system'].includes(n)))$('page-'+name).replaceChildren(...pendingPage(name));}
  showPage(state.page);busy(state.busy);
}
function validViewIdentity(result,id,incident){
  const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
  const identity=v=>typeof v==='string'&&v.trim().length>0;

  if(!record(result)||!record(result.job)||!identity(id)
    ||result.job.run_id!==id)return false;

  // Source identity is distinct from retained capture identity.
  const knownSources=[
    ...state.runs.filter(job=>job.run_id===id).map(job=>job.capture),
    state.view?.job?.run_id===id ? state.view.job.capture : null
  ].filter(identity);

  if(result.job.capture!=null&&!identity(result.job.capture))
    return false;

  if(knownSources.length&&(
    !identity(result.job.capture)
    ||knownSources.some(source=>source!==result.job.capture)
  ))return false;

  const selected=result.selected_incident_id;
  const investigation=result.investigation;
  const presentation=result.presentation;
  const bundle=result.capture_evidence;

  if(selected!=null&&!identity(selected))return false;

  if(investigation!=null){
    if(!record(investigation)||!record(investigation.incident)
      ||!identity(investigation.incident.incident_id)
      ||!record(investigation.capture)
      ||!identity(investigation.capture.capture_id)
      ||!record(presentation)||!record(presentation.sections))
      return false;

    if(selected!=null&&selected!==investigation.incident.incident_id)
      return false;

    for(const key of ['alerts','observations','sessions','pipeline_status','packets'])
      if(!Array.isArray(investigation[key]))return false;

    const sections=presentation.sections;
    for(const [key,fields] of [
      ['analysis',['observed_facts','findings','unknowns']],
      ['timeline',['entries']],
      ['attack_mappings',['mappings']],
      ['analyst_reviews',['history']]
    ]){
      if(!record(sections[key]?.data)
        ||fields.some(field=>!Array.isArray(sections[key].data[field])))
        return false;
    }
  }else if(presentation!=null)return false;

  const actual=selected??investigation?.incident?.incident_id??null;

  if(incident!=null&&actual!==incident)return false;

  if(bundle!=null){
    if(!record(bundle)||!record(bundle.capture)
      ||!identity(bundle.capture.capture_id))return false;

    if(investigation&&bundle.capture.capture_id!==investigation.capture.capture_id)
      return false;

    for(const key of ['events','packets','records'])
      if(bundle[key]!=null&&!Array.isArray(bundle[key]))return false;
  }

  if(result.incidents!=null){
    if(!Array.isArray(result.incidents)
      ||result.incidents.some(row=>!record(row)||!identity(row.incident_id)))
      return false;

    if(actual!=null&&!result.incidents.some(row=>row.incident_id===actual))
      return false;
  }

  return actual!==null ? investigation!=null : bundle!=null;
}

async function refreshView(id,incident=state.selectedIncident,serial=state.requestSerial){
  const epoch=state.authEpoch;
  const current=()=>state.authEpoch===epoch
    &&state.selected===id
    &&state.requestSerial===serial
    &&state.selectedIncident===incident;

  const result=await api(runPath(id,'',incident));

  if(!current())return false;

  if(!validViewIdentity(result,id,incident)){
    state.loading=false;
    message('Investigation response unavailable or inconsistent. Previous verified evidence was not replaced.');
    return false;
  }

  r3Clear();
  state.view=result;
  state.selectedIncident=result.selected_incident_id??result.investigation?.incident?.incident_id??null;
  state.loading=false;
  state.runs=state.runs.map(j=>j.run_id===id?result.job:j);
  render();
  return true;
}
async function poll(id,serial=state.requestSerial,incident=state.selectedIncident){
  if(state.selected!==id||state.requestSerial!==serial)return false;
  try{const job=await api(runPath(id,'status',null));if(state.selected!==id||state.requestSerial!==serial)return false;state.runs=state.runs.map(j=>j.run_id===id?job:j);renderOverview();renderSystem();
    if(job.status==='ready'){state.loading=true;render();if(await refreshView(id,incident,serial)){message(webEvidence()?auditLabel+' · Read-only':hasIncident()?'Evidence verified. Select an incident to follow its sources.':'Capture evidence verified. No rule-seeded incident was created; this is not a benign classification.','notice');return true;}}
    else if(job.status==='running'&&!historical(job))state.poll=setTimeout(()=>poll(id,serial,incident),800);
    else{state.loading=false;render();message(job.error??'Analysis did not complete. Preserved artifacts were not overwritten.');}
  }catch(e){if(state.selected!==id||state.requestSerial!==serial)return false;state.loading=false;state.view=null;render();message(e.message);}return false;
}
const dialogOrigin=new WeakMap();
function closeContext(){if($('inspector').open)$('inspector').close();if($('review-confirm').open)$('review-confirm').close();state.pendingReview=null;state.selectedAlert=null;}
async function select(id,incident=null){
  if(state.busy)return false;r3Clear();saveDraft();clearTimeout(state.poll);closeContext();state.selected=id;state.requestedRun=id;state.selectedIncident=incident;state.view=null;state.loading=true;const serial=++state.requestSerial;render();message('');message('','notice');return poll(id,serial,incident);
}
async function selectIncident(incident){
  if(state.busy||!state.view||!incidentList().some(row=>row.incident_id===incident))return false;if(incident===state.selectedIncident)return true;r3Clear();saveDraft();clearTimeout(state.poll);closeContext();const id=state.selected;state.selectedIncident=incident;state.view=null;state.loading=true;const serial=++state.requestSerial;render();message('');message('','notice');try{return await refreshView(id,incident,serial);}catch(e){if(state.selected===id&&state.requestSerial===serial){state.loading=false;render();message(e.message);}return false;}
}
async function start(){
  if(state.busy||!canWrite()||!chosenSource()?.available||state.runs.some(r=>!historical(r)&&r.status==='running'))return;
  const epoch=state.authEpoch;busy(true);message('');message('','notice');
  try{const job=await api('runs',{capture_id:$('capture').value,ai_mode:$('ai-mode').value});if(epoch!==state.authEpoch)return;state.runs.unshift(job);busy(false);await select(job.run_id);if(epoch===state.authEpoch)navigate('overview');}
  catch(e){if(epoch===state.authEpoch)message(e.message);}finally{if(epoch===state.authEpoch)busy(false);}
}
function submitReview(event){
  event.preventDefault();if(state.busy||!canWrite()||!hasIncident())return;saveDraft();
  const target=state.view.review_target;
  state.pendingReview={id:state.selected,incident:state.selectedIncident,body:{reviewer:state.user.username,decision:$('decision').value,rationale:$('rationale').value,expected_target_sha256:target.target_sha256,mapping_id:target.target.mapping_id,expected_latest_review_id:state.view.latest_review_id}};
  $('confirm-context').replaceChildren(el('div',{class:'confirmation-review'},tag(human($('decision').value),'amber'),el('p',{},$('reviewer').value),el('p',{},$('rationale').value),ref(target.target.mapping_id??target.target.analysis_id)));
  dialogOrigin.set($('review-confirm'),document.activeElement);$('review-confirm').showModal();
}
async function confirmReview(){
  if(state.busy||!canWrite()||!state.pendingReview)return;const epoch=state.authEpoch;const {id,incident,body}=state.pendingReview;if(id!==state.selected||incident!==state.selectedIncident){$('review-confirm').close();state.pendingReview=null;message('The selected incident changed. Review the current evidence before recording judgment.');return;}busy(true);message('');
  try{await api(runPath(id,'review',incident),body);if(epoch!==state.authEpoch)return;$('review-confirm').close();state.pendingReview=null;state.drafts.delete(draftKey(id,incident));await refreshView(id,incident);if(epoch!==state.authEpoch)return;message('Judgment recorded. Recommendations remain unexecuted proposals.','notice');}
  catch(e){if(epoch===state.authEpoch){$('review-confirm').close();message(e.message+' Your rationale is preserved. Refresh evidence before resubmitting.');}}finally{if(epoch===state.authEpoch)busy(false);}
}
async function refreshEvidence(){
  if(state.busy||!state.selected)return false;
  saveDraft();
  if(!state.view)return select(state.selected,state.selectedIncident);
  const id=state.selected,incident=state.selectedIncident,epoch=state.authEpoch;
  const serial=++state.requestSerial;
  clearTimeout(state.poll);
  state.poll=null;
  state.loading=true;
  message('');
  message('','notice');
  try{return await refreshView(id,incident,serial);}
  catch(e){
    if(epoch===state.authEpoch&&serial===state.requestSerial&&state.selected===id){
      message('Evidence refresh unavailable. Previous verified evidence was not replaced.');
    }
    return false;
  }finally{
    if(epoch===state.authEpoch&&serial===state.requestSerial){
      state.loading=false;
      busy(state.busy);
    }
  }
}
async function generateReport(){if(state.busy||!canWrite()||!hasIncident())return;const epoch=state.authEpoch,id=state.selected,incident=state.selectedIncident;busy(true);message('');try{await api(runPath(id,'report',incident),{});if(epoch!==state.authEpoch)return;const verified=await refreshView(id,incident);if(verified&&epoch===state.authEpoch)message('Current report verified. Evidence audit passed.','notice');}catch(e){if(epoch===state.authEpoch)message(e.message);}finally{if(epoch===state.authEpoch)busy(false);}}
function adoptUser(user){
  const allowed=permittedUser(user);
  if(!allowed||state.user&&(state.user.username!==user.username||state.user.role!==user.role)){state.token=null;resetAccount();}
  state.user=allowed?user:null;
}
function adoptBootstrap(result){
  adoptUser(result?.user);
  if(!state.user){invalidateAuth();throw new Error('Authenticated account unavailable.');}
  state.token=typeof result.token==='string'&&result.token.trim()?result.token:null;
  state.runs=Array.isArray(result.runs)?result.runs:[];state.captures=Array.isArray(result.captures)?result.captures:[];
  if(state.selected&&!state.runs.some(r=>r.run_id===state.selected)){state.drafts.clear();clearSelection();}
  updateCatalog();busy(state.busy);
}
async function reconnect(){const serial=++state.bootstrapSerial;try{const bootstrap=await api('bootstrap');if(serial!==state.bootstrapSerial)return;adoptBootstrap(bootstrap);if(state.selected&&state.runs.some(r=>r.run_id===state.selected))await refreshEvidence();else render();if(serial===state.bootstrapSerial)message('Local service connection checked.','notice');}catch(e){if(serial===state.bootstrapSerial&&e.name!=='StaleSessionError')message(e.message);}}
function updateCatalog(){const previous=$('capture').value;$('capture').replaceChildren(...state.captures.map(c=>el('option',{value:c.id,disabled:!c.available},c.name)));if(state.captures.some(c=>c.id===previous))$('capture').value=previous;}
async function boot(){
  const route=routeHash(),serial=++state.bootstrapSerial;state.page=route.page;state.requestedRun=route.run;render();
  try{const result=await api('bootstrap');if(serial!==state.bootstrapSerial)return;adoptBootstrap(result);render();const target=initialRun(state.runs,route.run);if(target)await select(target.run_id,target.run_id===route.run?route.incident:null);else if(route.run)message('The requested analysis is unavailable. No previous run has been substituted.');}catch(e){message('Cannot load the local workspace. '+e.message);}
}
// U03 fixture presentation — start
// Owner-approved synthetic examples only. Never call monitoring/diagnostics routes,
// insert sample runs into state.runs, or send fixture data to the report pipeline.
const U03_FIXTURES = {"interfaces":{"http_status":200,"body":{"schema_version":"interfaces-v1","unavailable_reason":null,"interfaces":[{"id":"if_local_1","label":"Authorized local interface"}]}},"interfaces_unavailable":{"http_status":200,"body":{"schema_version":"interfaces-v1","interfaces":[],"unavailable_reason":"containment_unverified"}},"start_request":{"method":"POST","path":"/api/monitoring/sessions","body":{"interface_id":"if_local_1","request_id":"synthetic_req_1"}},"stop_request":{"method":"POST","path":"/api/monitoring/sessions/11111111111111111111111111111111/stop","body":{}},"unavailable":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"unavailable","unavailable_reason":"containment_unverified","can_start":false,"session":null}},"idle":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":true,"session":null}},"starting":{"http_status":202,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"starting","state_reason":null,"can_stop":true,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":0,"current_window":{"index":1,"state":"starting","started_at":null,"packet_count":null},"completed_window_count":0,"recent_windows":[],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":null,"last_gap":null,"error":null}}},"running":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"running","state_reason":null,"can_stop":true,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":125,"current_window":{"index":2,"state":"capturing","started_at":"2026-12-27T12:02:00Z","packet_count":null},"completed_window_count":1,"recent_windows":[{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"ready","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":"33333333333333333333333333333333","last_gap":null,"error":null}}},"analysis_busy":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"running","state_reason":null,"can_stop":true,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":125,"current_window":{"index":2,"state":"capturing","started_at":"2026-12-27T12:02:00Z","packet_count":null},"completed_window_count":1,"recent_windows":[{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"running","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":null,"last_gap":null,"error":null}}},"paused_backlog":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"paused","state_reason":"backlog","can_stop":true,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":241,"current_window":null,"completed_window_count":2,"recent_windows":[{"index":2,"source_id":"33333333333333333333333333333333","capture_state":"complete","started_at":"2026-12-27T12:02:01Z","ended_at":"2026-12-27T12:04:01Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"queued","run_id":null},{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"running","run_id":"33333333333333333333333333333333"}],"queue_depth":1,"queue_capacity":1,"latest_completed_run_id":null,"last_gap":{"seconds":null,"reason":"backlog"},"error":null}}},"paused_storage":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"paused","state_reason":"storage_pressure","can_stop":true,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":125,"current_window":null,"completed_window_count":1,"recent_windows":[{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"ready","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":"33333333333333333333333333333333","last_gap":{"seconds":null,"reason":"storage_pressure"},"error":{"code":"storage_pressure","message":"Workspace storage admission is paused."}}}},"stopping":{"http_status":202,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"stopping","state_reason":"operator_stop","can_stop":false,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":125,"current_window":{"index":2,"state":"stopping","started_at":"2026-12-27T12:02:00Z","packet_count":null},"completed_window_count":1,"recent_windows":[{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"ready","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":"33333333333333333333333333333333","last_gap":null,"error":null}}},"stopped":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":true,"session":{"session_id":"11111111111111111111111111111111","state":"stopped","state_reason":"operator_stop","can_stop":false,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":125,"current_window":null,"completed_window_count":1,"recent_windows":[{"index":2,"source_id":null,"capture_state":"partial","started_at":"2026-12-27T12:02:00Z","ended_at":"2026-12-27T12:02:05Z","end_reason":"operator_stop","packet_count":null,"analysis_status":"not_submitted","run_id":null},{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"ready","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":"33333333333333333333333333333333","last_gap":null,"error":null}}},"failed":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"failed","state_reason":"permission_denied","can_stop":false,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":1,"current_window":null,"completed_window_count":0,"recent_windows":[],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":null,"last_gap":null,"error":{"code":"permission_denied","message":"Capture could not start on the selected interface."}}}},"interrupted_reconnect":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"interrupted","state_reason":"server_restart","can_stop":false,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":null,"current_window":null,"completed_window_count":1,"recent_windows":[{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"ready","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":"33333333333333333333333333333333","last_gap":{"seconds":null,"reason":"server_restart"},"error":{"code":"server_restart","message":"Reconcile interrupted work before starting again."}}}},"viewer_owned_status":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":{"session_id":"11111111111111111111111111111111","state":"running","state_reason":null,"can_stop":false,"interface_id":"if_local_1","window_seconds":120,"started_at":"2026-12-27T12:00:00Z","elapsed_seconds":125,"current_window":{"index":2,"state":"capturing","started_at":"2026-12-27T12:02:00Z","packet_count":null},"completed_window_count":1,"recent_windows":[{"index":1,"source_id":"22222222222222222222222222222222","capture_state":"complete","started_at":"2026-12-27T12:00:00Z","ended_at":"2026-12-27T12:02:00Z","end_reason":"duration_limit","packet_count":42,"analysis_status":"ready","run_id":"33333333333333333333333333333333"}],"queue_depth":0,"queue_capacity":1,"latest_completed_run_id":"33333333333333333333333333333333","last_gap":null,"error":null}}},"viewer_filtered_status":{"http_status":200,"body":{"schema_version":"monitoring-status-v1","capability":"available","unavailable_reason":null,"can_start":false,"session":null}},"viewer_start_forbidden":{"http_status":403,"body":{"error":"This account is read-only.","code":"forbidden"}},"viewer_stop_forbidden":{"http_status":403,"body":{"error":"This account is read-only.","code":"forbidden"}}};
const U03_DIAGNOSTICS = {"resets_complete":{"http_status":200,"body":{"schema_version":"diagnostics-v1","run_id":"33333333333333333333333333333333","capture_id":"capture:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"diagnostic","code":"TCP_RESET","status":"verified","reason":null,"coverage":{"total_records":4,"eligible_observations":4,"tcp_examined":3,"reset_count":1,"non_tcp_observations":1,"excluded_records":0,"exclusions_by_reason":{},"completeness":"complete"},"records":[{"packet_ordinal":2,"packet_ref":"capture:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#packet=2","timestamp_epoch_ns":"1767225600123456789","timestamp_resolution_ns":1}],"next_after_ordinal":null}},"zero_resets":{"http_status":200,"body":{"schema_version":"diagnostics-v1","run_id":"33333333333333333333333333333333","capture_id":"capture:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"diagnostic","code":"TCP_RESET","status":"verified","reason":null,"coverage":{"total_records":4,"eligible_observations":4,"tcp_examined":3,"reset_count":0,"non_tcp_observations":1,"excluded_records":0,"exclusions_by_reason":{},"completeness":"complete"},"records":[],"next_after_ordinal":null}},"partial_with_exclusions":{"http_status":200,"body":{"schema_version":"diagnostics-v1","run_id":"33333333333333333333333333333333","capture_id":"capture:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"diagnostic","code":"TCP_RESET","status":"verified","reason":null,"coverage":{"total_records":6,"eligible_observations":4,"tcp_examined":3,"reset_count":1,"non_tcp_observations":1,"excluded_records":2,"exclusions_by_reason":{"fragmented":2},"completeness":"partial"},"records":[{"packet_ordinal":2,"packet_ref":"capture:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#packet=2","timestamp_epoch_ns":"1767225600123456789","timestamp_resolution_ns":1}],"next_after_ordinal":null}},"empty_capture":{"http_status":200,"body":{"schema_version":"diagnostics-v1","run_id":"33333333333333333333333333333333","capture_id":"capture:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"diagnostic","code":"TCP_RESET","status":"verified","reason":null,"coverage":{"total_records":0,"eligible_observations":0,"tcp_examined":0,"reset_count":0,"non_tcp_observations":0,"excluded_records":0,"exclusions_by_reason":{},"completeness":"empty"},"records":[],"next_after_ordinal":null}},"unavailable":{"http_status":200,"body":{"schema_version":"diagnostics-v1","run_id":"33333333333333333333333333333333","capture_id":null,"kind":"diagnostic","code":"TCP_RESET","status":"unavailable","reason":"source_unsupported","coverage":null,"records":[],"next_after_ordinal":null}},"evidence_failure":{"http_status":409,"body":{"schema_version":"diagnostics-v1","run_id":"33333333333333333333333333333333","capture_id":null,"kind":"diagnostic","code":"TCP_RESET","status":"evidence_verification_failed","reason":"retained_evidence_invalid","coverage":null,"records":[],"next_after_ordinal":null}}};
const U03_SCENARIOS = {
  unavailable:'Unavailable', idle:'Idle', starting:'Starting', running:'Running',
  analysis_busy:'Running · analysis busy', paused_backlog:'Paused · backlog',
  paused_storage:'Paused · storage pressure', stopping:'Stopping', stopped:'Stopped',
  failed:'Failed · permission denied', interrupted_reconnect:'Interrupted · reconnect',
  viewer_owned_status:'Viewer · owned status', viewer_filtered_status:'Viewer · filtered status'
};
const U03_DIAGNOSTIC_LABELS = {resets_complete:'Complete · reset observed',zero_resets:'Complete · zero resets',partial_with_exclusions:'Partial coverage',empty_capture:'Empty capture',unavailable:'Unavailable',evidence_failure:'Evidence verification failed'};
const U03_REASONS = {
  containment_unverified:'Acquisition containment is unverified.',no_authorized_interface:'No authorized interface.',
  backlog:'Analysis backlog; capture is paused.',storage_pressure:'Storage pressure; capture is paused.',
  operator_stop:'Operator requested stop.',permission_denied:'Capture permission denied.',
  server_restart:'Service restarted; reconcile interrupted work.',duration_limit:'Window duration reached.',
  packet_limit:'Packet limit reached.',byte_limit:'Byte limit reached.',readiness_timeout:'Capture readiness timed out.',
  capture_failed:'Capture failed.',window_rollover:'Window rollover.',source_unsupported:'Source unsupported.',
  run_not_ready:'Run is not ready.',retained_evidence_invalid:'Retained evidence failed verification.'
};
const u03Reason = code => code == null ? 'Not recorded' : Object.hasOwn(U03_REASONS,code) ? U03_REASONS[code] : 'Reason unavailable';
const u03Count = value => Number.isSafeInteger(value) && value >= 0 ? String(value) : 'Unavailable';
const u03Duration = value => Number.isSafeInteger(value) && value >= 0 ? value + ' s' : 'Unavailable';
const u03RunId = value => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
const u03Fresh = () => ({scenario:'idle',interfaceId:'',selectedRun:null,diagnostic:'resets_complete',open:false});
let u03Preview = u03Fresh();
let u03Principal = null;
let u03RenderKey = null;
function u03Access(user, token, connected, busyNow) {
  const authenticated = Boolean(user && token);
  return {authenticated, writable:authenticated && connected && !busyNow && ['analyst','admin'].includes(user.role)};
}
function u03ScenarioKeys(user) {
  return user?.role === 'viewer' ? ['viewer_owned_status','viewer_filtered_status'] : Object.keys(U03_SCENARIOS);
}
function u03Status(preview, user) {
  const keys = u03ScenarioKeys(user);
  const key = keys.includes(preview.scenario) ? preview.scenario : keys[0];
  return U03_FIXTURES[key].body;
}
function u03Controls(preview, user, access) {
  const status = u03Status(preview,user);
  const viewerFixture = preview.scenario.startsWith('viewer_');
  const interfaces = access.writable && !viewerFixture && status.capability === 'available'
    ? U03_FIXTURES.interfaces.body.interfaces : [];
  const selected = interfaces.some(i=>i.id===preview.interfaceId);
  return {interfaces,canSelect:access.writable && status.can_start===true && interfaces.length>0,
    canStart:access.writable && !viewerFixture && status.capability==='available' && status.can_start===true && selected,
    canStop:access.writable && !viewerFixture && status.session?.can_stop===true};
}
function u03ChooseScenario(preview, scenario, user, access) {
  if (!access.authenticated || !u03ScenarioKeys(user).includes(scenario)) return preview;
  const next = {...preview,scenario};
  if (scenario==='viewer_filtered_status' || scenario==='unavailable') {
    next.interfaceId=''; next.selectedRun=null;
  }
  return next;
}
function u03Action(preview, action, user, access) {
  const controls = u03Controls(preview,user,access);
  if (action==='start' && controls.canStart) return {...preview,scenario:'starting'};
  if (action==='stop' && controls.canStop) return {...preview,scenario:'stopping'};
  if (action==='advance' && access.writable) {
    if (preview.scenario==='starting') return {...preview,scenario:'running'};
    if (preview.scenario==='stopping') return {...preview,scenario:'stopped'};
  }
  if (action==='open' && access.authenticated) {
    const id=u03Status(preview,user).session?.latest_completed_run_id;
    if (u03RunId(id)) return {...preview,selectedRun:id,diagnostic:'resets_complete'};
  }
  return preview;
}
function u03DiagnosticView(envelope, selectedRun) {
  const unavailable = (label,reason) => ({label,reason,coverage:null,records:[],next:null});
  if (!u03RunId(selectedRun) || envelope?.schema_version!=='diagnostics-v1' || envelope.run_id!==selectedRun ||
      envelope.kind!=='diagnostic' || envelope.code!=='TCP_RESET') return unavailable('Unavailable','No matching selected-run diagnostic.');
  if (envelope.status==='evidence_verification_failed') return unavailable('Evidence verification failed',u03Reason(envelope.reason));
  if (envelope.status!=='verified') return unavailable('Unavailable',u03Reason(envelope.reason));
  const c=envelope.coverage, fields=['total_records','eligible_observations','tcp_examined','reset_count','non_tcp_observations','excluded_records'];
  const validInt=v=>Number.isSafeInteger(v)&&v>=0;
  if (!c || !fields.every(k=>validInt(c[k])) || !c.exclusions_by_reason ||
      !Object.values(c.exclusions_by_reason).every(validInt) ||
      c.total_records!==c.eligible_observations+c.excluded_records ||
      c.eligible_observations!==c.tcp_examined+c.non_tcp_observations ||
      c.reset_count>c.tcp_examined ||
      Object.values(c.exclusions_by_reason).reduce((a,b)=>a+b,0)!==c.excluded_records ||
      c.completeness!==(c.total_records===0?'empty':c.excluded_records>0?'partial':'complete') ||
      !/^capture:sha256:[0-9a-f]{64}$/.test(envelope.capture_id??'') || !Array.isArray(envelope.records) ||
      envelope.records.length>c.reset_count ||
      (envelope.next_after_ordinal!==null && (!Number.isSafeInteger(envelope.next_after_ordinal)||envelope.next_after_ordinal<=0)))
    return unavailable('Evidence verification failed','Invalid diagnostic structure.');
  let last=0;
  for (const r of envelope.records) {
    if (!Number.isSafeInteger(r.packet_ordinal)||r.packet_ordinal<=last||r.packet_ordinal>c.total_records ||
        r.packet_ref!==envelope.capture_id+'#packet='+r.packet_ordinal||
        typeof r.timestamp_epoch_ns!=='string'||! /^\d+$/.test(r.timestamp_epoch_ns)||![1,1000].includes(r.timestamp_resolution_ns))
      return unavailable('Evidence verification failed','Invalid diagnostic evidence reference.');
    last=r.packet_ordinal;
  }
  if (envelope.next_after_ordinal!==null && envelope.next_after_ordinal!==last)
    return unavailable('Evidence verification failed','Invalid diagnostic continuation.');
  return {label:c.completeness==='empty'?'Empty capture':c.completeness==='partial'?'Partial coverage':'Complete coverage',
    reason:c.completeness==='empty'?'No retained records; coverage does not establish absence of resets.':
      c.tcp_examined===0?'No eligible TCP observations.':c.reset_count===0?'Zero resets observed in covered TCP evidence.':'Reset flags observed in covered TCP evidence.',
    coverage:c,records:envelope.records,next:envelope.next_after_ordinal};
}
function u03ActualDiagnostics() {
  // Rule candidates have their own panel on this page (networkPanel). Diagnostics are still not connected.
  return el('div',{class:'u03-findings'},
    panel('Network diagnostics',tag('Unavailable','neutral'),
      el('p',{class:'small muted'},'TCP_RESET, DNS_FAILURE and ICMP_UNREACHABLE are unavailable for actual runs. A missing result is not zero.')));
}
function u03Select(id, label, options, value, disabled, change) {
  const input=el('select',{id,disabled,onchange:e=>change(e.target.value)},options.map(([k,v])=>el('option',{value:k},v)));
  input.value=value;
  return el('div',{class:'u03-field'},el('label',{for:id},label),input);
}
function u03Metric(label, value, note) {
  return el('div',{class:'u03-metric'},el('span',{class:'small muted'},label),el('strong',{},value),el('span',{class:'scope-note'},note));
}
function u03RenderPreview() {
  const root=$('u03-preview-content'); if(!root)return;
  const access=u03Access(state.user,state.token,state.connected,state.busy);
  const before=document.activeElement?.id;
  if (!access.authenticated) {
    root.replaceChildren(el('p',{class:'small muted'},'Sign in to inspect synthetic examples.'));
    return;
  }
  const preview=u03Preview;
  const status=u03Status(preview,state.user), s=status.session;
  const controls=u03Controls(preview,state.user,access);
  const update=next=>{u03Preview=next;u03RenderPreview();};
  const act=action=>update(u03Action(u03Preview,action,state.user,u03Access(state.user,state.token,state.connected,state.busy)));
  const captureState=s?human(s.state):status.capability==='unavailable'?'Unavailable':'Idle / no visible session';
  const analyses=s?.recent_windows??[];
  const analysisState=analyses.some(w=>w.analysis_status==='running')?'Running':analyses.some(w=>w.analysis_status==='queued')?'Queued':
    analyses.length?human(analyses[0].analysis_status):'Unavailable';
  const diag = u03DiagnosticView(U03_DIAGNOSTICS[preview.diagnostic]?.body,preview.selectedRun);
  const diagChildren=preview.selectedRun?[
    el('p',{class:'scope-note'},'Selected synthetic run: ',el('code',{},preview.selectedRun)),
    u03Select('u03-diagnostic','Diagnostic fixture',Object.entries(U03_DIAGNOSTIC_LABELS),preview.diagnostic,false,
      value=>{if(Object.hasOwn(U03_DIAGNOSTIC_LABELS,value))update({...u03Preview,diagnostic:value});}),
    tag(diag.label,diag.coverage?'blue':'neutral'),el('p',{class:'small'},diag.reason),
    ...(diag.coverage?[el('dl',{class:'u03-kv'},
      ...[['Reset count',u03Count(diag.coverage.reset_count)],['Retained records',u03Count(diag.coverage.total_records)],
        ['Eligible observations',u03Count(diag.coverage.eligible_observations)],['TCP examined',u03Count(diag.coverage.tcp_examined)],
        ['Non-TCP observations',u03Count(diag.coverage.non_tcp_observations)],['Excluded records',u03Count(diag.coverage.excluded_records)]].flatMap(([k,v])=>[el('dt',{},k),el('dd',{},v)])),
      ...(Object.keys(diag.coverage.exclusions_by_reason).length?[el('p',{class:'small muted'},'Exclusions: '+Object.entries(diag.coverage.exclusions_by_reason).map(([k,v])=>human(k)+': '+v).join(', '))]:[]),
      ...(diag.records.length?[table(['Packet ordinal','Canonical synthetic reference','Epoch ns (exact)','Resolution'],diag.records.map(r=>[String(r.packet_ordinal),el('code',{class:'u03-ref'},r.packet_ref),el('code',{},r.timestamp_epoch_ns),r.timestamp_resolution_ns+' ns']))]:
        [el('p',{class:'small muted'},diag.coverage.completeness==='empty'?'No retained records.':'No reset records returned in this fixture.')]),
      ...(diag.next!==null?[el('p',{class:'small muted'},'More records exist; fixture page ends at ordinal '+diag.next+'.')]:[])]:[el('p',{class:'small muted'},'Count and evidence unavailable.')])
  ]:[el('p',{class:'small muted'},'Open a completed synthetic run explicitly to inspect run-bound diagnostic evidence.')];
  root.replaceChildren(
    el('p',{class:'u03-warning',role:'status'},!state.connected?'Connection unavailable. Fixture controls disabled; displayed examples are not live data.':'Synthetic snapshots only. Start, Stop and Advance change the example locally. No packets are collected.'),
    u03Select('u03-scenario','Monitoring scenario',u03ScenarioKeys(state.user).map(k=>[k,U03_SCENARIOS[k]]),preview.scenario,false,
      value=>update(u03ChooseScenario(u03Preview,value,state.user,access))),
    el('div',{class:'u03-grid'},
      u03Metric('Capture state',captureState,s?.state_reason?u03Reason(s.state_reason):status.unavailable_reason?u03Reason(status.unavailable_reason):'Synthetic status'),
      u03Metric('Analysis state',analysisState,'Recent window analysis, independent of capture'),
      u03Metric('Queue status',s?u03Count(s.queue_depth)+' / '+u03Count(s.queue_capacity):'Unavailable','Queued window capacity'),
      u03Metric('Elapsed',u03Duration(s?.elapsed_seconds),'Snapshot value; not a live timer'),
      u03Metric('Completed windows',u03Count(s?.completed_window_count),'Validated captures, not completed analyses'),
      u03Metric('Current window packets',u03Count(s?.current_window?.packet_count),'Unknown is not zero')),
    el('div',{class:'u03-controls'},
      u03Select('u03-interface','Example interface',[['','Select an example interface'],...controls.interfaces.map(i=>[i.id,i.label])],
        controls.interfaces.some(i=>i.id===preview.interfaceId)?preview.interfaceId:'',!controls.canSelect,
        value=>{if(value===''||controls.interfaces.some(i=>i.id===value))update({...u03Preview,interfaceId:value});}),
      el('div',{class:'button-row'},
        el('button',{id:'u03-start',class:'primary',type:'button',disabled:!controls.canStart,onclick:()=>act('start')},'Simulate Start'),
        el('button',{id:'u03-stop',class:'secondary',type:'button',disabled:!controls.canStop,onclick:()=>act('stop')},'Simulate Stop'),
        el('button',{id:'u03-advance',class:'secondary',type:'button',disabled:!access.writable||!['starting','stopping'].includes(preview.scenario),onclick:()=>act('advance')},'Advance fixture'))),
    el('p',{class:'small muted'},!access.writable?'Read-only or connection unavailable; mutation controls are disabled.':preview.scenario.startsWith('viewer_')?'Viewer fixture: both mutation controls disabled.':'Controls respect the example capability and can_start / can_stop flags.'),
    el('dl',{class:'u03-kv'},...[
      ['Window duration',s?u03Duration(s.window_seconds):'Unavailable'],['Current window',s?.current_window?String(s.current_window.index)+' · '+human(s.current_window.state):'Unavailable'],
      ['Capture gap',s?.last_gap?u03Duration(s.last_gap.seconds)+' · '+u03Reason(s.last_gap.reason):'Not recorded'],
      ['Runtime error',s?.error?u03Reason(s.error.code):'No error recorded in fixture'],
      ['Latest ready run',s?.latest_completed_run_id??'Unavailable'],
      ['Actual investigation',state.selected?'Current selection preserved':'No actual run selected']
    ].flatMap(([k,v])=>[el('dt',{},k),el('dd',{},v)])),
    el('h3',{},'Recent synthetic windows'),
    analyses.length?table(['Window','Capture','Packets','Analysis','End reason'],analyses.map(w=>[String(w.index),human(w.capture_state),u03Count(w.packet_count),human(w.analysis_status),u03Reason(w.end_reason)])):el('p',{class:'small muted'},'No visible finished window attempts.'),
    el('button',{id:'u03-open',class:'secondary',type:'button',disabled:!u03RunId(s?.latest_completed_run_id),onclick:()=>act('open')},'Open latest synthetic run'),
    el('div',{class:'u03-findings'},
      panel('Rule alerts',tag('Separate category'),el('p',{class:'small muted'},'This monitoring fixture has no rule-alert payload. Actual rule alerts remain in Alerts.')),
      panel('Experimental candidates',tag('Unavailable'),el('p',{class:'small muted'},'No candidate payload; no confirmed attack or count is inferred.'))),
    panel('Synthetic diagnostics',el('h3',{},'TCP_RESET'),...diagChildren,
      el('p',{class:'small muted'},'DNS_FAILURE — Unavailable · ICMP_UNREACHABLE — Unavailable. These are not zero-count results.'),
      el('details',{},el('summary',{},'Explain TCP reset · built-in definition'),el('p',{class:'small'},'A TCP reset flag indicates a connection reset observation. It does not establish a cause, malicious activity or an incident. External AI is unavailable; this definition uses no model or network request.'))),
    el('p',{class:'small muted'},'Synthetic diagnostics never enter actual investigations, evidence references or report exports. Reconnect checks the existing service without starting monitoring or changing the selected investigation.'))
  ;
  if(before?.startsWith('u03-')) {
    const target=$(before);
    if(target && !target.disabled)target.focus({preventScroll:true});
    else $('u03-scenario')?.focus({preventScroll:true});
  }
}
const compatibilityMonitoring = (()=>{
// PeelSight monitoring API integration.
// Provisional U03 contract. Injected transport; authenticated production transport supplied by dashboard.

const ENDPOINTS = Object.freeze({
    interfaces: "/api/monitoring/interfaces",
    sessions: "/api/monitoring/sessions",
    status: "/api/monitoring/status",
    stop: sessionId =>
        `/api/monitoring/sessions/${encodeURIComponent(sessionId)}/stop`
});

function normalizeCount(value) {
    return Number.isSafeInteger(value) && value >= 0
        ? value
        : null;
}

function displayCount(value) {
    return normalizeCount(value) ?? "Unavailable";
}

function parseInterfaces(body) {
    if (
        body?.schema_version !== "interfaces-v1" ||
        !Array.isArray(body.interfaces)
    ) {
        throw new Error("Invalid interface response.");
    }

    return {
        interfaces: body.interfaces.filter(item =>
            typeof item?.id === "string" &&
            item.id.length > 0 &&
            typeof item.label === "string"
        ),
        unavailableReason: body.unavailable_reason ?? null
    };
}

function parseStatus(body) {
    if (body?.schema_version !== "monitoring-status-v1") {
        throw new Error("Unsupported monitoring response.");
    }

    const session = body.session ?? null;
    const windows = Array.isArray(session?.recent_windows)
        ? session.recent_windows
        : [];

    const latest = windows.reduce((selected, item) =>
        !selected || item.index > selected.index
            ? item
            : selected, null);

    const available = body.capability === "available";

    // The service offers Start only while no session is active and Stop only on an active
    // session, never both. A status that offers both is not trusted: both controls stay off.
    const contradictory =
        available &&
        body.can_start === true &&
        session?.can_stop === true;

    const trusted = available && !contradictory;

    return {
        capability: body.capability ?? "unavailable",

        canStart:
            trusted &&
            body.can_start === true,

        canStop:
            trusted &&
            session?.can_stop === true &&
            typeof session?.session_id === "string" &&
            session.session_id.length > 0,

        sessionId: session?.session_id ?? null,
        interfaceId: session?.interface_id ?? null,
        latestCompletedRunId: typeof session?.latest_completed_run_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(session.latest_completed_run_id) ? session.latest_completed_run_id : null,

        captureState:
            session?.state ??
            (body.capability === "available"
                ? "idle"
                : "unavailable"),

        analysisState:
            windows.some(w => w.analysis_status === "running")
                ? "running"
                : windows.some(w => w.analysis_status === "queued")
                    ? "queued"
                    : latest?.analysis_status ?? "unavailable",

        currentWindow: session?.current_window ?? null,
        latestWindow: latest,

        completedWindows:
            normalizeCount(session?.completed_window_count),

        elapsedSeconds:
            normalizeCount(session?.elapsed_seconds),

        queueDepth:
            normalizeCount(session?.queue_depth),

        queueCapacity:
            normalizeCount(session?.queue_capacity),

        collectionGap: session?.last_gap ?? null,

        unavailableReason:
            contradictory
                ? "Monitoring status is inconsistent: Start and Stop were offered together. Both controls are off."
                : body.unavailable_reason ?? null,

        stateReason: session?.state_reason ?? null,

        error: session?.error ?? null
    };
}
function createMonitoringClient(transport, { getAuth } = {}) {
    if (typeof transport !== "function") {
        throw new Error("An injected transport is required.");
    }

    async function request(path, method = "GET", body) {
        const auth = getAuth?.();
        if (getAuth && method !== "GET" && (typeof auth?.token!=="string" || !auth.token.trim() || !["analyst","admin"].includes(auth.role))) {
            throw Object.assign(new Error("Authorized session required."), {status:403});
        }
        const headers = method === "GET" ? {} : {
            "Content-Type":"application/json",
            ...(auth?.token ? {"X-PeelSight-Token":auth.token} : {})
        };
        const response = await transport({path, method, body, headers});

        if (!response || !Number.isInteger(response.status)) {
            throw new Error("Invalid mock API response.");
        }

        if (response.status < 200 || response.status >= 300) {
            const error = new Error(
                typeof response.body?.error === "string" ? response.body.error : response.body?.error?.message || response.body?.message || "Monitoring request failed."
            );

            error.status = response.status;
            error.details = response.body;
            error.retryAfter = response.headers?.get?.("Retry-After") ?? response.headers?.["retry-after"] ?? response.headers?.["Retry-After"] ?? null;
            throw error;
        }

        return response.body;
    }

    return Object.freeze({
        async getInterfaces() {
            return parseInterfaces(
                await request(ENDPOINTS.interfaces)
            );
        },

        async getStatus() {
            return parseStatus(
                await request(ENDPOINTS.status)
            );
        },

        async start(interfaceId, requestId) {
            if (
                typeof interfaceId !== "string" ||
                !interfaceId.trim() ||
                typeof requestId !== "string" ||
                !requestId.trim()
            ) {
                throw new Error(
                    "Interface ID and request ID are required."
                );
            }

            return parseStatus(
                await request(ENDPOINTS.sessions, "POST", {
                    interface_id: interfaceId,
                    request_id: requestId
                })
            );
        },

        async stop(sessionId) {
            if (
                typeof sessionId !== "string" ||
                !sessionId.trim()
            ) {
                throw new Error("Session ID is required.");
            }

            return parseStatus(
                await request(
                    ENDPOINTS.stop(sessionId),
                    "POST",
                    {}
                )
            );
        }
    });
}
function createMonitoringController({
    client,
    onChange = () => {},
    makeRequestId = () => crypto.randomUUID(),
    pollMs = 2000
}) {
    let generation = 0;
    let timer = null;
    let pendingStart = null;
    let pendingStopSessionId = null;
    let catalogRetry = true;
    let retryDelay = null;

    let state = {
        interfaces: [],
        selectedInterface: "",
        status: null,
        busy: false,
        stale: true,
        error: null,
        active: false
    };

    function snapshot() {
        return structuredClone(state);
    }

    function update(values) {
        state = { ...state, ...values };
        onChange(snapshot());
    }

    function schedule() {
        clearTimeout(timer);

        if (state.active) {
            timer = setTimeout(refresh, retryDelay ?? pollMs);
            retryDelay = null;
        }
    }

    async function execute(operation) {
        if (!state.active || state.busy) return false;

        clearTimeout(timer);
        const current = generation;

        update({ busy: true, error: null });

        try {
            const result = await operation(current);

            if (current !== generation) return false;

            update({ ...result, stale: false, pendingStart: Boolean(pendingStart) });
            return true;

        } catch (error) {
            if (current === generation) {
                const denied = [401, 403].includes(error.status);
                const hint = error.retryAfter;
                if (hint != null) {
                    const n = /^\d+$/.test(String(hint)) ? Number(hint)*1000 : Date.parse(hint)-Date.now();
                    if (Number.isFinite(n)) retryDelay = Math.min(2147483647, Math.max(pollMs,n));
                }

                update({
                    error: denied
                        ? "Authentication or permission required."
                        : "Monitoring request failed. Refresh or retry.",
                    stale: true,
                    pendingStart: Boolean(pendingStart),
                    ...(denied ? {
                        status: null,
                        interfaces: [],
                        selectedInterface: "",
                        active: false
                    } : {})
                });

                if (denied) {pendingStart = null;pendingStopSessionId=null;}
            }

            return false;

        } finally {
            if (current === generation) {
                update({ busy: false });
                schedule();
            }
        }
    }

    function refresh() {
        return execute(async current => {
            let catalog = null;
            if (catalogRetry || !state.interfaces.length || state.unavailableReason) {
                catalog = await client.getInterfaces();
                if(current === generation) catalogRetry = false;
            }
            const status = await client.getStatus();
            if(current===generation && pendingStopSessionId && status.canStart && !status.canStop &&
                (status.sessionId===pendingStopSessionId || status.sessionId===null)) {
                pendingStart=null;pendingStopSessionId=null;
            }
            if (current === generation && pendingStart && status.sessionId &&
                status.sessionId !== pendingStart.previousSessionId &&
                status.interfaceId === pendingStart.interfaceId && !status.canStart) {
                pendingStart = null;
            }
            const interfaces = catalog?.interfaces ?? state.interfaces;
            return {status, ...(catalog ? {interfaces, unavailableReason:catalog.unavailableReason,
                selectedInterface:interfaces.some(i=>i.id===state.selectedInterface)?state.selectedInterface:""} : {})};
        });
    }

    function connect() {
        if (state.active) return refresh();
        generation++;
        catalogRetry = true;
        update({ active: true, stale: true });
        return refresh();
    }

    function selectInterface(id) {
        if (
            state.stale ||
            pendingStart ||
            !state.status?.canStart ||
            !state.interfaces.some(item => item.id === id)
        ) return false;

        update({ selectedInterface: id });
        return true;
    }

    function start() {
        if (
            !state.active ||
            state.busy ||
            state.stale ||
            !state.status?.canStart ||
            !state.interfaces.some(
                item => item.id === state.selectedInterface
            )
        ) return Promise.resolve(false);

        if (!pendingStart) {
            pendingStart = {
                interfaceId: state.selectedInterface,
                requestId: makeRequestId(),
                previousSessionId: state.status.sessionId
            };
        }

        const request = pendingStart;

        return execute(async current => {
            const status = await client.start(
                request.interfaceId,
                request.requestId
            );

            if (current === generation) {
                pendingStart = null;
            }

            return { status };
        });
    }

    function stop() {
        if (
            !state.active ||
            state.busy ||
            state.stale ||
            !state.status?.canStop ||
            !state.status.sessionId
        ) return Promise.resolve(false);

        const sessionId = state.status.sessionId;
        pendingStopSessionId=sessionId;

        return execute(async current => {
            const status = await client.stop(sessionId);
            // A successful Stop with authoritative restart capability retires any unresolved Start.
            if(current===generation && (status.sessionId===sessionId||status.sessionId===null) && status.canStart && !status.canStop){pendingStart=null;pendingStopSessionId=null;}
            return {status};
        });
    }

    function disconnect() {
        generation++;
        clearTimeout(timer);
        pendingStart = null;
        pendingStopSessionId=null;
        catalogRetry = true;
        retryDelay = null;

        update({
            active: false,
            pendingStart:false,
            busy: false,
            stale: true,
            interfaces: [],
            selectedInterface: "",
            status: null,
            error: null
        });
    }

    return Object.freeze({
        connect,
        refresh,
        selectInterface,
        start,
        stop,
        disconnect,
        snapshot
    });
}
function mountMonitoringUI(root,{transport,getAuth,canMutate=()=>true,navigate=()=>{},synthetic=!transport}={}) {
    if(synthetic||typeof transport!=="function")throw new Error("Authenticated transport required.");
    const mock = null;
    const client = createMonitoringClient(transport,{getAuth});

    root.innerHTML = `
        <section aria-label="Monitoring API preview">
            <h2>Monitoring</h2>
            <p>${synthetic ? "Mock mode — synthetic data only. No live capture or backend requests." : "Status from the local service. Capture requires explicit authorization and Start."}</p>

            <label for="monitoring-interface">
                Network interface
            </label>

            <select id="monitoring-interface" disabled>
                <option value="">Select interface</option>
            </select>

            <button id="monitoring-start" disabled>
                Start monitoring
            </button>

            <button id="monitoring-stop" disabled>
                Stop monitoring
            </button>

            <button id="monitoring-refresh">
                Refresh / Retry
            </button>

            <button id="monitoring-failure" ${synthetic?"":"hidden disabled"}>
                Simulate failure
            </button>

            <p id="monitoring-message"
               role="status" tabindex="-1"
               aria-live="polite">
                Loading monitoring status...
            </p>

            <dl>
                <dt>Capture state</dt>
                <dd id="monitoring-capture">Unavailable</dd>

                <dt>Analysis state</dt>
                <dd id="monitoring-analysis">Unavailable</dd>

                <dt>Current or latest window</dt>
                <dd id="monitoring-window">Unavailable</dd>

                <dt>Packet count</dt>
                <dd id="monitoring-packets">Unavailable</dd>

                <dt>Completed windows</dt>
                <dd id="monitoring-completed">Unavailable</dd>

                <dt>Elapsed seconds</dt>
                <dd id="monitoring-elapsed">Unavailable</dd>

                <dt>Analysis queue</dt>
                <dd id="monitoring-queue">Unavailable</dd>

                <dt>Collection gap</dt>
                <dd id="monitoring-gap">Unavailable</dd>
            </dl>
            <p id="monitoring-reason" class="small muted"></p>
            <button id="monitoring-open" type="button" disabled>Open completed investigation</button>
        </section>
    `;

    const get = id =>
        root.querySelector(`#monitoring-${id}`);

    function render(state) {
        const status = state.status;
        const blocked = state.busy || state.stale || !canMutate();
        const select = get("interface");

       const catalogKey = JSON.stringify(state.interfaces);

if (select.dataset.catalogKey !== catalogKey) {
    select.replaceChildren(
        new Option("Select interface", "")
    );

    for (const item of state.interfaces) {
        select.add(new Option(item.label, item.id));
    }

    select.dataset.catalogKey = catalogKey;
}

        select.value = state.selectedInterface;

        select.disabled =
    blocked || state.pendingStart || !status?.canStart;

        get("start").disabled =
            blocked ||
            !status?.canStart ||
            !state.selectedInterface;

        get("stop").disabled =
            blocked || !status?.canStop;

        get("refresh").disabled = state.busy;
        get("failure").disabled = !synthetic || state.busy;

        get("message").textContent =
            state.error ||
            (state.busy
                ? "Updating monitoring status..."
                : state.stale
                    ? "Monitoring status unavailable."
                    : synthetic ? "Synthetic monitoring status updated." : "Monitoring status updated.");

        const visible = state.stale ? null : status;
        get("reason").textContent = [state.unavailableReason,visible?.unavailableReason,visible?.stateReason,visible?.error?.message].filter(v=>typeof v==="string"&&v).join(" · ");
        get("open").disabled = state.stale || state.busy || !visible?.latestCompletedRunId;

        const window =
            visible?.currentWindow ??
            visible?.latestWindow;

        get("capture").textContent =
            visible?.captureState ?? "Unavailable";

        get("analysis").textContent =
            visible?.analysisState ?? "Unavailable";

        get("window").textContent =
            window?.index ?? "Unavailable";

        get("packets").textContent =
            displayCount(window?.packet_count);

        get("completed").textContent =
            displayCount(visible?.completedWindows);

        get("elapsed").textContent =
            displayCount(visible?.elapsedSeconds);

        get("queue").textContent =
            `${displayCount(visible?.queueDepth)} / ` +
            `${displayCount(visible?.queueCapacity)}`;

        get("gap").textContent =
            visible?.collectionGap
                ? `${visible.collectionGap.reason ?? "Unknown"} — ` +
                  `${displayCount(visible.collectionGap.seconds)} seconds`
                : visible
                    ? "No gap reported"
                    : "Unavailable";
    }

    const controller = createMonitoringController({
        client,
        onChange: render,
pollMs: 2000
    });

    get("interface").addEventListener("change", event => {
        controller.selectInterface(event.target.value);
    });

    get("start").addEventListener("click", () => {
        if(canMutate()){controller.start();if(get("start").disabled&&typeof document!=="undefined"&&document.activeElement===get("start"))get("message").focus();}
    });

    get("stop").addEventListener("click", () => {
        if(canMutate()){controller.stop();if(get("stop").disabled&&typeof document!=="undefined"&&document.activeElement===get("stop"))get("message").focus();}
    });

    get("refresh").addEventListener("click", () => {
        if (controller.snapshot().active) {
            controller.refresh();
        } else {
            controller.connect();
        }
    });

    get("failure").addEventListener("click", () => {
        if(mock){mock.simulateFailure();controller.refresh();}
    });

    get("open").addEventListener("click",()=>{
        const s=controller.snapshot();
        if(!s.stale&&!s.busy&&s.status?.latestCompletedRunId)navigate(s.status.latestCompletedRunId);
    });
    controller.connect();
    const cleanup=()=>controller.disconnect();
    cleanup.render=()=>render(controller.snapshot());
    return cleanup;
}
return {mountMonitoringUI};
})();
// Compatibility R1: existing served app.js only. No mock transport in production panels.
function compatibilityAuth(){return {token:state.token,role:state.user?.role};}
function compatibilityWriteAllowed(){return canWrite()&&!state.busy;}
function compatibilityTransport(req){
  const method=req.method??'GET';
  const body=method==='GET'?undefined:req.headers?.['Content-Type']==='application/octet-stream'?req.body:JSON.stringify(req.body??{});
  return authenticatedRequest(req.path,{method,body,headers:req.headers,signal:req.signal});
}
async function openCompatibleRun(id){
  if(!permittedUser()||state.busy||typeof id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(id))return;
  const epoch=state.authEpoch;
  if(!state.runs.some(r=>r.run_id===id))await reconnect();
  if(epoch!==state.authEpoch||!state.runs.some(r=>r.run_id===id)){if(epoch===state.authEpoch)message('Completed investigation is not accessible in the current catalog.');return;}
  if(await select(id)&&epoch===state.authEpoch)navigate('summary');
}
function syncMonitoringCompatibility(){
  const panel=$('monitoring-api-panel'),root=$('monitoring-api-root');
  if(!panel||!root)return;
  const allowed=permittedUser()&&['analyst','admin'].includes(state.user.role)&&Boolean(state.token);
  const key=allowed?JSON.stringify([state.authEpoch,state.user.username,state.user.role]):null;
  const previous=syncMonitoringCompatibility.current;
  if(previous?.key===key){previous.cleanup?.render?.();return;}
  syncMonitoringCompatibility.current=null;previous?.cleanup?.();root.replaceChildren();panel.hidden=!allowed;
  if(!allowed)return;
  const entry={key,cleanup:null};syncMonitoringCompatibility.current=entry;
  try{entry.cleanup=compatibilityMonitoring.mountMonitoringUI(root,{transport:compatibilityTransport,getAuth:compatibilityAuth,canMutate:compatibilityWriteAllowed,navigate:openCompatibleRun,synthetic:false});}
  catch(e){root.textContent='Monitoring unavailable.';}
}
const compatibilityUpload = (()=>{
// Injected transport. The dashboard supplies the same-origin authenticated adapter.
// Legacy receipt/replay semantics are available only in explicitly selected fixtures.
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_PACKETS = 100000;
const validId = value => typeof value === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(value);
const validCaptureId=value=>typeof value==="string"&&/^[a-zA-Z0-9_:-]{1,128}$/.test(value);
function validateFile(file) {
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
function mapUpload(response,{fixtureMode=false}={}) {
  const b=unpack(response);
  const captureId=fixtureMode?b?.capture_id??b?.source_id:b?.capture_id;
  if (!(fixtureMode ? validCaptureId(captureId) :
      typeof captureId==='string' && /^upload:[0-9a-f]{32}$/.test(captureId))) throw new Error('Upload response has no valid source ID.');
  if (b.packet_count!==null && b.packet_count!==undefined &&
      (!Number.isSafeInteger(b.packet_count)||b.packet_count<0||b.packet_count>MAX_PACKETS))
    throw new Error('Packet count outside the accepted limit.');
  if (!fixtureMode && (!Number.isSafeInteger(b.bytes)||b.bytes<1||b.bytes>MAX_BYTES||
      !Number.isSafeInteger(b.packet_count)||b.packet_count<1||typeof b.sha256!=='string'||!/^([a-f0-9]{64})$/i.test(b.sha256)))
    throw new Error('Invalid upload receipt.');
  return {captureId,sourceId:captureId,packetCount:b.packet_count??null,bytes:b.bytes??null,sha256:b.sha256??null};
}
function mapRun(response, sourceId) {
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
function createPcapApi(transport,{fixtureMode=false,getAuth,pollMs=800,maxPolls=300,sleep=delayPoll}={}) {
  if(typeof transport!=='function')throw new TypeError('An injected transport is required.');
  function headers(type){
    const auth=getAuth?.();
    if(getAuth&&(typeof auth?.token!=='string'||!auth.token.trim()||!['analyst','admin'].includes(auth.role)))
      throw Object.assign(new Error('Authorized session required.'),{status:403});
    return {'Content-Type':type,...(auth?.token?{'X-PeelSight-Token':auth.token}:{})};
  }
  function ensureNotAborted(signal){
    if(signal?.aborted)
      throw Object.assign(new Error('Interrupted'),{name:'AbortError'});
  }
  async function pollRun({runId,sourceId,signal,progress,onRunId=()=>{}}){
    ensureNotAborted(signal);
    if(typeof runId!=='string'||!/^[0-9a-f]{32}$/.test(runId))
      throw new Error('Invalid analysis run ID.');
    if(typeof sourceId!=='string'||!/^upload:[0-9a-f]{32}$/.test(sourceId))
      throw new Error('Invalid analysis source ID.');
    onRunId(runId);
    for(let i=0;i<maxPolls;i++){
      ensureNotAborted(signal);
      let response,job;
      try{
        response=await transport({operation:'status',path:'/api/runs/'+encodeURIComponent(runId)+'/status',method:'GET',signal});
        ensureNotAborted(signal);
        job=unpack(response);
      }catch(e){
        if([429,503].includes(e.status)){await sleep(retryDelay(e.retryAfter,pollMs),signal);continue;}
        throw Object.assign(e,{runId});
      }
      if(job?.run_id!==runId || job?.capture!==sourceId)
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
      ensureNotAborted(signal);
      if(!(fixtureMode ? validCaptureId(sourceId) :
        typeof sourceId==='string' && /^upload:[0-9a-f]{32}$/.test(sourceId)))
        throw new Error('Invalid source ID.');
      const response=await transport({operation:'run',path:'/api/runs',method:'POST',headers:headers('application/json'),body:{capture_id:sourceId,ai_mode:'unavailable'},sourceId,requestId,signal,progress});
      ensureNotAborted(signal);
      if(fixtureMode)return mapRun(response,sourceId);
      const job=unpack(response);
      if(typeof job?.run_id!=='string'||!/^[0-9a-f]{32}$/.test(job.run_id)
        ||job.capture!==sourceId)
        throw new Error('No valid matching run ID returned.');
      return pollRun({runId:job.run_id,sourceId,signal,progress,onRunId});
    },
    pollRun
  };
}

const blank = allowed => ({allowed, file:null, phase:'idle', uploadProgress:0, analysisProgress:0,
  sourceId:null, captureId:null, receipt:null, runId:null, packetCount:null, retryAllowed:false, message:allowed?'Select a PCAP file.':'Upload access unavailable.'});
const busy = s => ['uploading','analyzing'].includes(s.phase);
const permitted = c => Boolean(c?.authenticated && typeof c.principal==='string' && c.principal && ['analyst','admin'].includes(c.role));
function createPcapController({api, onChange=()=>{}, navigate=()=>{}, canOperate=()=>true, makeId=()=>globalThis.crypto.randomUUID()}){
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

function mountPcapPanel(root,{transport,navigate=()=>{},fixtureMode=false,getAuth,canOperate=()=>true}){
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

return {mountPcapPanel};
})();
function syncUploadCompatibility(){
  const panel=$('pcap-api-panel'),root=$('pcap-api-root');
  if(!panel||!root)return;
  const allowed=permittedUser()&&['analyst','admin'].includes(state.user.role)&&Boolean(state.token);
  const key=allowed?JSON.stringify([state.authEpoch,state.user.username,state.user.role]):null;
  const previous=syncUploadCompatibility.current;
  if(previous?.key===key){previous.controller?.render?.();return;}
  syncUploadCompatibility.current=null;previous?.controller?.setContext(null);root.replaceChildren();panel.hidden=!allowed;
  if(!allowed)return;
  const entry={key,controller:null};syncUploadCompatibility.current=entry;
  try{entry.controller=compatibilityUpload.mountPcapPanel(root,{transport:compatibilityTransport,getAuth:compatibilityAuth,canOperate:compatibilityWriteAllowed,navigate:openCompatibleRun,fixtureMode:false});
    entry.controller.setContext({authenticated:true,principal:state.user.username,role:state.user.role});
  }catch(e){root.textContent='PCAP upload unavailable.';}
}
function u03Sync() {
  syncMonitoringCompatibility();
  syncUploadCompatibility();
  if (!$('u03-preview-content')) return;
  const principal=state.user&&state.token?JSON.stringify([state.user.username,state.user.role]):null;
  if(principal!==u03Principal) {
    u03Principal=principal;
    u03Preview=u03Fresh();
    if(state.user?.role==='viewer')u03Preview.scenario='viewer_owned_status';
    $('u03-preview').open=false;
    u03RenderKey=null;
  }
  const key=JSON.stringify([principal,state.connected,state.busy,state.selected]);
  if(key!==u03RenderKey){u03RenderKey=key;u03RenderPreview();}
}
// U03 fixture presentation — end


// R3 verified R2 modules (dependency-free assembly)
const r3Components=(()=>{
// Presentation-only validation of bounded v2 and isolated local view models.
const SCHEMA = 'network-analytics-bounded-v2';
const UNAVAILABLE = 'Unavailable';
const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
const obj=x=>x && typeof x==='object' && !Array.isArray(x) ? x : {};
const str=x=>typeof x==='string' && x.length<=8192 ? x : UNAVAILABLE;
function integer(x) {
  if(typeof x==='number' && Number.isSafeInteger(x) && x>=0) return BigInt(x);
  if(typeof x==='string' && /^(0|[1-9][0-9]{0,38})$/.test(x)) return BigInt(x);
  return null;
}
const count=x=>{const n=integer(x);return n===null?UNAVAILABLE:n.toLocaleString('en-US')};
function nanos(x){return typeof x==='string' && /^-?(0|[1-9][0-9]{0,28})$/.test(x)?x:UNAVAILABLE}
const resolution=x=>x===1?'1 ns':x===1000?'1,000 ns':UNAVAILABLE;
function ordinal(x){const n=integer(x);return n!==null&&n>0n&&n<=999999999999999n?n:null}
function requireList(x,cap,label){if(!Array.isArray(x)||x.length>cap)throw new Error('Invalid or over-limit '+label);return x}
const optionalList=(x,cap,label)=>x==null?null:requireList(x,cap,label);
function evidenceRows(rows,captureId,after=0) {
  const start=integer(after);
  if(start===null)throw new Error('Invalid cursor');
  const seen=new Set();
  return requireList(rows,500,'evidence page').map(raw=>{
    const r=obj(raw),n=ordinal(r.ordinal);
    if(n===null||n<=start||seen.has(n.toString())||typeof captureId!=='string'||r.ref!==captureId+'#packet='+n||nanos(r.timestamp_ns)===UNAVAILABLE||resolution(r.resolution_ns)===UNAVAILABLE||BigInt(r.timestamp_ns)%BigInt(r.resolution_ns)!==0n)throw new Error('Invalid evidence identity, ordinal or timestamp');
    seen.add(n.toString());return {...r,ordinal:n.toString()};
  }).sort((a,b)=>BigInt(a.ordinal)<BigInt(b.ordinal)?-1:1);
}
function diagnostic(raw){
  const r=obj(raw),coverage=['complete','partial','empty','unavailable','insufficient_evidence','inconclusive'].includes(r.coverage)?r.coverage:'unavailable';
  const n=integer(r.count),examined=integer(r.examined),excluded=integer(r.excluded);
  let valid=['complete','partial','empty'].includes(coverage)&&n!==null&&examined!==null&&excluded!==null&&n<=examined;
  if(coverage==='empty'&&(n!==0n||examined!==0n||excluded!==0n))valid=false;
  if(coverage==='complete'&&excluded!==0n)valid=false;
  if(coverage==='partial'&&examined===0n)valid=false;
  return {coverage:valid?coverage:(['insufficient_evidence','inconclusive'].includes(coverage)?coverage:'unavailable'),count:valid?n.toString():null,examined:r.examined,excluded:r.excluded,reason:typeof r.reason==='string'?r.reason:null,
    label:valid?(coverage==='empty'?'Empty batch':n===0n?(coverage==='partial'?'Measured zero in examined subset':'Measured zero'):coverage==='partial'?'Partial coverage':'Complete coverage'):coverage==='insufficient_evidence'?'Insufficient evidence':coverage==='inconclusive'?'Inconclusive':'Unavailable',
    exclusions:obj(r.exclusions_by_reason)};
}
function adaptAnalytics(raw){
  const r=obj(raw);
  if(r.schema!==SCHEMA||typeof r.run_id!=='string'||!r.run_id||typeof r.capture_id!=='string'||!r.capture_id)throw new Error('Unsupported analytics schema or identity');
  if(!['complete','partial','unavailable'].includes(r.coverage))throw new Error('Invalid capture coverage');
  const t=r.traffic==null?null:obj(r.traffic);
  if(t){
    for(const k of ['top_sources','top_destinations','destination_ports'])optionalList(t[k],100,k);
    optionalList(t.trends,4096,'occupied buckets');
    if(Object.keys(obj(t.protocols)).length>256)throw new Error('Protocol limit exceeded');
  }
  optionalList(r.gaps,256,'gaps');
  const e=evidenceRows(r.evidence,r.capture_id,r.after);
  const support=evidenceRows(r.support??[],r.capture_id,0);
  if(e.length+support.length>500||support.length>100)throw new Error('Reference budget exceeded');
  if(typeof r.has_more!=='boolean')throw new Error('Missing pagination state');
  const cursor=r.next_after;
  if(cursor!=null&&(!r.has_more||!e.length||ordinal(cursor)!==BigInt(e.at(-1).ordinal)))throw new Error('Invalid next cursor');
  if(!r.has_more&&cursor!=null)throw new Error('Unexpected next cursor');
  return {...r,traffic:r.coverage==='unavailable'?null:t,evidence:e,support,
    suspected:r.suspected?.reason==='review_limit'?{status:'unavailable',reason:'review_limit',findings:null}:r.suspected??null,
    diagnosticViews:{TCP_RESET:diagnostic(null),DNS_FAILURE:diagnostic(r.diagnostics?.dns),ICMP_UNREACHABLE:diagnostic(r.diagnostics?.icmp)}};
}
// DNS/ICMP evidence QA fixtures are NOT the retained production contract.
function adaptDiagnosticFixture(raw){
  const r=obj(raw);
  const view=(rawResult)=>{
    const result=obj(rawResult),v=diagnostic(result);
    function refs(rows){
      const seen=new Set();
      return requireList(rows??[],500,'diagnostic references').map(x=>{
        const n=ordinal(x?.packet_ordinal);
        if(n===null||seen.has(n.toString())||x.packet_ref!==r.capture_id+'#packet='+n||nanos(x.timestamp_epoch_ns)===UNAVAILABLE||resolution(x.timestamp_resolution_ns)===UNAVAILABLE||BigInt(x.timestamp_epoch_ns)%BigInt(x.timestamp_resolution_ns)!==0n)throw new Error('Malformed synthetic diagnostic reference');
        seen.add(n.toString());return x;
      }).sort((a,b)=>BigInt(a.packet_ordinal)<BigInt(b.packet_ordinal)?-1:1);
    }
    return {...v,records:refs(result.records),excludedRecords:refs(result.exclusions)};
  };
  return {runId:str(r.run_id),captureId:str(r.capture_id),synthetic:true,
    DNS_FAILURE:view(r.results?.DNS),ICMP_UNREACHABLE:view(r.results?.ICMP)};
}
function scopeKey(scope){
  const s=obj(scope);if(typeof s.runId!=='string'||!s.runId||typeof s.captureId!=='string'||!s.captureId||typeof s.snapshot!=='string'||!s.snapshot)throw new Error('Missing scope identity');
  return JSON.stringify([s.runId,s.captureId,s.snapshot,s.filtersKey??'',s.accountEpoch??'']);
}

// Provider method: loadPage({scope,cursor,signal}) -> local normalized bounded page.
// Opaque cursors and scope binding belong to the adapter/host, not authorization here.
class EvidenceController {
  #provider;#notify;#generation=0;#abort;#scope;#key;#cursor=null;#back=[];#busy=false;#state={status:'unavailable',rows:[],next:null,canPrevious:false};#disposed=false;
  constructor(provider,notify=()=>{}){if(typeof provider?.loadPage!=='function')throw new TypeError('Provider required');this.#provider=provider;this.#notify=notify}
  get state(){return structuredClone(this.#state)}
  #emit(status,rows=[],next=null,reason=null){this.#state={status,rows,next,reason,canPrevious:this.#back.length>0,canNext:status==='ready'&&next!==null};this.#notify(this.state)}
  async select(scope){if(this.#disposed)return false;const key=scopeKey(scope);this.#generation++;this.#abort?.abort();this.#scope=structuredClone(scope);this.#key=key;this.#cursor=null;this.#back=[];this.#busy=false;return this.#load(null,[])}
  clear(){if(this.#disposed)return;this.#generation++;this.#abort?.abort();this.#scope=null;this.#key=null;this.#cursor=null;this.#back=[];this.#busy=false;this.#emit('unavailable')}
  dispose(){this.clear();this.#disposed=true}
  next(){if(this.#busy||!this.#state.canNext)return Promise.resolve(false);return this.#load(this.#state.next,[...this.#back,this.#cursor])}
  previous(){if(this.#busy||!this.#back.length)return Promise.resolve(false);return this.#load(this.#back.at(-1),this.#back.slice(0,-1))}
  retry(){if(this.#busy||this.#state.status!=='error')return Promise.resolve(false);return this.#load(this.#cursor,this.#back)}
  async #load(cursor,back){
    if(!this.#scope||this.#disposed||this.#busy)return false;
    const generation=++this.#generation,key=this.#key,scope=structuredClone(this.#scope);
    this.#abort?.abort();const ctl=new AbortController();this.#abort=ctl;this.#busy=true;
    this.#cursor=cursor;this.#back=back;this.#emit('loading');
    try{
      const page=await this.#provider.loadPage({scope,cursor,signal:ctl.signal});
      if(generation!==this.#generation||this.#disposed||key!==this.#key)return false;
      if(page?.scopeKey!==key||page.cursor!==cursor)throw new Error('Mismatched scope or page');
      if(!['ready','empty','unavailable','excluded'].includes(page.status))throw new Error('Unsupported page status');
      const rows=evidenceRows(page.rows,scope.captureId,page.after??0);
      if(page.status!=='ready'&&rows.length)throw new Error('Invalid non-ready page');
      if(page.status==='ready'&&!rows.length)throw new Error('Empty ready page');
      const next=page.next??null;
      if(next!==null&&(typeof next!=='string'||!next||next.length>8192||next===cursor||back.includes(next)||page.status!=='ready'))throw new Error('Invalid continuation');
      this.#emit(page.status,rows,next,typeof page.reason==='string'?page.reason:null);return true;
    }catch(e){if(generation!==this.#generation||this.#disposed)return false;this.#emit('error',[],null,'Evidence request failed. Retry to reload this page.');return false}
    finally{if(generation===this.#generation)this.#busy=false}
  }
}

// Text nodes only. No HTML parsing, remote resources, export mutations or network.
function node(doc,tag,text,attrs={}){
  const e=doc.createElement(tag);if(text!==null&&text!==undefined)e.textContent=String(text);
  for(const [k,v] of Object.entries(attrs))if(v!==null&&v!==undefined)e.setAttribute(k,String(v));return e;
}
const add=(p,...c)=>{p.append(...c);return p};
const p=(d,text)=>node(d,'p',text);
const section=(d,title)=>add(node(d,'section',null,{class:'psr2-card'}),node(d,'h3',title));
const note=(d,text)=>node(d,'p',text,{class:'psr2-note'});
const readable=v=>typeof v==='string'&&v.length?v:UNAVAILABLE;
const measure=v=>count(v);
function metrics(d,entries){
  const dl=node(d,'dl',null,{class:'psr2-metrics'});
  for(const [name,value] of entries)add(dl,add(node(d,'div'),node(d,'dt',name),node(d,'dd',value)));
  return dl;
}
function table(d,title,heads,rows,empty='No rows supplied'){
  const wrap=node(d,'div',null,{class:'psr2-scroll',tabindex:'0',role:'region','aria-label':title});
  const t=node(d,'table'),thead=node(d,'thead'),tr=node(d,'tr'),body=node(d,'tbody');
  add(tr,...heads.map(h=>node(d,'th',h,{scope:'col'})));add(t,node(d,'caption',title),add(thead,tr));
  if(!rows.length)add(body,add(node(d,'tr'),node(d,'td',empty,{colspan:heads.length})));
  for(const row of rows)add(body,add(node(d,'tr'),...row.map(x=>node(d,'td',x))));
  return add(wrap,add(t,body));
}
function list(d,values,empty='Not supplied'){
  if(!Array.isArray(values)||!values.length)return note(d,empty);
  if(values.length>500)return note(d,'List exceeds local presentation bound; request a bounded view.');
  return add(node(d,'ul'),...values.map(v=>node(d,'li',str(v))));
}
function entries(x,max=256){const a=Object.entries(obj(x));return a.length<=max?a:[]}
function endpoint(x){const ip=readable(x?.ip);return x?.port==null?ip:ip+' · port '+measure(x.port)}
function category(d,title,group){
  const s=section(d,title);const g=obj(group);
  add(s,metrics(d,[['Count',measure(g.count)]]));
  if(Array.isArray(g.items))add(s,table(d,title+' references',['Reference','Description'],g.items.length<=100?g.items.map(i=>[str(i?.ref),str(i?.description)]):[],'No bounded references supplied'));
  else add(s,note(d,'Category data not supplied.'));
  return s;
}
function investigationSummary(d,analytics,context={}){
  const a=adaptAnalytics(analytics),t=a.traffic,c=obj(context),s=section(d,'Investigation summary');
  add(s,metrics(d,[['Investigation / run',a.run_id],['Capture',a.capture_id],['Analysis status',readable(c.status)],['Completed at (original)',readable(c.completedAt)],['Capture source',readable(c.source)],['Packets in scope',measure(t?.packets)],['Measured bytes',measure(t?.bytes)],['Known bytes',measure(t?.known_bytes)],['Missing sizes',measure(t?.missing_sizes)],['Received',measure(a.received)],['Unique eligible',measure(a.unique)],['Scope exclusions',measure(a.excluded)],['Filtered out',measure(a.filtered_out)],['Duplicates',measure(a.duplicates)],['Missing verified packets',measure(a.missing_verified_packets)],['Capture coverage',a.coverage],['Capture declared complete',a.complete_capture===true?'Yes':a.complete_capture===false?'No':UNAVAILABLE]]));
  if(a.coverage==='partial')add(s,note(d,'Partial: totals describe only the observed subset; absence does not establish network safety.'));
  if(a.coverage==='unavailable')add(s,note(d,'Coverage unavailable. Unknown measurements are not zero.'));
  add(s,table(d,'Collection gaps (half-open ns)',['Start ns','End ns'],(a.gaps??[]).map(g=>[nanos(g?.start_ns),nanos(g?.end_ns)]),'No gap intervals supplied; not proof of complete capture.'),
    table(d,'Excluded observations by reason',['Reason','Count'],entries(a.exclusions_by_reason,64).map(([k,v])=>[k,measure(v)]),'No exclusion breakdown supplied.'));
  const groups=node(d,'div',null,{class:'psr2-grid'});
  add(groups,category(d,'Validated alerts',c.alerts),category(d,'Existing incidents',c.incidents),candidateSummary(d,a),sectionDiagnostics(d,a,c));
  return add(s,groups);
}
function candidateSummary(d,a){
  const s=section(d,'Experimental candidates — analyst review required'),v=a.suspected;
  if(!v||v.status==='unavailable'||v.reason==='review_limit')return add(s,note(d,'Unavailable'+(v?.reason==='review_limit'?' — review limit (review_limit)':' — candidate summary not supplied')));
  add(s,metrics(d,[['Status',readable(v.status)],['Candidate findings',measure(v.findings)],['Candidate investigations (not incidents)',measure(v.investigations)],['Distinct supporting anchors',measure(v.distinct_support)],['Support sample limited',v.support_limited===true?'Yes':v.support_limited===false?'No':UNAVAILABLE]]));
  add(s,table(d,'Experimental rule summaries',['Rule','Decision','Candidates','Evaluated','Excluded','Limitations'],entries(v.rules,100).map(([k,r])=>[k,str(r?.decision),measure(r?.candidates),measure(r?.evaluated),measure(r?.excluded),Array.isArray(r?.limitations)?r.limitations.map(str).join('; '):UNAVAILABLE])));
  return add(s,table(d,'Sampled supporting references',['Ordinal','Packet reference','Timestamp ns'],a.support.map(r=>[r.ordinal,r.ref,r.timestamp_ns]),'No sampled support supplied'));
}
function sectionDiagnostics(d,a,context={}){
  const s=section(d,'Network diagnostics — separate from findings');
  const views={...a.diagnosticViews};
  // TCP adapter input is local view-model only, pending verified host mapping.
  if(context.tcpReset)views.TCP_RESET=diagnostic(context.tcpReset);
  for(const [id,title] of [['TCP_RESET','TCP reset'],['DNS_FAILURE','DNS failure responses'],['ICMP_UNREACHABLE','ICMP destination unreachable']]){
    const v=views[id],box=section(d,title+' · '+id);
    add(box,metrics(d,[['Result',v.label],['Count',measure(v.count)],['Coverage',v.coverage],['Examined',measure(v.examined)],['Excluded',measure(v.excluded)],['Reason',v.reason??'Not supplied']]));
    if(id!=='TCP_RESET')add(box,note(d,'Synthetic contract example only; retained DNS/ICMP integration pending.'));
    if(v.coverage==='partial')add(box,note(d,'Count applies to examined evidence only.'));
    if(v.coverage==='empty')add(box,note(d,'No eligible observations in the supplied batch; not a confirmed zero over unobserved traffic.'));
    if(Array.isArray(v.records))add(box,table(d,'Synthetic supplied diagnostic references',['Ordinal','Packet reference','Original timestamp ns','Precision','Code'],v.records.map(r=>[measure(r.packet_ordinal),readable(r.packet_ref),nanos(r.timestamp_epoch_ns),resolution(r.timestamp_resolution_ns),r.dns_rcode!=null?'DNS '+measure(r.dns_rcode):'ICMP type '+measure(r.icmp_type)+' / code '+measure(r.icmp_code)]),'No diagnostic references supplied.'));
    if(Array.isArray(v.excludedRecords))add(box,table(d,'Synthetic supplied excluded references',['Ordinal','Packet reference','Timestamp ns','Precision','Reason'],v.excludedRecords.map(r=>[measure(r.packet_ordinal),readable(r.packet_ref),nanos(r.timestamp_epoch_ns),resolution(r.timestamp_resolution_ns),readable(r.reason)]),'No excluded references supplied.'));
    add(box,table(d,'Diagnostic exclusions',['Reason','Count'],entries(v.exclusions,64).map(([k,n])=>[k,measure(n)]),'No breakdown supplied.'));add(s,box);
  }
  return s;
}
function ranking(d,title,rows,key,omitted){
  const s=section(d,title);
  add(s,table(d,title,['Endpoint / port','Packets'],(rows??[]).map(r=>[key(r),measure(r?.packets)]),rows==null?'Unavailable':'No ranked rows supplied'),note(d,'Omitted ranking keys: '+measure(omitted)+'. Ranking order and counts are provided by the contract.'));
  return s;
}
function analyticsView(d,raw){
  const a=adaptAnalytics(raw),s=section(d,'Bounded network analytics'),t=a.traffic;
  add(s,note(d,'Capture coverage: '+a.coverage+'. Measurements describe the selected scope; rankings are bounded, not totals.'),note(d,'Supplied bucket width (ns): '+nanos(a.bucket_ns)));
  add(s,table(d,'Applied filters (as supplied)',['Filter','Value'],['protocol','ip','port','start_ns','end_ns'].map(k=>[k,a.filters?.[k]===null?'Not applied':k==='port'?measure(a.filters?.[k]):readable(a.filters?.[k])])));
  if(t===null)return add(s,note(d,'Traffic analytics unavailable'));
  const pairs=entries(t.protocols);
  const chart=section(d,'Protocol distribution');
  // Bar lengths are visual-only relative scaling, not inferred traffic totals.
  const values=pairs.map(([,v])=>integer(v)).filter(v=>v!==null);
  const max=values.reduce((m,v)=>v>m?v:m,0n);
  for(const [k,v] of pairs){const n=integer(v),row=node(d,'div',null,{class:'psr2-bar-row'}),track=node(d,'div',null,{class:'psr2-bar-track','aria-hidden':'true'}),bar=node(d,'span',null,{class:'psr2-bar'});
    bar.style.inlineSize=(n!==null&&max>0n?Number(n*10000n/max)/100:0)+'%';
    add(chart,add(row,node(d,'span',k),node(d,'strong',measure(v)),add(track,bar)));
  }
  add(chart,table(d,'Protocol distribution — text equivalent',['Protocol','Packets'],pairs.map(([k,v])=>[k,measure(v)]),t.protocols==null?'Unavailable':'No protocols reported'));
  add(s,chart,table(d,'Occupied traffic intervals (sparse; no fabricated empty buckets)',['Start ns','End ns','Packets','Bytes','Known bytes','Missing sizes'],(t.trends??[]).map(r=>[nanos(r?.start_ns),nanos(r?.end_ns),measure(r?.packets),measure(r?.bytes),measure(r?.known_bytes),measure(r?.missing_sizes)]),t.trends==null?'Unavailable':'No occupied intervals supplied'));
  const grid=node(d,'div',null,{class:'psr2-grid'});
  return add(s,add(grid,ranking(d,'Top source endpoints',t.top_sources,r=>readable(r?.ip),a.ranking_omitted?.sources),ranking(d,'Top destination endpoints',t.top_destinations,r=>readable(r?.ip),a.ranking_omitted?.destinations)),ranking(d,'Ranked destination ports',t.destination_ports,r=>readable(r?.protocol)+' · '+measure(r?.port),a.ranking_omitted?.ports));
}
function mountEvidence(root,provider){
  const d=root.ownerDocument,s=section(d,'Evidence explorer'),status=node(d,'p','Evidence unavailable',{role:'status','aria-live':'polite','aria-atomic':'true'}),content=node(d,'div',null,{'aria-busy':'false'}),controls=node(d,'div',null,{class:'psr2-controls'});
  const prev=node(d,'button','Previous page',{type:'button'}),next=node(d,'button','Next page',{type:'button'}),retry=node(d,'button','Retry page',{type:'button'});
  prev.disabled=true;next.disabled=true;retry.disabled=true;
  add(s,status,content,add(controls,prev,next,retry));root.replaceChildren(s);
  function render(state){
    const focused=d.activeElement;
    const busy=state.status==='loading';content.setAttribute('aria-busy',String(busy));
    status.textContent=state.status==='ready'?'Evidence page loaded: '+state.rows.length+' references.':state.status==='loading'?'Loading evidence…':state.status==='error'?'Evidence request failed. Retry to reload.':state.status==='empty'?'Empty evidence page.':state.status==='excluded'?'Evidence excluded.': 'Evidence unavailable.';
    content.replaceChildren(...(state.reason?[note(d,state.reason)]:[]),...(state.status==='ready'?[table(d,'Packet evidence page',['Ordinal','Packet reference','Timestamp (ns)','Precision','Source','Destination','Protocol'],state.rows.map(r=>[r.ordinal,r.ref,r.timestamp_ns,resolution(r.resolution_ns),endpoint(r.source),endpoint(r.destination),readable(r.protocol)]))]:[]));
    prev.disabled=busy||!state.canPrevious;next.disabled=busy||!state.canNext;retry.disabled=busy||state.status!=='error';
    if([prev,next,retry].includes(focused)&&focused.disabled){status.tabIndex=-1;status.focus({preventScroll:true})}
  }
  const controller=new EvidenceController(provider,render);
  prev.addEventListener('click',()=>controller.previous());next.addEventListener('click',()=>controller.next());retry.addEventListener('click',()=>controller.retry());
  return {controller,dispose(){controller.dispose();root.replaceChildren()}};
}
function reportPreview(d,raw,ctx={},onPrint=null){
  const a=adaptAnalytics(raw),s=node(d,'article',null,{class:'psr2-card psr2-report'}),c=obj(ctx);
  add(s,node(d,'h2','Investigation report preview'),note(d,'Presentation only. Existing JSON and Markdown exports are unchanged.'),metrics(d,[['Run',a.run_id],['Capture provenance',a.capture_id],['Analysis status',readable(c.status)],['Analyst review status',readable(c.reviewStatus)],['Capture coverage',a.coverage],['Observed packets',measure(a.traffic?.packets)],['Measured bytes',measure(a.traffic?.bytes)]]));
  for(const [heading,items] of [['Validated findings',c.findings],['Limitations',c.limitations],['Evidence provenance',c.provenance],['Backend recommendations (not executed)',c.recommendations]])add(s,add(section(d,heading),list(d,items)));
  add(s,category(d,'Validated alerts',c.alerts),category(d,'Existing incidents',c.incidents),candidateSummary(d,a),sectionDiagnostics(d,a,c));
  if(typeof onPrint==='function'){const b=node(d,'button','Print displayed report',{type:'button',class:'psr2-no-print'});b.addEventListener('click',()=>onPrint(s));add(s,b)}
  return s;
}

return {adaptAnalytics,integer,scopeKey,evidenceRows,node,investigationSummary,analyticsView,mountEvidence,reportPreview};
})();
// R3 host bridge. No new requests, routes, global API, synthetic runtime provider or exports.
// Host adapter (pending confirmed L11 contract) calls begin BEFORE its authorized read,
// then accept with the matching response and optional scope-bound bounded page provider.
let r3Generation=0,r3Entry=null,r3Notice=null,r3Pending=null;
function r3Identity(){
  const job=currentJob(),view=state.view,capture=retainedCapture()?.capture_id;
  if(!permittedUser()||!state.connected||state.loading||!view||!job||historical(job)||webEvidence()||
     typeof capture!=='string'||!capture||view.job?.run_id!==state.selected)return null;
  return {view,runId:state.selected,captureId:capture,incident:state.selectedIncident,
    epoch:state.authEpoch,serial:state.requestSerial,principal:JSON.stringify([state.user.username,state.user.role])};
}
function r3Matches(token){
  const current=r3Identity();
  return !!current&&!!token&&token.generation===r3Generation&&Object.keys(current).every(k=>token[k]===current[k]);
}
function r3Clear(){
  ++r3Generation;r3Pending=null;
  if(r3Entry){for(const root of Object.values(r3Entry.roots))root.remove();r3Entry.evidence?.dispose();r3Entry=null;}
  if(r3Notice){r3Notice.remove();r3Notice=null;}
}
function r3Prune(){
  if((r3Entry&&!r3Matches(r3Entry.token))||(r3Pending&&!r3Matches(r3Pending)))r3Clear();
  if(!r3Identity()&&r3Notice){r3Notice.remove();r3Notice=null;}
}
function r3Begin(){
  r3Clear();
  const identity=r3Identity();
  r3Pending=identity?Object.freeze({...identity,generation:r3Generation}):null;
  r3Sync();return r3Pending;
}
function r3Fail(token){
  if(!r3Matches(token)||r3Pending!==token)return false;
  r3Clear();r3Sync();return true;
}
function r3Accept(token,raw,{snapshot,provider=null,context={}}={}){
  if(!r3Matches(token)||r3Pending!==token)return false;
  // A token is single-use; an invalid response must not leave an older view visible.
  if(r3Entry)return false;
  r3Pending=null;
  if(typeof snapshot!=='string'||!snapshot||snapshot.length>8192){r3Clear();r3Sync();return false;}
  const c=r3Components;
  try{
    const input=structuredClone(raw),ctx=structuredClone(context),a=c.adaptAnalytics(input);
    if(a.run_id!==token.runId||a.capture_id!==token.captureId||c.integer(a.after)!==0n){r3Clear();r3Sync();return false;}
    const scope={runId:token.runId,captureId:token.captureId,
      snapshot:JSON.stringify([snapshot,token.incident,token.serial,token.generation]),
      filtersKey:JSON.stringify(a.filters??{}),accountEpoch:token.epoch};
    const key=c.scopeKey(scope);
    const bounded={async loadPage(request){
      if(!r3Matches(token)||c.scopeKey(request.scope)!==key)throw Error('Stale evidence scope');
      if(request.cursor===null){
        const rows=a.coverage==='unavailable'?[]:a.evidence;
        return {scopeKey:key,cursor:null,after:0,rows,status:rows.length?'ready':a.coverage==='unavailable'?'unavailable':'empty',
          next:rows.length&&a.has_more&&a.next_after!=null&&typeof provider?.loadPage==='function'?String(a.next_after):null,
          reason:a.has_more&&(a.next_after==null||typeof provider?.loadPage!=='function')?'Further evidence unavailable in this bounded view.':null};
      }
      if(typeof provider?.loadPage!=='function')throw Error('Bounded continuation unavailable');
      // Cursor is opaque to the host interface after normalization. Provider must echo
      // the exact scope and cursor, and supply a strictly bounded validated page.
      const page=await provider.loadPage(request);
      if(!r3Matches(token))throw Error('Stale evidence response');
      if(!page||page.scopeKey!==key||page.cursor!==request.cursor||
          c.integer(page.after)!==c.integer(request.cursor)||c.integer(page.after)===null)throw Error('Invalid continuation scope');
      const rows=c.evidenceRows(page.rows,scope.captureId,page.after);
      if(page.next!=null&&(!rows.length||c.integer(page.next)!==BigInt(rows.at(-1).ordinal)))throw Error('Invalid continuation ordinal');
      return {...page,rows,next:page.next==null?null:String(page.next)};
    }};
    const wrap=(label,child)=>{
      const root=c.node(document,'details',null,{class:'psr2 r3-supplement'});
      root.append(c.node(document,'summary',label),child);return root;
    };
    const summary=wrap('Bounded investigation analytics',c.investigationSummary(document,input,ctx));
    summary.append(c.analyticsView(document,input));
    const evidenceBody=c.node(document,'div');
    const evidenceRoot=wrap('Bounded packet evidence explorer',evidenceBody);
    const roots={summary,evidence:evidenceRoot};
    if(hasIncident())roots.report=wrap('Supplemental report preview (not a saved export)',c.reportPreview(document,input,ctx));
    const evidence=c.mountEvidence(evidenceBody,bounded);
    r3Entry={token,roots,evidence,scope};
    r3Sync();void evidence.controller.select(scope);
    return true;
  }catch{r3Clear();r3Sync();return false;}
}
function r3Sync(){
  r3Prune();if(!r3Identity())return;
  if(!r3Entry){
    // Existing saved investigation, report, and evidence controls remain authoritative.
    if(!r3Notice)r3Notice=r3Components.node(document,'p',null,{class:'small muted r3-unavailable',role:'status','aria-live':'polite'});
    const notice=r3Pending?'Loading bounded investigation analytics…':'Bounded analytics and paginated evidence unavailable until an authorized source is connected.';
    if(r3Notice.textContent!==notice)r3Notice.textContent=notice;
    const parent=$('page-summary');if(parent&&r3Notice.parentNode!==parent)parent.append(r3Notice);
    return;
  }
  if(r3Notice){r3Notice.remove();r3Notice=null;}
  for(const [name,root] of Object.entries(r3Entry.roots)){
    const parent=$('page-'+name);if(parent&&root.parentNode!==parent)parent.append(root);
  }
}

document.querySelectorAll('[data-icon]').forEach(node=>node.replaceChildren(icon(node.dataset.icon)));
document.addEventListener('click',event=>{const button=event.target.closest('[data-page],[data-go],[data-ref]');if(!button)return;if(button.dataset.ref)inspect(button.dataset.ref,!$('inspector').open);else navigate(button.dataset.page??button.dataset.go);});
window.addEventListener('hashchange',async()=>{
  const route=routeHash(),serial=++state.routeSerial;state.page=route.page;state.requestedRun=route.run;
  // CLI intake can publish a run after this tab loaded its source catalog.
  if(route.run&&!state.runs.some(r=>r.run_id===route.run)){
    r3Clear();saveDraft();clearTimeout(state.poll);++state.requestSerial;state.selected=null;state.selectedIncident=null;state.view=null;
    await reconnect();if(serial!==state.routeSerial)return;
  }
  if(route.run&&!state.runs.some(r=>r.run_id===route.run)){render();message('The requested analysis is unavailable. No previous run has been substituted.');return;}
  if(route.run&&(route.run!==state.selected||route.incident!==state.selectedIncident))await select(route.run,route.incident);
  if(serial===state.routeSerial)showPage(route.page);
});
$('run').addEventListener('click',start);$('reconnect').addEventListener('click',reconnect);$('close-inspector').addEventListener('click',()=>$('inspector').close());$('confirm-review').addEventListener('click',confirmReview);
$('capture').addEventListener('change',()=>{renderOverview();renderSystem();});
for(const id of ['cancel-review','back-review'])$(id).addEventListener('click',()=>$('review-confirm').close());
$('menu-toggle').addEventListener('click',()=>{const open=$('sidebar').classList.toggle('open');$('menu-toggle').setAttribute('aria-expanded',String(open));});
document.addEventListener('keydown',event=>{if(event.key==='Escape'&&$('sidebar').classList.contains('open')){$('sidebar').classList.remove('open');$('menu-toggle').setAttribute('aria-expanded','false');$('menu-toggle').focus();}});
for(const id of ['inspector','review-confirm'])$(id).addEventListener('close',()=>{const dialog=$(id),origin=dialogOrigin.get(dialog);dialogOrigin.delete(dialog);if(origin?.isConnected&&!origin.disabled&&origin.getClientRects().length)origin.focus();else $('main').focus();});
$('incident-tabs').addEventListener('keydown',event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;const buttons=[...$('incident-tabs').querySelectorAll('button')],index=buttons.indexOf(document.activeElement);if(index<0)return;event.preventDefault();const target=event.key==='Home'?0:event.key==='End'?buttons.length-1:(index+(event.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;buttons[target].focus();navigate(buttons[target].dataset.page);buttons[target].focus();});
boot();
