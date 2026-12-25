'use strict';

const $=id=>document.getElementById(id);
const pages={overview:'Overview',detections:'Alerts',summary:'Investigation',evidence:'Evidence',timeline:'Timeline',analysis:'Analysis',attack:'ATT&CK',review:'Decision & actions',report:'Reports',system:'System & sources'};
const incidentPages=['summary','evidence','timeline','analysis','attack','review'];
const stageNames={capture:'Capture & sessions',incidents:'Alerts & correlation',observables:'Contextual observables',timeline:'Evidence timeline',analysis:'Evidence analysis',ai:'Guarded analysis adapter',attack:'ATT&CK candidates'};
const state={token:null,user:null,runs:[],captures:[],selected:null,selectedIncident:null,view:null,refs:new Map(),busy:false,poll:null,requestSerial:0,routeSerial:0,requestedRun:null,page:'overview',loading:false,connected:false,checked:null,trail:[],pendingReview:null,drafts:new Map(),selectedAlert:null};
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
function runPath(id,action='',incident=state.selectedIncident,extra={}){const query=new URLSearchParams(extra);if(incident)query.set('incident_id',incident);return `runs/${id}${action?'/'+action:''}${query.size?'?'+query:''}`;}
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
}
function message(text,kind='error'){$(kind).textContent=text;$(kind).hidden=!text;}
function busy(value){state.busy=value;const available=chosenSource()?.available;$('run').disabled=state.user?.role==='viewer'||value||!state.token||!state.connected||!available||state.runs.some(r=>!historical(r)&&r.status==='running');for(const id of ['submit-review','generate-report','confirm-review'])if($(id))$(id).disabled=state.user?.role==='viewer'||value||!state.connected||$(id).dataset.unavailable==='true';for(const selector of document.querySelectorAll('[data-incident-selector]'))selector.disabled=value||state.loading;}
function connection(connected){state.connected=connected;$('connection-state').hidden=connected;busy(state.busy);if(connected){state.checked=new Date().toISOString();$('checked-at').textContent='SERVICE CHECKED '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});}}
async function api(path,body){
  let response;try{response=await fetch('/api/'+path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-PeelSight-Token':state.token},body:JSON.stringify(body)});}catch(error){connection(false);throw new Error('The local service could not be reached. Reconnect before making changes.');}
  connection(true);const result=await response.json();if(!response.ok){const error=new Error(result.error??`Request failed (${response.status})`);error.status=response.status;throw error;}return result;
}
function nextAction(){
  const job=currentJob();
  if(historical(job))return {title:auditLabel,description:'Read-only platform history. Excluded from network alerts and incident totals.',label:'View audit records',action:()=>navigate('evidence')};
  if(!job&&state.runs.length&&!initialRun(state.runs))return {title:'No network analyses yet.',description:'Historical platform audits are available below. Choose a network capture to begin.',label:'Choose capture',action:()=>$('capture').focus()};
  if(!job)return {title:'Your first investigation starts here.',description:'Analyze an available capture to see supported activity, evidence and what remains unknown.',label:'Choose capture',action:()=>{$('capture').focus();}};
  if(job.status==='running')return {title:'Building the evidence trail.',description:'Processing the capture and verifying the evidence. Completed stages are recorded below.',label:'View progress',action:()=>{$('processing').open=true;$('processing').scrollIntoView({block:'center'});}};
  if(job.status!=='ready')return {title:job.status==='interrupted'?'Analysis interrupted.':'Analysis could not complete.',description:job.error??'Artifacts were preserved. Start a new analysis to continue.',label:'Inspect source status',action:()=>navigate('system')};
  if(state.loading)return {title:'Verifying saved evidence.',description:'Checking the source records and integrity before opening this investigation.',label:'View system',action:()=>navigate('system')};
  if(!state.view)return {title:'Evidence verification required.',description:'The current detail could not be verified. Do not rely on a previously loaded record.',label:'Refresh evidence',action:()=>select(job.run_id)};
  if(!hasIncident())return {title:'Capture evidence is ready.',description:noIncidentReason(),label:'Inspect capture evidence',action:()=>navigate('evidence')};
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
function noIncidentReason(){return (captureEvidence()?.events??[]).some(row=>row.event_type==='unsupported_traffic')?'No supported FTP control traffic was found. Other traffic is outside the current rule coverage; it is not classified as benign.':'No rule-seeded incident was created by the supported rules. Absence of an alert does not establish benign traffic.';}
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
  for(const name of ['summary','timeline','analysis','attack','review','report'])$('page-'+name).replaceChildren(...heading(pages[name],'No incident is selected for this capture.'),el('div',{class:'pending'},el('h3',{},'No rule-seeded incident'),el('p',{},noIncidentReason()),el('p',{},'Incident analysis, ATT&CK candidates, analyst review and incident reports are not generated without a supported incident.'),el('button',{class:'secondary',onclick:()=>navigate('evidence')},'Inspect retained capture →')));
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
function ruleName(row){return row.detection_name==='WEB_AUTH_FAILURE_BURST_V1'?'Repeated failed login attempts':row.detection_name==='FTP_PASS_FAILURE_BURST_V1'?'Repeated FTP authentication failures':row.detection_name==='FTP_LOGIN_SESSION_BURST_V1'?'FTP authentication session pattern':human(row.detection_name);}
function incidentForAlert(id){return incidentList().find(row=>row.related_event_ids?.includes(id))??null;}
async function openAlert(id){const incident=incidentForAlert(id);if(!incident){inspect(id);return;}if(incident.incident_id!==state.selectedIncident&&!await selectIncident(incident.incident_id))return;if(!hasIncident())return;state.selectedAlert=id;renderSummary();navigate('summary');}
function renderDetections(){
  const rows=captureEvidence()?.events.filter(row=>row.category==='rule_alert')??state.view?.investigation?.alerts??[];
  const list=el('div',{id:'alert-table'});
  function fill(filter=''){const filtered=rows.filter(row=>[row.detection_name,endpoint(row.source),endpoint(row.destination)].join(' ').toLowerCase().includes(filter.toLowerCase()));list.replaceChildren(filtered.length?table(['Detection / source','Review / severity','Observed endpoints','Recorded timing','Incident / evidence'],filtered.map(row=>[el('div',{},el('button',{class:'text-button',onclick:()=>inspect(row.event_id)},ruleName(row)),el('div',{class:'scope-note mono'},row.detection_name),tag('Rule','blue')),el('div',{},tag('Requires review','amber'),el('div',{class:'scope-note'},'Severity: '+severity(row.severity))),el('div',{class:'endpoint'},endpoint(row.source),el('br'),'→ '+endpoint(row.destination)),el('div',{},row.timestamp?utc(row.timestamp):'No exact timestamp',el('div',{class:'scope-note'},human(row.timing_basis)),String(row.timing_basis).includes('proxy')?tag('Session timing only','amber'):tag('Recorded capture time')),el('div',{},...(incidentForAlert(row.event_id)?[ref(incidentForAlert(row.event_id).incident_id)]:[]),citations(row.evidence_refs),el('button',{class:'text-button',onclick:()=>openAlert(row.event_id)},'Investigate →'))])):el('div',{class:'empty'},el('h3',{},filter?'No matching rule alerts':'No rule alerts in this capture'),el('p',{},filter?'Try a different detection or endpoint filter.':noIncidentReason())));}
  fill();
  $('page-detections').replaceChildren(...heading('Alerts with a traceable source.','Supported rule alerts in the selected capture. Rule matches identify behavior to review, not confirmed malicious activity.'),el('div',{class:'context-line'},tag('PCAP ML unavailable'),...(retainedCapture()?[ref(retainedCapture().capture_id)]:[])),panel('Rule alerts',el('label',{class:'scope-note',for:'alert-filter'},'Filter loaded alerts by detection or endpoint'),el('input',{id:'alert-filter',type:'search',class:'filter-input',placeholder:'Filter this capture’s alerts',oninput:e=>fill(e.target.value)}),list));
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
function saveDraft(){if($('reviewer')&&state.selected&&state.selectedIncident)state.drafts.set(draftKey(),{reviewer:state.user.username,decision:$('decision').value,rationale:$('rationale').value});}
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
async function loadReportPreview(id){const incident=state.selectedIncident,serial=state.requestSerial;try{const response=await fetch('/api/'+runPath(id,'report',incident,{format:'markdown'}));if(!response.ok)throw new Error('The saved report could not be verified. Refresh the investigation.');const text=await response.text();if(state.selected===id&&state.selectedIncident===incident&&state.requestSerial===serial&&$('report-preview'))$('report-preview').textContent=text;}catch(e){if(state.selected===id&&state.selectedIncident===incident&&state.requestSerial===serial)message(e.message);}}
function renderSystem(){
  const job=currentJob(),view=state.view,capture=sourceFor()??chosenSource(),ai=hasIncident()?data('ai_analysis'):null,ml=view?.investigation?.ml??captureEvidence()?.ml??job?.ml;
  const rows=[
    ['Account',state.user?state.user.username+' · '+state.user.role:'Authentication required','Runs and acquired sources are account-scoped; administrators can inspect all retained records.'],
    ['Operating mode','Local · Active','Capture processing and investigations run in this workspace.'],
    ['Live mode','Unavailable','Continuous monitoring is not implemented. No live source is connected.'],
    ['Capture source',capture?.available?'Available locally':'Not available','Catalog file availability only. Capture integrity is checked when analysis starts.'],
    ['Processing',human(job?.status??'not started'),job?'Completed stages: '+job.stages.length+' of '+Object.keys(stageNames).length+'. No execution time estimate is implied.':'No analysis is selected.'],
    ['Detection coverage','FTP/TCP port 21','Existing plaintext FTP rules. No generic scan detection or continuous network monitoring.'],
    ['Evidence consistency',view?'Verified for selected evidence':state.loading?'Checking retained records':'Not checked',view?(view.investigation?.integrity.scope??'Capture and stored record digests verified. No incident is required to retain source evidence.'):'A completed analysis must validate before evidence can be trusted.'],
    ['Analysis',hasIncident()?'Deterministic baseline available':view?'No incident to analyze':'Awaiting verified evidence','External AI is not connected. '+(ai?.status==='unavailable'?'The guarded provider is unavailable; baseline claims are retained.':'The guarded adapter selects baseline claims only.')],
    ['PCAP Random Forest',ml?.status??'Unavailable for PCAP',(ml?.model_reference??'Historical RF compatibility is unvalidated')+' · '+(ml?.inference_attempted===false?'inference not attempted.':'No operational PCAP inference configured.')+' No prediction or attack score is available.'],
    ['ATT&CK',hasIncident()?'Qualified candidates only':'Not assessed','Local versioned knowledge. Candidate association does not confirm malicious intent.'],
    ['Response execution','Not available','Recommendations are proposals; candidate judgment is not action approval.'],
    ['Local API',state.connected?'Reachable at last check':'Connection unavailable','Last service check: '+(state.checked?utc(state.checked):'Not checked')+'. No uptime or heartbeat measurement.']
  ];
  $('page-system').replaceChildren(...heading('Know what PeelSight can see.','Operational scope and source availability for this local installation.'),panel('Capability & integrity status',el('div',{class:'health-list'},rows.map(([name,status,description])=>el('div',{class:'health-row'},el('strong',{},name),el('div',{},tag(status,name==='Evidence consistency'&&view?'green':'neutral')),el('p',{},description))))),el('div',{class:'two-col'},panel('Selected capture source',el('p',{class:'small'},capture?.name??'No source selected'),el('p',{class:'scope-note'},'Catalog fingerprint — capture integrity is checked when analysis starts'),el('code',{},capture?.sha256??'Not available'),el('p',{class:'small muted'},capture?.bytes?`${capture.bytes.toLocaleString()} bytes · catalog capture`:'Source bytes unavailable'),...(capture?.provenance?[jsonDetails('Acquisition provenance',capture.provenance)]:[]),el('button',{class:'secondary',onclick:()=>navigate('overview')},'Inspect available sources →')),panel('Coverage boundaries',el('p',{class:'small muted'},'Bounded captures registered through the command-line acquisition workflow appear in the source catalog. This interface does not start packet capture or continuous monitoring.'),el('p',{class:'small muted'},'Arbitrary uploads and external AI configuration are unavailable. Account roles and ownership protect local records; external immutable audit storage and automatic response are not provided.'),el('button',{class:'secondary',onclick:reconnect},'Check service & sources'))),...(job?.error?[el('div',{class:'error'},job.error)]:[]));
}
function inspect(id,reset=true){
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
async function refreshView(id,incident=state.selectedIncident,serial=state.requestSerial){
  const result=await api(runPath(id,'',incident));if(state.selected!==id||state.requestSerial!==serial||state.selectedIncident!==incident)return false;state.view=result;state.selectedIncident=result.selected_incident_id??result.investigation?.incident.incident_id??null;state.loading=false;state.runs=state.runs.map(j=>j.run_id===id?result.job:j);render();return true;
}
async function poll(id,serial=state.requestSerial,incident=state.selectedIncident){
  if(state.selected!==id||state.requestSerial!==serial)return false;
  try{const job=await api(`runs/${id}/status`);if(state.selected!==id||state.requestSerial!==serial)return false;state.runs=state.runs.map(j=>j.run_id===id?job:j);renderOverview();renderSystem();
    if(job.status==='ready'){state.loading=true;render();if(await refreshView(id,incident,serial)){message(webEvidence()?auditLabel+' · Read-only':hasIncident()?'Evidence verified. Select an incident to follow its sources.':'Capture evidence verified. No rule-seeded incident was created; this is not a benign classification.','notice');return true;}}
    else if(job.status==='running'&&!historical(job))state.poll=setTimeout(()=>poll(id,serial,incident),800);
    else{state.loading=false;render();message(job.error??'Analysis did not complete. Preserved artifacts were not overwritten.');}
  }catch(e){if(state.selected!==id||state.requestSerial!==serial)return false;state.loading=false;state.view=null;render();message(e.message);}return false;
}
function closeContext(){if($('inspector').open)$('inspector').close();if($('review-confirm').open)$('review-confirm').close();state.pendingReview=null;state.selectedAlert=null;}
async function select(id,incident=null){
  if(state.busy)return false;saveDraft();clearTimeout(state.poll);closeContext();state.selected=id;state.requestedRun=id;state.selectedIncident=incident;state.view=null;state.loading=true;const serial=++state.requestSerial;render();message('');message('','notice');return poll(id,serial,incident);
}
async function selectIncident(incident){
  if(state.busy||!state.view||!incidentList().some(row=>row.incident_id===incident))return false;if(incident===state.selectedIncident)return true;saveDraft();clearTimeout(state.poll);closeContext();const id=state.selected;state.selectedIncident=incident;state.view=null;state.loading=true;const serial=++state.requestSerial;render();message('');message('','notice');try{return await refreshView(id,incident,serial);}catch(e){if(state.selected===id&&state.requestSerial===serial){state.loading=false;render();message(e.message);}return false;}
}
async function start(){
  if(state.busy)return;busy(true);message('');message('','notice');
  try{const job=await api('runs',{capture_id:$('capture').value,ai_mode:$('ai-mode').value});state.runs.unshift(job);busy(false);await select(job.run_id);navigate('overview');}
  catch(e){message(e.message);}finally{busy(false);}
}
function submitReview(event){
  event.preventDefault();if(state.busy||!state.connected||!hasIncident())return;saveDraft();
  const target=state.view.review_target;
  state.pendingReview={id:state.selected,incident:state.selectedIncident,body:{reviewer:state.user.username,decision:$('decision').value,rationale:$('rationale').value,expected_target_sha256:target.target_sha256,mapping_id:target.target.mapping_id,expected_latest_review_id:state.view.latest_review_id}};
  $('confirm-context').replaceChildren(el('div',{class:'confirmation-review'},tag(human($('decision').value),'amber'),el('p',{},$('reviewer').value),el('p',{},$('rationale').value),ref(target.target.mapping_id??target.target.analysis_id)));
  $('review-confirm').showModal();
}
async function confirmReview(){
  if(state.busy||!state.pendingReview)return;const {id,incident,body}=state.pendingReview;if(id!==state.selected||incident!==state.selectedIncident){$('review-confirm').close();state.pendingReview=null;message('The selected incident changed. Review the current evidence before recording judgment.');return;}busy(true);message('');
  try{await api(runPath(id,'review',incident),body);$('review-confirm').close();state.pendingReview=null;state.drafts.delete(draftKey(id,incident));await refreshView(id,incident);message('Judgment recorded. Recommendations remain unexecuted proposals.','notice');}
  catch(e){$('review-confirm').close();message(e.message+' Your rationale is preserved. Refresh evidence before resubmitting.');}finally{busy(false);}
}
async function refreshEvidence(){if(state.busy)return false;saveDraft();return select(state.selected,state.selectedIncident);}
async function generateReport(){if(state.busy||!state.connected||!hasIncident())return;const id=state.selected,incident=state.selectedIncident;busy(true);message('');try{await api(runPath(id,'report',incident),{});await refreshView(id,incident);message('Current report verified. Evidence audit passed.','notice');}catch(e){message(e.message);}finally{busy(false);}}
function adoptUser(user){
  if(state.user&&(state.user.username!==user.username||state.user.role!==user.role)){
    clearTimeout(state.poll);state.requestSerial++;state.drafts.clear();state.refs.clear();state.trail=[];
    state.pendingReview=null;state.selected=null;state.selectedIncident=null;state.view=null;state.loading=false;
    state.selectedAlert=null;
    for(const id of ['inspector','review-confirm'])if($(id).open)$(id).close();
    for(const id of ['inspect-title','inspect-trail','inspect-summary','inspect-links','inspect-record','confirm-context'])$(id).replaceChildren();
  }
  state.user=user;
}
async function reconnect(){try{const bootstrap=await api('bootstrap');state.token=bootstrap.token;adoptUser(bootstrap.user);state.runs=bootstrap.runs;state.captures=bootstrap.captures;updateCatalog();if(state.selected&&state.runs.some(r=>r.run_id===state.selected))await refreshEvidence();else render();message('Local service connection checked.','notice');}catch(e){message(e.message);}}
function updateCatalog(){const previous=$('capture').value;$('capture').replaceChildren(...state.captures.map(c=>el('option',{value:c.id,disabled:!c.available},c.name)));if(state.captures.some(c=>c.id===previous))$('capture').value=previous;}
async function boot(){
  const route=routeHash();state.page=route.page;state.requestedRun=route.run;render();
  try{const result=await api('bootstrap');state.token=result.token;adoptUser(result.user);state.runs=result.runs;state.captures=result.captures;updateCatalog();render();const target=initialRun(state.runs,route.run);if(target)await select(target.run_id,target.run_id===route.run?route.incident:null);else if(route.run)message('The requested analysis is unavailable. No previous run has been substituted.');}catch(e){message('Cannot load the local workspace. '+e.message);}
}
document.querySelectorAll('[data-icon]').forEach(node=>node.replaceChildren(icon(node.dataset.icon)));
document.addEventListener('click',event=>{const button=event.target.closest('[data-page],[data-go],[data-ref]');if(!button)return;if(button.dataset.ref)inspect(button.dataset.ref,!$('inspector').open);else navigate(button.dataset.page??button.dataset.go);});
window.addEventListener('hashchange',async()=>{
  const route=routeHash(),serial=++state.routeSerial;state.page=route.page;state.requestedRun=route.run;
  // CLI intake can publish a run after this tab loaded its source catalog.
  if(route.run&&!state.runs.some(r=>r.run_id===route.run)){
    saveDraft();clearTimeout(state.poll);++state.requestSerial;state.selected=null;state.selectedIncident=null;state.view=null;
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
document.addEventListener('keydown',event=>{if(event.key==='Escape'){$('sidebar').classList.remove('open');$('menu-toggle').setAttribute('aria-expanded','false');}});
$('incident-tabs').addEventListener('keydown',event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;const buttons=[...$('incident-tabs').querySelectorAll('button')],index=buttons.indexOf(document.activeElement);if(index<0)return;event.preventDefault();const target=event.key==='Home'?0:event.key==='End'?buttons.length-1:(index+(event.key==='ArrowRight'?1:-1)+buttons.length)%buttons.length;buttons[target].focus();navigate(buttons[target].dataset.page);buttons[target].focus();});
boot();
