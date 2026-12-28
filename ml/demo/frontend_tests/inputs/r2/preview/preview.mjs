import examples from '../fixtures/examples.mjs';
import expected from '../fixtures/expected-results.mjs';
import {filtered,sparse} from '../fixtures/additional.mjs';
import diagnostics from '../fixtures/diagnostic-expected.mjs';
import {makeProvider,makeLargeSummary,scopeFor} from '../fixtures/provider.mjs';
import {syntheticContext} from '../fixtures/context.mjs';
import {adaptAnalytics,adaptDiagnosticFixture,diagnostic} from '../src/model.mjs';
import {investigationSummary,analyticsView,mountEvidence,sectionDiagnostics,reportPreview,node} from '../src/components.mjs';
const d=document,by=id=>d.getElementById(id),mount=by('mount');
const all={...examples,filtered,sparse,large:makeLargeSummary(expected)};
let evidence=null;
async function show(){
 evidence?.dispose();evidence=null;mount.replaceChildren();
 const key=by('fixture').value,raw=all[key],component=by('component').value;
 if(component==='summary')mount.append(investigationSummary(d,raw,syntheticContext));
 else if(component==='analytics')mount.append(analyticsView(d,raw));
 else if(component==='evidence'){
  const scope=scopeFor(raw,key);
  evidence=mountEvidence(mount,makeProvider(raw,{scope,delay:120,failOnce:by('fail').checked,large:key==='large'}));await evidence.controller.select(scope);
 }else if(component==='diagnostic'){
  for(const name of ['measured_zero','partial_zero','empty','retained_mix','dns_incomplete','eligibility']){
   const a=adaptDiagnosticFixture(diagnostics[name]),box=node(d,'section',null,{class:'psr2-card'});
   box.append(node(d,'h2',name+' · synthetic QA fixture'),node(d,'p',a.captureId),sectionDiagnostics(d,{diagnosticViews:{TCP_RESET:diagnostic(null),DNS_FAILURE:a.DNS_FAILURE,ICMP_UNREACHABLE:a.ICMP_UNREACHABLE}}));mount.append(box);
  }
  const box=node(d,'section',null,{class:'psr2-card'});
  box.append(node(d,'h2','Local state wording examples (not backend contract)'),sectionDiagnostics(d,{diagnosticViews:{TCP_RESET:diagnostic({coverage:'insufficient_evidence',count:null}),DNS_FAILURE:diagnostic({coverage:'inconclusive',count:null}),ICMP_UNREACHABLE:diagnostic(null)}}));mount.append(box);
 }else mount.append(reportPreview(d,raw,syntheticContext,()=>window.print()));
}
for(const id of ['fixture','component','fail'])by(id).addEventListener('change',show);
by('theme').addEventListener('click',()=>{const dark=d.documentElement.dataset.theme==='dark';d.documentElement.dataset.theme=dark?'light':'dark';by('theme').textContent=dark?'Switch to dark theme':'Switch to light theme'});
show();
