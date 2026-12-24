import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('./static/app.js',import.meta.url),'utf8');
const audit={run_id:'old',capture:'auth:journal',status:'ready',report_id:'saved',stages:[]};
const network={run_id:'network',capture:'ftp-validation',status:'ready'};
const label='Historical Platform Authentication Audit';

class Element {
  children=[];
  dataset={};
  append(...nodes){this.children.push(...nodes);}
  replaceChildren(...nodes){this.children=nodes;}
  setAttribute(key,value){this[key]=value;}
  addEventListener(){}
  toString(){return this.children.join(' ');}
}

function dashboard(){
  const nodes=new Map();
  const document={
    createElement:()=>new Element(),createElementNS:()=>new Element(),querySelectorAll:()=>[],
    getElementById(id){
      if(!nodes.has(id))nodes.set(id,new Element());
      return nodes.get(id);
    }
  };
  // Load the actual view functions without binding listeners or starting HTTP.
  const script=source.slice(0,source.indexOf("document.querySelectorAll('[data-icon]')"));
  return vm.runInNewContext(script+'\n({state,initialRun,renderOverview,renderAudit,$})',
    {Node:Element,document,URLSearchParams});
}

test('audit-only workspace has no default network analysis',()=>{
  const {initialRun,state,renderOverview,$}=dashboard();
  state.runs=[audit];
  assert.equal(initialRun(state.runs),undefined);
  renderOverview();
  assert.match(String($('attention')),/No network analyses yet/);
  assert.ok(String($('runs')).includes(label));
  assert.equal($('alert-count').textContent,'—');
});

test('default selection skips newer audits but accepts explicit history links',()=>{
  const {initialRun}=dashboard();
  const runs=[audit,network];
  assert.equal(initialRun(runs),network);
  assert.equal(initialRun(runs,'old'),audit);
  assert.equal(initialRun(runs,'missing'),undefined);
});

test('opened audit shows records and downloads without operational counts or writes',()=>{
  const {state,renderOverview,renderAudit,$}=dashboard();
  state.selected=audit.run_id;
  state.runs=[audit,network];
  state.view={job:audit,incidents:[],reviews:[],sidecars:{},capture_evidence:{
    source_kind:'web_auth',capture:{capture_id:'record'},records:[],summary:{rule_alerts:9}}};
  renderOverview();
  renderAudit();
  assert.equal($('metrics').children.length,0);
  assert.equal($('alert-count').textContent,'—');
  assert.ok(String($('page-evidence')).includes(label));
  assert.doesNotMatch(String($('page-review')),/Record judgment|Review & record/i);
  assert.doesNotMatch(String($('page-report')),/Generate|Verify current/);
  assert.equal($('page-report').children.filter(n=>n.href?.includes('/report?')).length,2);
});
