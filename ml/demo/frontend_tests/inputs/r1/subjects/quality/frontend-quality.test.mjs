import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {visibleReport,printSession,updateScrollableTables} from './frontend-quality.mjs';
class FakeWrap{
  constructor(w,s){this.clientWidth=w;this.scrollWidth=s;this.attrs=new Map();this.dataset={};}
  hasAttribute(k){return this.attrs.has(k);} setAttribute(k,v){this.attrs.set(k,v);} removeAttribute(k){this.attrs.delete(k);}
}
function fixture(){
  const classes=new Set();
  const details=[{open:false,querySelector:()=>null},{open:true,querySelector:()=>null},{open:false,querySelector:()=>({})}];
  const report={closest:()=>null,querySelectorAll:()=>details};
  const page={hidden:false,closest:()=>null,querySelector:()=>report};
  const doc={getElementById:()=>page,body:{classList:{add:x=>classes.add(x),remove:x=>classes.delete(x)}}};
  return {doc,page,report,details,classes};
}
test('print uses only a currently visible report',()=>{
  const {doc,page,report,classes}=fixture();assert.equal(visibleReport(doc),report);
  page.hidden=true;assert.equal(visibleReport(doc),null);assert.equal(printSession(doc).begin(),false);assert.equal(classes.size,0);
});
test('print expands supporting details but not duplicate original markdown',()=>{
  const {doc,details,classes}=fixture();const p=printSession(doc);assert(p.begin());
  assert.deepEqual(details.map(d=>d.open),[true,true,false]);assert(classes.has('quality-print-report'));assert(p.begin());
  p.end();assert.deepEqual(details.map(d=>d.open),[false,true,false]);assert.equal(classes.size,0);
});
test('overflowing tables get keyboard access, normal-width tables do not',()=>{
  const a=new FakeWrap(100,200),b=new FakeWrap(200,200),doc={querySelectorAll:()=>[a,b]};
  updateScrollableTables(doc);assert.equal(a.attrs.get('tabindex'),'0');assert.equal(a.attrs.get('role'),'region');assert(!b.hasAttribute('tabindex'));
  a.clientWidth=200;updateScrollableTables(doc);assert(!a.hasAttribute('tabindex'));assert(!a.hasAttribute('role'));
});
test('existing table semantics remain unchanged',()=>{
  const a=new FakeWrap(100,200);a.setAttribute('tabindex','-1');a.setAttribute('role','region');a.setAttribute('aria-label','Existing');
  const doc={querySelectorAll:()=>[a]};updateScrollableTables(doc);a.clientWidth=200;updateScrollableTables(doc);
  assert.equal(a.attrs.get('tabindex'),'-1');assert.equal(a.attrs.get('aria-label'),'Existing');
});
test('responsive breakpoints and scoped print rules present',()=>{
 const css=readFileSync(new URL('./frontend-quality.css',import.meta.url),'utf8');
 for(const rule of ['max-width:1024px','max-width:767px','max-width:520px','prefers-reduced-motion:reduce','@media print','body.quality-print-report','display:table-header-group','overflow-wrap:anywhere'])assert(css.includes(rule),rule);
});
test('nested hidden report cannot be printed',()=>{
  const {doc,report}=fixture();report.closest=()=>({hidden:true});assert.equal(visibleReport(doc),null);
});
