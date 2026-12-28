import test from 'node:test';
import assert from 'node:assert/strict';
import {mountPcapPanel} from './pcap-ui.mjs';
import {createMockTransport} from './pcap-mock.mjs';
class FakeElement{
  constructor(){this.listeners={};this.disabled=false;this.textContent='';this.value='';this.classes=new Set();
    this.classList={add:x=>this.classes.add(x),remove:x=>this.classes.delete(x),toggle:(x,b)=>b?this.classes.add(x):this.classes.delete(x)};
  }
  addEventListener(name,fn){this.listeners[name]=fn;}
  fire(name,extra={}){return this.listeners[name]?.({target:this,preventDefault(){},...extra});}
}
function mount(){
  const nodes=new Map();const root={innerHTML:'',querySelector(q){if(!nodes.has(q))nodes.set(q,new FakeElement());return nodes.get(q);}};
  const mock=createMockTransport({stepMs:0}),opened=[];
  const c=mountPcapPanel(root,{transport:mock.transport,fixtureMode:true,navigate:id=>opened.push(id)});
  const q=id=>root.querySelector('#pcap-'+id);
  return {root,q,c,mock,opened};
}
const analyst={authenticated:true,principal:'fixture',role:'analyst'};
const sample={name:'synthetic.pcap',size:8};
test('UI selection event renders filename, enables upload, then separates analysis and navigation',async()=>{
  const {q,c,opened,root}=mount();
  assert.match(root.innerHTML,/role="status" aria-live="polite"/);assert.match(root.innerHTML,/type="file"/);
  assert(q('upload').disabled);c.setContext(analyst);q('file').files=[sample];q('file').fire('change');
  assert.match(q('name').textContent,/synthetic.pcap/);assert.equal(q('upload').disabled,false);
  assert(q('analyze').disabled);await q('upload').fire('click');assert.equal(q('up-progress').value,100);
  assert.equal(q('run-progress').value,0);assert(q('open').disabled);assert.equal(q('analyze').disabled,false);
  await q('analyze').fire('click');assert.equal(q('open').disabled,false);q('open').fire('click');
  assert.deepEqual(opened,[q('run').textContent]);
});
test('UI drag and drop, failure, retry, cancellation and role cleanup',async()=>{
  const {q,c,mock}=mount();c.setContext(analyst);
  let prevented=false;q('drop').fire('dragover',{preventDefault(){prevented=true;}});assert(prevented);assert(q('drop').classes.has('dragging'));
  q('drop').fire('drop',{dataTransfer:{files:[sample]}});assert(!q('drop').classes.has('dragging'));assert.equal(q('upload').disabled,false);
  mock.failNext('upload');await q('upload').fire('click');assert.match(q('status').textContent,/Simulated request failure/);
  assert.equal(q('retry').disabled,false);
  const pending=q('retry').fire('click');assert.equal(q('cancel').disabled,false);q('cancel').fire('click');await pending;
  assert.match(q('status').textContent,/Interrupted/);await q('retry').fire('click');assert.equal(q('up-progress').value,100);
  c.setContext({...analyst,role:'viewer'});assert(q('file').disabled);assert(q('analyze').disabled);
  assert.equal(q('source').textContent,'Unavailable');
});
test('UI oversized selection and multi-file drop rejected without transport activity',()=>{
  const {q,c,mock}=mount();c.setContext(analyst);q('file').files=[{name:'large.pcap',size:16*1024*1024+1}];q('file').fire('change');
  assert.match(q('status').textContent,/16 MiB/);assert(q('upload').disabled);
  q('drop').fire('drop',{dataTransfer:{files:[sample,sample]}});assert(q('upload').disabled);assert.equal(mock.requests.length,0);
});
