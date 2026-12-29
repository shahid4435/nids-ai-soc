// A run ID is server data. In every request path the dashboard builds, it must stay one
// path segment, and a real run ID must be sent unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('./static/app.js',import.meta.url),'utf8');
const cut=source.indexOf("document.querySelectorAll('[data-icon]').forEach");
assert(cut>0,'the start-up section of app.js was not found');

const REAL='0123456789abcdef0123456789abcdef';
const ENCODABLE=['a/b','../../bootstrap','a?format=json','a#b','a b','a%2Fb','a&incident_id=x','\u00e4','...'];
const NOT_A_SEGMENT=['','.','..','\ud800'];
const REJECTED='%EF%BF%BD';
const reply=(body,status=200)=>({ok:status>=200&&status<300,status,json:async()=>body,headers:{get:()=>null}});

// The real dashboard code without its start-up section, on a minimal page, with a fetch that records.
function dashboard(answer=()=>reply({})){
  class Element{
    constructor(){
      this.children=[];this.dataset={};this.style={};this.value='';this.open=false;this.text='';
      this.classList={add(){},remove(){},toggle(){}};
    }
    append(...items){this.children.push(...items);}
    replaceChildren(...items){this.children=items;this.text='';}
    remove(){}
    set textContent(value){this.children=[];this.text=String(value);}
    get textContent(){return this.text+this.children.map(item=>item instanceof Element?item.textContent:String(item)).join('');}
    setAttribute(){} removeAttribute(){} addEventListener(){} close(){this.open=false;} focus(){}
  }
  const nodes=new Map(),requested=[];
  const document={
    getElementById(id){if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);},
    querySelectorAll:()=>[],createElement:()=>new Element(),activeElement:null,
  };
  const context=vm.createContext({
    document,Node:Element,AbortController,structuredClone,URLSearchParams,console,
    location:{hash:''},history:{replaceState(){}},setTimeout:()=>0,clearTimeout(){},
    crypto:{randomUUID:()=>'synthetic-id'},
    fetch:async path=>{requested.push(path);return answer(path);},
  });
  vm.runInContext(source.slice(0,cut)+`
    renderOverview=()=>{};renderSystem=()=>{};u03Sync=()=>{};render=()=>{};
    globalThis.qa={state,authenticatedRequest,poll,runPath,runSegment};`,context);
  const q=context.qa;
  Object.assign(q.state,{user:{username:'synthetic-a',role:'analyst'},token:'synthetic-token',connected:true});
  return {q,requested};
}

// What the browser makes of the path: dot segments are resolved, the query and the fragment are split off.
function resolved(path){
  const address=new URL('/api/'+path,'http://127.0.0.1');
  return {parts:address.pathname.split('/').slice(1),search:address.search,hash:address.hash};
}

test('a real run ID is sent unchanged',()=>{
  const {q}=dashboard();
  assert.equal(q.runPath(REAL,'',null),'runs/'+REAL);
  assert.equal(q.runPath(REAL,'status',null),'runs/'+REAL+'/status');
  assert.equal(q.runPath(REAL,'report','incident-1',{format:'json'}),
    'runs/'+REAL+'/report?format=json&incident_id=incident-1');
});

test('any other value is still one path segment when the browser resolves the address',()=>{
  const {q}=dashboard();
  for(const id of [...ENCODABLE,...NOT_A_SEGMENT]){
    const {parts,search,hash}=resolved(q.runPath(id,'report',null,{format:'json'}));
    assert.deepEqual([parts.length,parts[0],parts[1],parts[3]],[4,'api','runs','report'],JSON.stringify(id));
    assert.notEqual(parts[2],'',JSON.stringify(id));
    assert.equal(search,'?format=json',JSON.stringify(id));
    assert.equal(hash,'',JSON.stringify(id));
  }
});

test('an encoded value decodes back to the same ID',()=>{
  const {q}=dashboard();
  for(const id of ENCODABLE)assert.equal(decodeURIComponent(q.runSegment(id)),id);
});

test('a value that cannot be one segment becomes a segment that is not a run ID',()=>{
  const {q}=dashboard();
  for(const id of NOT_A_SEGMENT)assert.equal(q.runSegment(id),REJECTED,JSON.stringify(id));
  assert.doesNotMatch(REJECTED,/^[0-9a-f]{32}$/);
});

test('the status poll sends the run ID as one segment',async()=>{
  for(const [id,path] of [[REAL,'/api/runs/'+REAL+'/status'],['a/b','/api/runs/a%2Fb/status']]){
    const {q,requested}=dashboard(()=>reply({run_id:id,status:'failed',error:'synthetic'}));
    Object.assign(q.state,{runs:[{run_id:id,capture:'cap',status:'running'}],selected:id});
    await q.poll(id);
    assert.deepEqual(requested,[path]);
  }
});

test('a refused read of the selected run clears the selection',async()=>{
  for(const id of [REAL,'a/b','..']){
    for(const [action,incident] of [['status',null],['',null],['','incident-1']]){
      const {q}=dashboard(()=>reply({message:'synthetic'},403));
      Object.assign(q.state,{runs:[{run_id:id,capture:'cap'}],selected:id});
      await assert.rejects(q.authenticatedRequest('/api/'+q.runPath(id,action,incident)),{status:403});
      assert.equal(q.state.selected,null,JSON.stringify([id,action,incident]));
    }
  }
});

test('a refused read of another run keeps the selection',async()=>{
  for(const [selected,path] of [['ab','/api/runs/abc/status'],['ab','/api/runs/a/status'],['ab','/api/runs/abc'],
    ['a/b','/api/runs/a/b/status'],['a/b','/api/runs/a%2Fbc']]){
    const {q}=dashboard(()=>reply({message:'synthetic'},403));
    Object.assign(q.state,{selected});
    await assert.rejects(q.authenticatedRequest(path),{status:403});
    assert.equal(q.state.selected,selected,JSON.stringify([selected,path]));
  }
});
