// The monitoring status decides whether Start and Stop are offered. The service never offers
// both. A status that does is not trusted: both controls stay off and the screen says why.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('./static/app.js',import.meta.url),'utf8');
const cut=source.indexOf("document.querySelectorAll('[data-icon]').forEach");
assert(cut>0,'the start-up section of app.js was not found');
const exported='return {mountMonitoringUI};';
assert.equal(source.split(exported).length,2,'the monitoring module must end with one "'+exported+'"');

const SESSION='0123456789abcdef0123456789abcdef';
const INTERFACES={schema_version:'interfaces-v1',unavailable_reason:null,interfaces:[{id:'if_local_1',label:'Local'}]};
const IDLE={schema_version:'monitoring-status-v1',capability:'available',unavailable_reason:null,can_start:true,session:null};
const session=values=>({session_id:SESSION,interface_id:'if_local_1',state:'running',recent_windows:[],...values});
const RUNNING={...IDLE,can_start:false,session:session({can_stop:true})};
const STOPPED={...IDLE,session:session({can_stop:false,state:'stopped'})};
const BOTH={...IDLE,session:session({can_stop:true})};

// The real monitoring code of the dashboard, with its private parts handed out for the test.
function monitoring(){
  const element=()=>({dataset:{},append(){},replaceChildren(){},setAttribute(){},addEventListener(){}});
  const context=vm.createContext({
    document:{getElementById:element,createElement:element,querySelectorAll:()=>[]},
    Node:Object,URLSearchParams,AbortController,structuredClone,console,
    setTimeout:()=>1,clearTimeout(){},crypto:{randomUUID:()=>'synthetic-request'},
  });
  const code=source.slice(0,cut).replace(exported,
    'return {mountMonitoringUI,parseStatus,createMonitoringClient,createMonitoringController};');
  vm.runInContext(code+'\nglobalThis.qa={fixtures:U03_FIXTURES,...compatibilityMonitoring};',context);
  return context.qa;
}

// A controller on the real client, connected to a service that answers with the given status.
async function connected(status,afterStop=STOPPED){
  const q=monitoring(),sent=[];
  const client=q.createMonitoringClient(async({path,method})=>{
    sent.push(method+' '+path);
    if(path==='/api/monitoring/interfaces')return {status:200,body:INTERFACES};
    if(path==='/api/monitoring/status')return {status:200,body:status};
    return {status:200,body:path.endsWith('/stop')?afterStop:RUNNING};
  });
  const controller=q.createMonitoringController({client});
  await controller.connect();
  sent.length=0;
  return {controller,sent};
}

test('every built-in example status keeps the flags the service sent',()=>{
  const q=monitoring();let checked=0;
  for(const [name,example] of Object.entries(q.fixtures)){
    const body=example?.body;
    if(body?.schema_version!=='monitoring-status-v1')continue;
    const status=q.parseStatus(body),available=body.capability==='available';
    assert.equal(status.canStart,available&&body.can_start===true,name);
    assert.equal(status.canStop,available&&body.session?.can_stop===true,name);
    assert.equal(status.unavailableReason,body.unavailable_reason??null,name);
    assert.equal(status.canStart&&status.canStop,false,name);
    checked++;
  }
  assert(checked>=10,'only '+checked+' example statuses were found');
});

test('a status that offers Start and Stop together switches both off and says why',()=>{
  const status=monitoring().parseStatus(BOTH);
  assert.equal(status.canStart,false);
  assert.equal(status.canStop,false);
  assert.match(status.unavailableReason,/Start and Stop were offered together/);
  assert.deepEqual([status.capability,status.captureState,status.sessionId],['available','running',SESSION]);
});

test('both stay off when the doubled offer has no usable session ID',()=>{
  for(const session_id of ['',null,undefined,7]){
    const status=monitoring().parseStatus({...BOTH,session:{...BOTH.session,session_id}});
    assert.deepEqual([status.canStart,status.canStop],[false,false],String(session_id));
    assert.match(status.unavailableReason,/Start and Stop/,String(session_id));
  }
});

test('an unavailable service keeps its own reason, whatever flags it sends',()=>{
  const status=monitoring().parseStatus({...BOTH,capability:'unavailable',unavailable_reason:'synthetic reason'});
  assert.deepEqual([status.canStart,status.canStop,status.unavailableReason],[false,false,'synthetic reason']);
});

test('flags that are not exactly true are not an offer',()=>{
  const q=monitoring();
  for(const value of [1,'true',null,undefined,{}]){
    const start=q.parseStatus({...BOTH,can_start:value});
    assert.deepEqual([start.canStart,start.canStop,start.unavailableReason],[false,true,null],'can_start '+String(value));
    const stop=q.parseStatus({...BOTH,session:{...BOTH.session,can_stop:value}});
    assert.deepEqual([stop.canStart,stop.canStop,stop.unavailableReason],[true,false,null],'can_stop '+String(value));
  }
});

test('with a doubled offer the controller sends neither Start nor Stop',async()=>{
  const {controller,sent}=await connected(BOTH);
  assert.equal(controller.selectInterface('if_local_1'),false);
  assert.equal(await controller.start(),false);
  assert.equal(await controller.stop(),false);
  assert.deepEqual(sent,[]);
  assert.match(controller.snapshot().status.unavailableReason,/Start and Stop/);
  controller.disconnect();
});

test('a valid idle status still sends Start',async()=>{
  const {controller,sent}=await connected(IDLE);
  assert.equal(controller.selectInterface('if_local_1'),true);
  assert.equal(await controller.start(),true);
  assert.deepEqual(sent,['POST /api/monitoring/sessions']);
  controller.disconnect();
});

test('a valid running status still sends Stop',async()=>{
  const {controller,sent}=await connected(RUNNING);
  assert.equal(await controller.start(),false);
  assert.equal(await controller.stop(),true);
  assert.deepEqual(sent,['POST /api/monitoring/sessions/'+SESSION+'/stop']);
  controller.disconnect();
});
