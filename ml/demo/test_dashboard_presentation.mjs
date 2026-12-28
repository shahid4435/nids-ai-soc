import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const source=readFileSync(new URL('./static/app.js',import.meta.url),'utf8');
const html=readFileSync(new URL('./static/index.html',import.meta.url),'utf8');
const css=readFileSync(new URL('./static/style.css',import.meta.url),'utf8');
const block=source.split('// U03 fixture presentation — start\n')[1]?.split('// U03 fixture presentation — end')[0];
assert.ok(block,'U03 fixture block exists');
// Pure fixture logic; no fetch, browser, backend, capture, or real data.
const api=vm.runInNewContext(block+'\n({U03_FIXTURES,U03_DIAGNOSTICS,U03_SCENARIOS,u03Fresh,u03Access,u03Controls,u03Status,u03Action,u03ChooseScenario,u03DiagnosticView,u03Count,u03Duration,u03Reason,u03ScenarioKeys})',{});
const analyst={role:'analyst',username:'synthetic-analyst'};
const viewer={role:'viewer',username:'synthetic-viewer'};
const admin={role:'admin',username:'synthetic-admin'};
const permit=api.u03Access(analyst,'fixture-token',true,false);
const fresh=(scenario='idle',interfaceId='if_local_1')=>({...api.u03Fresh(),scenario,interfaceId});
const plain=x=>JSON.parse(JSON.stringify(x));
const run='3'.repeat(32);

test('real controls unavailable; fixture content clearly separated',()=>{
  assert.match(html,/id="u03-real-interface" disabled/);
  assert.match(html,/type="button" disabled>Start monitoring/);
  assert.match(html,/type="button" disabled>Stop monitoring/);
  assert.match(html,/Design verification only/);
  assert.match(html,/script src="\/theme\.js"/);
  assert.match(css,/\.u03-monitoring/);
  assert.doesNotMatch(block,/\b(?:fetch|XMLHttpRequest|WebSocket)\s*\(/);
  assert.doesNotMatch(block,/\bstate\.(selected|selectedIncident|runs|view)\s*=/);
});
test('role, authentication, connection and busy gates',()=>{
  for(const [u,t,c,b] of [[viewer,'t',true,false],[analyst,null,true,false],[null,'t',true,false],[analyst,'t',false,false],[analyst,'t',true,true],[{role:'unknown'},'t',true,false]])
    assert.equal(api.u03Access(u,t,c,b).writable,false);
  assert.equal(api.u03Access(admin,'t',true,false).writable,true);
  assert.equal(api.u03Access(analyst,'t',true,false).writable,true);
});
test('idle requires allowed interface; synthetic Start is single-admission',()=>{
  assert.equal(api.u03Controls(fresh('idle',''),analyst,permit).canStart,false);
  assert.equal(api.u03Controls(fresh('idle','forged'),analyst,permit).canStart,false);
  const p=fresh(); assert.equal(api.u03Controls(p,analyst,permit).canStart,true);
  const starting=api.u03Action(p,'start',analyst,permit);
  assert.equal(starting.scenario,'starting');
  assert.equal(api.u03Controls(starting,analyst,permit).canStart,false);
  assert.equal(api.u03Action(starting,'start',analyst,permit),starting);
  assert.equal(api.u03Action(starting,'advance',analyst,permit).scenario,'running');
});
test('Stop, stopping and terminal snapshots',()=>{
  const stopping=api.u03Action(fresh('running'),'stop',analyst,permit);
  assert.equal(stopping.scenario,'stopping');
  assert.equal(api.u03Controls(stopping,analyst,permit).canStop,false);
  const stopped=api.u03Action(stopping,'advance',analyst,permit);
  assert.equal(stopped.scenario,'stopped');
  assert.equal(api.u03Controls(stopped,analyst,permit).canStop,false);
  assert.equal(api.u03Controls(stopped,analyst,permit).canStart,true);
});
for(const name of Object.keys(api.U03_SCENARIOS)){
  test('scenario snapshot: '+name,()=>{
    const p=fresh(name);const env=api.u03Status(p,analyst);
    assert.equal(env.schema_version,'monitoring-status-v1');
    const c=api.u03Controls(p,analyst,permit);
    assert.equal(c.canStart,env.capability==='available'&&env.can_start===true&&!name.startsWith('viewer_'));
    assert.equal(c.canStop,env.session?.can_stop===true&&!name.startsWith('viewer_'));
    if(env.session){
      assert.equal(env.session.window_seconds,120);
      assert.ok([0,1].includes(env.session.queue_depth));
      assert.equal(env.session.queue_capacity,1);
    }
  });
}
test('capture versus analysis state and queue capacity',()=>{
  const busy=api.u03Status(fresh('analysis_busy'),analyst).session;
  assert.equal(busy.state,'running');assert.equal(busy.recent_windows[0].analysis_status,'running');assert.equal(busy.queue_depth,0);
  const paused=api.u03Status(fresh('paused_backlog'),analyst).session;
  assert.equal(paused.state,'paused');assert.equal(paused.queue_depth,1);assert.equal(paused.completed_window_count,2);
  assert.deepEqual(plain(paused.recent_windows.map(w=>w.analysis_status)),['queued','running']);
});
test('unknown measurements, known zero and unknown reasons remain distinct',()=>{
  assert.equal(api.u03Count(null),'Unavailable');assert.equal(api.u03Count(undefined),'Unavailable');assert.equal(api.u03Count(0),'0');
  assert.equal(api.u03Duration(null),'Unavailable');assert.equal(api.u03Duration(0),'0 s');
  assert.equal(api.u03Reason('<untrusted path>'),'Reason unavailable');
  assert.equal(api.u03Status(fresh('interrupted_reconnect'),analyst).session.elapsed_seconds,null);
});
test('viewer sees only owned or filtered snapshots and cannot mutate',()=>{
  const access=api.u03Access(viewer,'t',true,false);
  assert.deepEqual(plain(api.u03ScenarioKeys(viewer)),['viewer_owned_status','viewer_filtered_status']);
  let p=fresh('viewer_owned_status');
  assert.equal(api.u03Controls(p,viewer,access).interfaces.length,0);
  for(const action of ['start','stop','advance'])assert.equal(api.u03Action(p,action,viewer,access),p);
  p=api.u03Action(p,'open',viewer,access);assert.equal(p.selectedRun,run);
  const filtered=api.u03ChooseScenario(p,'viewer_filtered_status',viewer,access);
  assert.equal(filtered.selectedRun,null);assert.equal(api.u03Status(filtered,viewer).session,null);
});
test('explicit open, selection preservation on reconnect snapshot, no auto-start',()=>{
  let p=fresh('running');
  assert.equal(p.selectedRun,null);
  p=api.u03Action(p,'open',analyst,permit);assert.equal(p.selectedRun,run);
  const interrupted=api.u03ChooseScenario(p,'interrupted_reconnect',analyst,permit);
  assert.equal(interrupted.selectedRun,run);assert.equal(interrupted.scenario,'interrupted_reconnect');
  assert.equal(api.u03Action(interrupted,'start',analyst,permit),interrupted);
  const offline=api.u03Access(analyst,'t',false,false);
  assert.equal(api.u03Action(p,'stop',analyst,offline),p);
});
for(const [name,label,expected] of [
  ['resets_complete','Complete coverage',1],['zero_resets','Complete coverage',0],
  ['partial_with_exclusions','Partial coverage',1],['empty_capture','Empty capture',0],
  ['unavailable','Unavailable',null],['evidence_failure','Evidence verification failed',null]
]){
  test('diagnostic snapshot: '+name,()=>{
    const v=api.u03DiagnosticView(api.U03_DIAGNOSTICS[name].body,run);
    assert.equal(v.label,label);assert.equal(v.coverage?.reset_count??null,expected);
    if(expected===null){assert.equal(v.records.length,0);assert.equal(v.next,null);}
  });
}
test('canonical reference and original nanosecond string preserved',()=>{
  const v=api.u03DiagnosticView(api.U03_DIAGNOSTICS.resets_complete.body,run);
  assert.equal(v.records[0].packet_ref,'capture:sha256:'+'a'.repeat(64)+'#packet=2');
  assert.equal(v.records[0].timestamp_epoch_ns,'1767225600123456789');
  assert.equal(typeof v.records[0].timestamp_epoch_ns,'string');
  assert.equal(v.records[0].timestamp_resolution_ns,1);
});
test('mismatched run and invalid evidence fail closed',()=>{
  const body=plain(api.U03_DIAGNOSTICS.resets_complete.body);
  assert.equal(api.u03DiagnosticView(body,'4'.repeat(32)).coverage,null);
  assert.equal(api.u03DiagnosticView(body,null).records.length,0);
  body.records[0].packet_ref='capture:sha256:'+'b'.repeat(64)+'#packet=2';
  assert.equal(api.u03DiagnosticView(body,run).label,'Evidence verification failed');
  assert.equal(api.u03DiagnosticView(body,run).records.length,0);
});
test('invalid coverage equations, counts and precision fail closed',()=>{
  for(const mutate of [
    b=>b.coverage.reset_count=4,
    b=>b.coverage.total_records=8,
    b=>b.coverage.completeness='empty',
    b=>b.records[0].timestamp_epoch_ns=1767225600123456789,
    b=>b.next_after_ordinal=5
  ]){
    const body=plain(api.U03_DIAGNOSTICS.resets_complete.body);mutate(body);
    const v=api.u03DiagnosticView(body,run);assert.equal(v.coverage,null);assert.equal(v.records.length,0);
  }
});
