// The Alerts page shows what the experimental packet rules reported for the selected run.
// These tests run the real panel code from app.js against a small stand-in for the page.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const source = readFileSync(new URL('./static/app.js', import.meta.url), 'utf8');

function between(start, end) {
  const from = source.indexOf(start);
  assert.notEqual(from, -1, `${start} not found`);
  const to = source.indexOf(end, from);
  assert.notEqual(to, -1, `${end} not found after ${start}`);
  return source.slice(from, to);
}

// Stand-ins for the page helpers: a node is its tag, attributes and children.
const el = (tag, attrs = {}, ...children) => ({tag, attrs, children: children.flat(Infinity).filter(child => child !== null && child !== undefined)});
const helpers = {
  el,
  tag: (text, kind = '') => el('span', {class: 'tag ' + kind}, text),
  panel: (title, ...children) => el('div', {class: 'panel'}, el('h2', {}, title), ...children),
  table: (headers, rows) => el('table', {}, headers.map(text => el('th', {}, text)), rows.map(row => el('tr', {}, row.map(cell => el('td', {}, cell))))),
  human: text => String(text ?? 'Not recorded').replaceAll('_', ' '),
  severity: value => value === null || value === undefined ? 'Not assessed' : String(value),
};
const text = node => typeof node === 'object' ? node.children.map(text).join(' ') : String(node);
const all = (node, tag) => typeof node !== 'object' ? [] : [...(node.tag === tag ? [node] : []), ...node.children.flatMap(child => all(child, tag))];

function page(view, {web = false, events = []} = {}) {
  const names = [...Object.keys(helpers), 'state', 'webEvidence', 'captureEvidence'];
  const body = between('const networkRules={', 'function ruleName(row){') + between('function noIncidentReason(){', 'function incidentPicker(){')
    + 'return {networkPanel, networkFindings, networkThreshold, networkTime, noIncidentReason};';
  return new Function(...names, body)(...Object.values(helpers), {view}, () => web, () => ({events}));
}

const SECOND = 1_000_000_000;
const CAPTURE = 'capture:sha256:' + 'a'.repeat(64);
const settings = {
  N03: {rule_version: '1', enabled: true, min_ports: 20, window_ns: 10 * SECOND},
  N04: {rule_version: '1', enabled: true, min_packets: 1000, window_ns: SECOND},
  HOST_SWEEP: {rule_version: '1', enabled: true, min_hosts: 20, window_ns: 10 * SECOND},
  CONNECTION_RATE: {rule_version: '1', enabled: true, min_connections: 20, window_ns: 10 * SECOND},
};
const scan = {
  rule_id: 'N03', detection_type: 'port_scan', source: {ip: '192.0.2.10', port: null}, destination: {ip: '192.0.2.20', port: null},
  protocol: 'TCP', observed_value: 20, threshold: {metric: 'distinct_destination_ports', unit: 'ports', value: 20, window_ns: 10 * SECOND},
  window_end_ns: 1767225600019000000, evidence_refs: Array.from({length: 20}, (_, index) => `${CAPTURE}#packet=${2 * index + 1}`),
  status: 'NEEDS_REVIEW', severity: null, limitations: ['Analyst review is required.'],
};
function verified(candidates = []) {
  const outcome = (status, checked, skipped, found = [], limitations = []) => ({status, evaluated_count: checked, excluded_count: skipped, candidates: found, limitations});
  return {network_review: {status: 'verified', review: {configuration: {rules: settings}, outcomes: {
    CONNECTION_RATE: outcome('insufficient_evidence', 0, 80, [], ['Packet evidence cannot establish confirmed connection starts.']),
    HOST_SWEEP: outcome('partial', 40, 40), N03: outcome('partial', 40, 40, candidates), N04: outcome('evaluated', 80, 0),
  }}}};
}

test('a port scan finding is shown with its endpoints, count, time and packets', () => {
  const panel = page(verified([scan])).networkPanel(), words = text(panel);
  for (const expected of ['Experimental network rules', '1 finding to review', 'Port scan', '192.0.2.10', '→ 192.0.2.20', 'TCP',
    '20 different ports within 10 s', 'Threshold reached at 2026-01-01 00:00:00.019 UTC', '20 packets · number 1 to 39',
    'Requires review', 'Severity: Not assessed', 'not an alert or an incident', 'not tuned on real traffic'])
    assert.ok(words.includes(expected), `"${expected}" missing from: ${words}`);
  const [findings, rules] = all(panel, 'table');
  assert.equal(all(findings, 'tr').length, 1);
  assert.equal(all(rules, 'tr').length, 4);
});

test('every rule is listed with its threshold, result and the packets it checked', () => {
  const [, rules] = all(page(verified([scan])).networkPanel(), 'table');
  const rows = Object.fromEntries(all(rules, 'tr').map(row => [text(row.children[0]).split(' ').at(-1), row.children.map(text)]));
  assert.deepEqual(Object.keys(rows).sort(), ['CONNECTION_RATE', 'HOST_SWEEP', 'N03', 'N04']);
  assert.equal(rows.N03[1], '20 different ports within 10 s');
  assert.equal(rows.N04[1], '1,000 packets within 1 s');
  assert.match(rows.N03[2], /Checked.*1 finding/);
  assert.equal(rows.N04[2], 'Checked');
  assert.equal(rows.N03[3], '40 of 80');
  assert.match(rows.CONNECTION_RATE[2], /Cannot run on packets alone/);
  assert.match(rows.CONNECTION_RATE[4], /cannot establish confirmed connection starts/);
});

test('a rule with no packet of the kind it counts is not described as unable to run', () => {
  const view = verified();
  view.network_review.review.outcomes.STEALTH_SCAN = {status: 'insufficient_evidence', evaluated_count: 0, excluded_count: 80, candidates: [], limitations: []};
  view.network_review.review.outcomes.SOMETHING_NEW = {status: 'surprising', evaluated_count: 0, excluded_count: 80, candidates: [], limitations: []};
  const [rules] = all(page(view).networkPanel(), 'table');
  const rows = Object.fromEntries(all(rules, 'tr').map(row => [text(row.children[0]).split(' ').at(-1), row.children.map(text)]));
  assert.equal(rows.STEALTH_SCAN[2], 'No matching packets');
  assert.equal(rows.STEALTH_SCAN[3], '0 of 80');
  assert.match(rows.CONNECTION_RATE[2], /Cannot run on packets alone/);
  assert.equal(rows.SOMETHING_NEW[2], 'Unavailable');
});

test('no finding is never worded as a clean capture', () => {
  const words = text(page(verified()).networkPanel());
  assert.ok(words.includes('No rule reported a finding at these thresholds. This does not establish benign traffic.'), words);
  assert.ok(!words.includes('to review'), words);
});

test('a missing, failed or unverified review shows no results and says it is not a clean result', () => {
  for (const [view, reason] of [[{}, /saved before these rules were connected/], [{network_review: null}, /saved before/],
    [{network_review: {status: 'unavailable'}}, /could not run on this capture/],
    [{network_review: {status: 'unverified'}}, /could not be verified against the retained capture/],
    [{network_review: {status: 'verified-ish', review: verified([scan]).network_review.review}}, /could not be verified/]]) {
    const panel = page(view).networkPanel(), words = text(panel);
    assert.match(words, reason);
    assert.ok(words.includes('This is not a clean result.'), words);
    assert.equal(all(panel, 'table').length, 0);
    assert.equal(page(view).networkFindings(), null);
  }
});

test('the panel is left out for the read-only authentication audit and before a view is loaded', () => {
  assert.equal(page(verified([scan]), {web: true}).networkPanel(), null);
  assert.equal(page(null).networkPanel(), null);
});

test('the no-incident explanation points at findings and never calls the traffic benign', () => {
  const unsupported = [{event_type: 'unsupported_traffic'}];
  const found = page(verified([scan]), {events: unsupported}).noIncidentReason();
  assert.match(found, /reported 1 finding to review, listed under “Experimental network rules” on the Alerts page/);
  assert.match(found, /candidates, not incidents/);
  const none = page(verified(), {events: unsupported}).noIncidentReason();
  assert.match(none, /experimental network rules reported no finding at their thresholds/);
  assert.match(none, /not classified as benign/);
  assert.match(page({network_review: {status: 'unavailable'}}, {events: unsupported}).noIncidentReason(), /outside the current rule coverage/);
  assert.match(page(verified()).noIncidentReason(), /Absence of an alert does not establish benign traffic/);
});

test('malformed values are shown as unavailable instead of breaking the page', () => {
  const tools = page(verified());
  assert.equal(tools.networkThreshold('N03', {enabled: false, rule_version: '1'}), 'Off');
  assert.equal(tools.networkThreshold('UNKNOWN', {enabled: true}), 'Off');
  assert.equal(tools.networkTime('not a number'), 'Not recorded');
  assert.equal(tools.networkTime(1e40), 'Not recorded');
  const broken = verified([{...scan, evidence_refs: null, source: null, destination: null, threshold: null}]);
  const words = text(page(broken).networkPanel());
  assert.ok(words.includes('Any source') && words.includes('Many destinations') && words.includes('No packet reference'), words);
});

test('every rule the service runs has a plain name and a readable threshold', () => {
  const service = readFileSync(new URL('./service.py', import.meta.url), 'utf8');
  const block = service.slice(service.indexOf('NETWORK_RULES = dict('), service.indexOf('\n})\n', service.indexOf('NETWORK_RULES = dict(')));
  const configured = [...block.matchAll(/^    '([A-Z0-9_]+)': dict\(rule_version='1', enabled=True, (min_[a-z]+)=/gm)].map(found => [found[1], found[2]]);
  assert.equal(configured.length, 7);
  const names = new Function(between('const networkRules={', 'function networkReview(){') + 'return networkRules;')();
  for (const [rule, minimum] of configured) {
    assert.ok(names[rule]?.name && names[rule]?.looks && names[rule]?.unit, `${rule} has no label`);
    assert.equal(names[rule].minimum, minimum, `${rule} reads the wrong threshold field`);
  }
  const tools = page(verified());
  assert.equal(tools.networkThreshold('SYN_FLOOD', {enabled: true, min_requests: 300, window_ns: SECOND}), '300 connection requests within 1 s');
  assert.equal(tools.networkThreshold('STEALTH_SCAN', {enabled: true, min_ports: 5, window_ns: 10 * SECOND}), '5 different ports within 10 s');
  assert.equal(tools.networkThreshold('LOGIN_PORT_BURST', {enabled: true, min_requests: 10, window_ns: 60 * SECOND}), '10 connection requests within 60 s');
});

test('the Alerts page mounts the panel and the System page states the real coverage', () => {
  const alerts = between('function renderDetections(){', '\nfunction renderEvidence(){');
  assert.match(alerts, /\[networkPanel\(\)\]\.filter\(Boolean\)/);
  const system = between("$('page-system').replaceChildren(", '\n');
  assert.ok(!source.includes('No generic scan detection'));
  assert.ok(!source.includes('No candidate endpoint is integrated'));
  assert.ok(system.length > 0);
  assert.match(source, /'Detection coverage','FTP alerts · experimental packet rules'/);
});
