// The System page describes what this installation can do. Its upload sentence must agree
// with the upload panel on the Overview page: uploads exist, and both state the same limits.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const source = readFileSync(new URL('./static/app.js', import.meta.url), 'utf8');

function between(text, start, end) {
  const from = text.indexOf(start);
  assert.notEqual(from, -1, `${start} not found`);
  const to = text.indexOf(end, from);
  assert.notEqual(to, -1, `${end} not found after ${start}`);
  return text.slice(from, to);
}

const systemPage = between(source, "$('page-system').replaceChildren(", "\n");
const uploadPanel = between(source, 'function mountPcapPanel(', '<div class="actions">');
const limits = /Maximum (\d+ MiB) · ([\d,]+ packets)/.exec(uploadPanel);

test('the upload panel states its limits', () => {
  assert.ok(limits, 'the upload panel must state a size and a packet limit');
});

test('the System page does not say that uploads are unavailable', () => {
  assert.doesNotMatch(systemPage, /uploads?[^.']{0,60}\b(unavailable|not available|not supported)\b/i);
  assert.doesNotMatch(systemPage, /Arbitrary uploads/);
});

test('the System page states the same upload limits as the upload panel', () => {
  const sentence = /'(Uploads accept[^']*)'/.exec(systemPage)?.[1];
  assert.ok(sentence, 'the System page must describe uploads');
  assert.ok(sentence.includes(limits[1]), `size limit ${limits[1]} missing`);
  assert.ok(sentence.includes(limits[2]), `packet limit ${limits[2]} missing`);
  assert.match(sentence, /PCAP captures only/);
});

test('the System page still says that external AI configuration is unavailable', () => {
  assert.match(systemPage, /External AI configuration is unavailable\./);
});
