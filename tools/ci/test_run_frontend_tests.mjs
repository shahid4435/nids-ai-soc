// Tests for run_frontend_tests.mjs. Each case builds a small project in a temporary folder,
// copies the runner into it and runs it there, so the real script is exercised end to end.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const BROWSER_TEST = 'ml/demo/frontend_tests/inputs/r2/tests/browser.test.mjs';
const REGRESSION = 'ml/demo/frontend_tests/inputs/r1/tests/regression.mjs';
const EXPECTED = 'tools/ci/expected_frontend_failures.txt';
const HEAD = "import test from 'node:test';\nimport assert from 'node:assert/strict';\n";
const PASSING = `${HEAD}test('adds', () => {});\n`;
const FAILING = `${HEAD}test('adds', () => {});\ntest('breaks', () => { assert.equal(1, 2); });\n`;
const regression = (results) =>
  `import { writeFileSync } from 'node:fs';\nwriteFileSync(process.env.PEELSIGHT_QA_RESULTS, JSON.stringify({ results: ${JSON.stringify(results)} }));\n`;

/** Build a project from `files` (path -> text, null leaves a default file out), run the runner in it. */
function runIn(files, { args = [], env = {} } = {}) {
  const root = mkdtempSync(path.join(tmpdir(), 'peelsight-runner-test-'));
  try {
    const all = {
      [BROWSER_TEST]: `${HEAD}test('needs a browser', () => { assert.fail('must not run'); });\n`,
      [REGRESSION]: regression([{ id: 'P01', title: 'works', result: 'PASS' }]),
      [EXPECTED]: '# a comment, then a blank line\n\n',
      ...files,
    };
    for (const [rel, text] of Object.entries(all)) {
      if (text === null) continue;
      mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      writeFileSync(path.join(root, rel), text);
    }
    for (const name of ['run_frontend_tests.mjs', 'node_test_json_reporter.mjs']) {
      cpSync(path.join(import.meta.dirname, name), path.join(root, 'tools/ci', name));
    }
    const done = spawnSync(process.execPath, [path.join(root, 'tools/ci/run_frontend_tests.mjs'), ...args], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, ...env },
    });
    return { code: done.status, out: `${done.stdout}${done.stderr}` };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('passes when every test passes, and finds test files by their import, not their name', () => {
  const { code, out } = runIn({
    'ml/demo/checks.mjs': PASSING,
    'ml/demo/deep/inner.test.mjs': PASSING,
    'ml/demo/older_style.cjs': "const test = require('node:test');\ntest('adds', () => {});\n",
    'ml/demo/helper.mjs': 'export const value = 1;\n',
  });
  assert.equal(code, 0, out);
  assert.match(out, /4 tests run in 4 files, 0 expected failures, 0 unexpected failures/);
  assert.match(out, /ok {6}1 tests, {2}0 expected failures, {2}0 unexpected {2}ml\/demo\/deep\/inner\.test\.mjs/);
});

test('names the browser test as not run and does not execute it', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': PASSING });
  assert.equal(code, 0, out);
  assert.match(out, /Not run: ml\/demo\/frontend_tests\/inputs\/r2\/tests\/browser\.test\.mjs \(needs Playwright/);
  assert.doesNotMatch(out, /must not run/);
});

test('fails on a failing test that is not listed, and prints its name and error', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': FAILING });
  assert.equal(code, 1, out);
  assert.match(out, /FAIL {4}2 tests, {2}0 expected failures, {2}1 unexpected {2}ml\/demo\/test_a\.mjs/);
  assert.match(out, /Unexpected failures:\n {2}ml\/demo\/test_a\.mjs :: breaks\n/);
  assert.match(out, /1 !== 2/);
});

test('accepts a failing test that is listed', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': FAILING, [EXPECTED]: 'ml/demo/test_a.mjs :: breaks\n' });
  assert.equal(code, 0, out);
  assert.match(out, /3 tests run in 2 files, 1 expected failures, 0 unexpected failures/);
});

test('fails when a listed test passes, so the list cannot go out of date', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': PASSING, [EXPECTED]: 'ml/demo/test_a.mjs :: adds\n' });
  assert.equal(code, 1, out);
  assert.match(out, /remove its line:\n {2}ml\/demo\/test_a\.mjs :: adds/);
});

test('fails when a listed test or its file no longer exists', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': PASSING, [EXPECTED]: 'ml/demo/gone.mjs :: anything\n' });
  assert.equal(code, 1, out);
  assert.match(out, /remove its line:\n {2}ml\/demo\/gone\.mjs :: anything/);
});

test('a listed child failure is accepted and its parent is not counted as a second failure', () => {
  const nested = `${HEAD}test('parent', async (t) => {\n  await t.test('child passes', () => {});\n  await t.test('child fails', () => { assert.fail('no'); });\n});\n`;
  const listed = runIn({ 'ml/demo/test_a.mjs': nested, [EXPECTED]: 'ml/demo/test_a.mjs :: parent > child fails\n' });
  assert.equal(listed.code, 0, listed.out);
  assert.match(listed.out, /4 tests run in 2 files, 1 expected failures, 0 unexpected failures/);
  const unlisted = runIn({ 'ml/demo/test_a.mjs': nested });
  assert.equal(unlisted.code, 1, unlisted.out);
  assert.match(unlisted.out, /1 unexpected failures/);
});

test('fails when a test file cannot be loaded, without calling its listed failures fixed', () => {
  const { code, out } = runIn({
    'ml/demo/test_a.mjs': `${HEAD}throw new Error('cannot load');\n`,
    [EXPECTED]: 'ml/demo/test_a.mjs :: breaks\n',
  });
  assert.equal(code, 1, out);
  assert.match(out, /ml\/demo\/test_a\.mjs :: CRASH/);
  assert.match(out, /cannot load/);
  assert.doesNotMatch(out, /remove its line/);
});

test('fails when a test file exits with an error after its tests passed', () => {
  const { code, out } = runIn({
    'ml/demo/test_a.mjs': `${PASSING}process.on('exit', () => { process.exitCode = 3; });\n`,
  });
  assert.equal(code, 1, out);
  assert.match(out, /ml\/demo\/test_a\.mjs :: CRASH\n\s+exit code 3/);
});

test('fails when a test file runs no tests at all', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': HEAD });
  assert.equal(code, 1, out);
  assert.match(out, /ml\/demo\/test_a\.mjs :: NO TESTS/);
});

test('stops a test file that never ends', () => {
  const { code, out } = runIn(
    { 'ml/demo/test_a.mjs': `${HEAD}test('never ends', () => new Promise(() => { setInterval(() => {}, 1000); }));\n` },
    { env: { PEELSIGHT_FRONTEND_TEST_TIMEOUT_MS: '3000' } },
  );
  assert.equal(code, 1, out);
  assert.match(out, /ml\/demo\/test_a\.mjs :: TIMEOUT/);
});

test('counts a skipped test without failing', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': `${PASSING}test('later', { skip: 'not yet' }, () => {});\n` });
  assert.equal(code, 0, out);
  assert.match(out, /1 tests are marked skip or todo/);
});

test('regression script: a blocked check passes, a failed check or missing results fail', () => {
  const blocked = runIn({
    'ml/demo/test_a.mjs': PASSING,
    [REGRESSION]: regression([
      { id: 'P01', title: 'works', result: 'PASS' },
      { id: 'B01', title: 'needs a server', result: 'BLOCKED' },
    ]),
  });
  assert.equal(blocked.code, 0, blocked.out);
  assert.match(blocked.out, /1 checks are blocked/);

  const failed = runIn({
    'ml/demo/test_a.mjs': PASSING,
    [REGRESSION]: regression([{ id: 'P02', title: 'breaks', result: 'FAIL', detail: 'wrong value' }]),
  });
  assert.equal(failed.code, 1, failed.out);
  assert.match(failed.out, /regression\.mjs :: P02 breaks\n\s+FAIL: wrong value/);

  const silent = runIn({ 'ml/demo/test_a.mjs': PASSING, [REGRESSION]: 'export {};\n' });
  assert.equal(silent.code, 1, silent.out);
  assert.match(silent.out, /regression\.mjs :: CRASH/);
  assert.match(silent.out, /1 tests run in 2 files, 0 expected failures, 1 unexpected failures/);
});

test('fails when a file is named like a test but would never run', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': PASSING, 'ml/demo/test_orphan.mjs': 'export const value = 1;\n' });
  assert.equal(code, 1, out);
  assert.match(out, /ml\/demo\/test_orphan\.mjs is named like a test but does not load node:test/);
});

test('fails when a file the runner names is missing', () => {
  const { code, out } = runIn({ 'ml/demo/test_a.mjs': PASSING, [BROWSER_TEST]: null });
  assert.equal(code, 1, out);
  assert.match(out, /browser\.test\.mjs is named in run_frontend_tests\.mjs but does not exist/);
});

test('runs only the named file when one is given, and ignores list entries for other files', () => {
  const files = { 'ml/demo/test_a.mjs': PASSING, 'ml/demo/test_b.mjs': FAILING, [EXPECTED]: 'ml/demo/test_b.mjs :: breaks\n' };
  const one = runIn(files, { args: ['ml/demo/test_a.mjs'] });
  assert.equal(one.code, 0, one.out);
  assert.match(one.out, /1 tests run in 1 files, 0 expected failures, 0 unexpected failures/);
  const unknown = runIn(files, { args: ['ml/demo/missing.mjs'] });
  assert.equal(unknown.code, 1, unknown.out);
  assert.match(unknown.out, /ml\/demo\/missing\.mjs is not a test file this script can run/);
});
