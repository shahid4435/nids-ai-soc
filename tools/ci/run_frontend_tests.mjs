/*
Run the dashboard test files and fail on any result the known-failures list does not explain.

Some dashboard tests fail today because of known, open defects. They are listed in
expected_frontend_failures.txt. This script runs each test file in its own process,
compares the failing tests with that list, and exits non-zero when

  - a test outside the list fails,
  - a test on the list passes or no longer exists, so the list is out of date, or
  - a test file cannot be loaded, exits with an error, or runs out of time.

A test file is any .mjs, .cjs or .js file under FOLDERS that loads node:test, so a new test
file is picked up without editing this script or the workflow. regression.mjs is not a
node:test file: it writes PASS / FAIL / BLOCKED results to a file, and is checked the same way.

Run from anywhere:  node tools/ci/run_frontend_tests.mjs [test file ...]
*/
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const EXPECTED_FILE = path.join(import.meta.dirname, 'expected_frontend_failures.txt');
const REPORTER = pathToFileURL(path.join(import.meta.dirname, 'node_test_json_reporter.mjs')).href;
const FOLDERS = ['ml/demo', 'tools/ci'];
const TIMEOUT_MS = Number(process.env.PEELSIGHT_FRONTEND_TEST_TIMEOUT_MS) || 120_000; // for one test file
const FILE_FAILURES = ['TIMEOUT', 'CRASH', 'NO TESTS']; // a whole file failed, not one test in it
const SCRIPT_FILE = /\.(mjs|cjs|js)$/;
const USES_NODE_TEST = /(from\s*|require\(\s*)['"]node:test['"]/;
const NAMED_LIKE_A_TEST = /(^|\/)(test_[^/]*|[^/]*\.test)\.(mjs|cjs|js)$/;

// Test files that cannot run in a plain Node process, each with the reason.
const NOT_RUN = new Map([
  ['ml/demo/frontend_tests/inputs/r2/tests/browser.test.mjs', 'needs Playwright and a Chromium browser'],
]);
// Scripts that report through a results file. The value is the environment variable naming that file.
const RESULT_FILE_SCRIPTS = new Map([
  ['ml/demo/frontend_tests/inputs/r1/tests/regression.mjs', 'PEELSIGHT_QA_RESULTS'],
]);

// The audit and integrity tests read the dashboard from the checkout named in R3_ROOT.
// NODE_TEST_CONTEXT would make a child ignore the reporter when this script itself runs under `node --test`.
const CHILD_ENV = { ...process.env, R3_ROOT: ROOT };
delete CHILD_ENV.NODE_TEST_CONTEXT;

const posix = (file) => file.split(path.sep).join('/');

function scriptFilesUnder(folder) {
  const start = path.join(ROOT, folder);
  if (!existsSync(start)) return [];
  return readdirSync(start, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && SCRIPT_FILE.test(entry.name))
    .map((entry) => posix(path.relative(ROOT, path.join(entry.parentPath, entry.name))))
    .filter((rel) => !rel.includes('/node_modules/'));
}

/** Sort the script files into the ones to run and the mistakes that would hide a test. */
function discover() {
  const found = new Set(FOLDERS.flatMap(scriptFilesUnder));
  const toRun = [];
  const problems = [];
  for (const rel of [...NOT_RUN.keys(), ...RESULT_FILE_SCRIPTS.keys()]) {
    if (!found.has(rel)) problems.push(`${rel} is named in run_frontend_tests.mjs but does not exist`);
  }
  for (const rel of [...found].sort()) {
    if (NOT_RUN.has(rel)) continue;
    if (RESULT_FILE_SCRIPTS.has(rel) || USES_NODE_TEST.test(readFileSync(path.join(ROOT, rel), 'utf8'))) {
      toRun.push(rel);
    } else if (NAMED_LIKE_A_TEST.test(rel)) {
      problems.push(`${rel} is named like a test but does not load node:test, so it would never run`);
    }
  }
  return { toRun, problems };
}

function runChild(args, extraEnv = {}) {
  return spawnSync(process.execPath, args, {
    cwd: ROOT,
    env: { ...CHILD_ENV, ...extraEnv },
    encoding: 'utf8',
    timeout: TIMEOUT_MS,
    maxBuffer: 64 * 1024 * 1024,
  });
}

/** Record a file-level failure: the time limit, an error exit that no failing test explains, or no tests at all. */
function addFileFailure(outcome, done) {
  if (done.error?.code === 'ETIMEDOUT') {
    outcome.failing.set('TIMEOUT', `stopped after ${TIMEOUT_MS / 1000} seconds`);
  } else if (done.status !== 0 && outcome.failing.size === 0) {
    outcome.failing.set('CRASH', `exit code ${done.status}${done.signal ? `, signal ${done.signal}` : ''}`);
  } else if (outcome.ran === 0 && outcome.failing.size === 0) {
    outcome.failing.set('NO TESTS', 'the file ran no tests');
  }
  outcome.output = `${done.stdout ?? ''}${done.stderr ?? ''}`;
  return outcome;
}

function runNodeTestFile(rel, scratch) {
  const eventsFile = path.join(scratch, 'events.jsonl');
  rmSync(eventsFile, { force: true });
  const done = runChild([
    `--test-reporter=${REPORTER}`,
    `--test-reporter-destination=${eventsFile}`,
    path.join(ROOT, rel),
  ]);
  const outcome = { ran: 0, skipped: 0, blocked: 0, failing: new Map() };
  const open = []; // names of the tests being reported, outermost first
  for (const line of existsSync(eventsFile) ? readFileSync(eventsFile, 'utf8').split('\n') : []) {
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      continue; // an empty line, or a last line cut short when the file was stopped
    }
    if (event.type === 'test:start') {
      open.length = event.nesting;
      open.push(event.name);
    } else if (!event.suite) {
      outcome.ran += 1;
      if (event.skipped || event.todo) {
        outcome.skipped += 1;
      } else if (event.type === 'test:fail' && event.failure !== 'subtestsFailed') {
        // A parent that failed only because a child failed is not a second failure.
        outcome.failing.set([...open.slice(0, event.nesting), event.name].join(' > '), event.error ?? '');
      }
    }
  }
  return addFileFailure(outcome, done);
}

function runResultFileScript(rel, variable, scratch) {
  const resultFile = path.join(scratch, 'results.json');
  rmSync(resultFile, { force: true });
  const done = runChild([path.join(ROOT, rel)], { [variable]: resultFile });
  const outcome = { ran: 0, skipped: 0, blocked: 0, failing: new Map() };
  let results;
  try {
    results = JSON.parse(readFileSync(resultFile, 'utf8')).results;
  } catch {
    results = null;
  }
  if (!Array.isArray(results)) {
    if (done.error?.code !== 'ETIMEDOUT') outcome.failing.set('CRASH', `no results were written, exit code ${done.status}`);
    return addFileFailure(outcome, done);
  }
  for (const item of results) {
    outcome.ran += 1;
    if (item.result === 'BLOCKED') {
      outcome.blocked += 1;
    } else if (item.result !== 'PASS') {
      outcome.failing.set(`${item.id} ${item.title}`, `${item.result}${item.detail ? `: ${item.detail}` : ''}`);
    }
  }
  return addFileFailure(outcome, done);
}

function loadExpected() {
  return new Set(
    readFileSync(EXPECTED_FILE, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#')),
  );
}

function main(requested) {
  const { toRun, problems } = discover();
  const expected = loadExpected();
  const chosen = requested.length ? requested.map((file) => posix(path.relative(ROOT, path.resolve(file)))) : toRun;
  for (const rel of chosen) {
    if (!toRun.includes(rel)) problems.push(`${rel} is not a test file this script can run`);
  }

  const failing = new Map();
  const filesRun = new Set();
  const stoppedEarly = new Set(); // files whose listed tests may simply not have run
  const outputs = new Map();
  const totals = { ran: 0, skipped: 0, blocked: 0 };
  const scratch = mkdtempSync(path.join(tmpdir(), 'peelsight-frontend-tests-'));
  try {
    for (const rel of chosen.filter((file) => toRun.includes(file))) {
      const outcome = RESULT_FILE_SCRIPTS.has(rel)
        ? runResultFileScript(rel, RESULT_FILE_SCRIPTS.get(rel), scratch)
        : runNodeTestFile(rel, scratch);
      let unexpectedHere = 0;
      for (const [name, error] of outcome.failing) {
        const key = `${rel} :: ${name}`;
        failing.set(key, error);
        if (!expected.has(key)) unexpectedHere += 1;
      }
      if (unexpectedHere) outputs.set(rel, outcome.output);
      if (FILE_FAILURES.some((name) => outcome.failing.has(name))) stoppedEarly.add(rel);
      filesRun.add(rel);
      for (const count of Object.keys(totals)) totals[count] += outcome[count];
      console.log(
        `${unexpectedHere ? 'FAIL' : 'ok  '} ${String(outcome.ran).padStart(4)} tests, ` +
          `${String(outcome.failing.size - unexpectedHere).padStart(2)} expected failures, ` +
          `${String(unexpectedHere).padStart(2)} unexpected  ${rel}`,
      );
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  const unexpected = [...failing.keys()].filter((key) => !expected.has(key)).sort();
  const outOfDate = [...expected]
    .filter((key) => {
      const file = key.split(' :: ')[0];
      return !failing.has(key) && !stoppedEarly.has(file) && (!requested.length || filesRun.has(file));
    })
    .sort();
  console.log(
    `\n${totals.ran} tests run in ${filesRun.size} files, ` +
      `${failing.size - unexpected.length} expected failures, ${unexpected.length} unexpected failures`,
  );
  if (totals.blocked) console.log(`${totals.blocked} checks are blocked: they need a real server or a real browser.`);
  if (totals.skipped) console.log(`${totals.skipped} tests are marked skip or todo in their own file.`);
  if (!requested.length) {
    for (const [rel, reason] of NOT_RUN) console.log(`Not run: ${rel} (${reason})`);
  }
  if (problems.length) {
    console.log('\nProblems that would hide a test:');
    for (const problem of problems) console.log(`  ${problem}`);
  }
  if (outOfDate.length) {
    console.log('\nListed in expected_frontend_failures.txt but not failing here. If it was fixed, remove its line:');
    for (const key of outOfDate) console.log(`  ${key}`);
  }
  if (unexpected.length) {
    console.log('\nUnexpected failures:');
    for (const key of unexpected) console.log(`  ${key}\n${failing.get(key).replace(/^/gm, '      ')}`);
    for (const [rel, output] of outputs) console.log(`\n----- output of ${rel} -----\n${output}`);
  }
  if (!filesRun.size) console.log('\nNo test files were run. Check the folder names.');
  return unexpected.length || outOfDate.length || problems.length || !filesRun.size ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
