// Reporter for Node's test runner: one JSON line for each test that starts, passes or fails.
// run_frontend_tests.mjs loads it with --test-reporter and reads the lines back.
import { inspect } from 'node:util';

export default async function* jsonLines(source) {
  for await (const { type, data } of source) {
    if (type !== 'test:start' && type !== 'test:pass' && type !== 'test:fail') continue;
    const error = data.details?.error;
    yield `${JSON.stringify({
      type,
      name: data.name,
      nesting: data.nesting,
      suite: data.details?.type === 'suite',
      skipped: data.skip !== undefined,
      todo: data.todo !== undefined,
      failure: error?.failureType,
      error: error ? inspect(error.cause ?? error, { depth: 3 }).slice(0, 4000) : undefined,
    })}\n`;
  }
}
