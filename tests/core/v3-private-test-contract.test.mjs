import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import test from 'node:test';

const IMPORTS_HELPER = /^import [^;]*from '\.\.\/helpers\/private-handoff\.mjs';$/mu;
const PRESENCE_TEST = 'tests/private/handoff-present.test.mjs';

test('test:private runs exactly the test files that declare a private-handoff dependency', async () => {
  const { scripts } = JSON.parse(await readFile('package.json', 'utf8'));
  const [runner, flag, ...listed] = scripts['test:private'].split(' ');
  assert.deepEqual([runner, flag], ['node', '--test']);
  const declared = [];
  for (const name of (await readdir('tests/core')).filter((entry) => entry.endsWith('.test.mjs')).sort()) {
    if (IMPORTS_HELPER.test(await readFile(`tests/core/${name}`, 'utf8'))) declared.push(`tests/core/${name}`);
  }
  assert.ok(declared.length > 0);
  assert.deepEqual(listed, [PRESENCE_TEST, ...declared]);
  assert.match(scripts.check, /npm run test:core && npm run test:private /);
  assert.equal(scripts['test:core'].includes('private'), false);
});
