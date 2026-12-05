import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { combineResearchKemInputs, researchSuite } from '../../scripts/lib/v31-research-kem-combiner.mjs';
import { isV3M2QualifiedFixtureRuntime } from '../../scripts/lib/v3-m2-qualified-runtime.mjs';
const skip = !isV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });

test('research KMAC matches the independent vector and binds each fixed field', { skip }, async () => {
  const v = JSON.parse(await readFile('tests/fixtures/archive-agility/composite-kmac-kat.json'));
  assert.equal(v.suite, researchSuite);
  const fields = Object.fromEntries(v.fields.map((name, j) => [name, Uint8Array.from({ length: v.lengths[j] }, (_, i) => (i + v.tags[j]) & 255)]));
  const run = (obj) => combineResearchKemInputs(researchSuite, obj);
  const expected = await run(fields);
  assert.equal(Buffer.from(expected).toString('hex'), v.expectedHex);
  for (const name of v.fields) {
    await assert.rejects(run({ ...fields, [name]: fields[name].subarray(1) }));
    const copy = Uint8Array.from(fields[name]);
    copy[0] ^= 1;
    assert.notDeepEqual(await run({ ...fields, [name]: copy }), expected);
  }
  await assert.rejects(combineResearchKemInputs('legacy', fields));
});
