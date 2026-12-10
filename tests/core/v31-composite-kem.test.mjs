import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { cases, fixture, generate, nobleKmac } from '../experiments/composite-kem/generate.mjs';
import { combineCandidateKem, COMPOSITE_KEM_SUITE } from '../../src/core/crypto/v3/kem-combiner.js';
import { createSchemaRegistry } from '../../scripts/lib/json-schema-lite.mjs';

const at = name => new URL('../experiments/composite-kem/' + name, import.meta.url);
const options = { skip: process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9' };

test('seeded ML-KEM and both KMAC implementations reproduce the published responses', options, async () => {
  const expected = JSON.parse(await readFile(at('kat.json')));
  const uri = 'urn:qv:composite-kem-kat';
  const registry = createSchemaRegistry([{ uri, schema: JSON.parse(await readFile(at('kat.schema.json'))) }]);
  registry.validate(uri, expected);
  assert.deepEqual(await generate(), expected);
  assert.deepEqual(await generate(nobleKmac), expected);
  assert.equal(new Set(Object.values(expected.cases)).size, cases.length);
});

test('foreign or malformed inputs fail before KMAC', options, async () => {
  const { base, digestProvider } = await fixture();
  let calls = 0;
  const reject = (fields, suite = COMPOSITE_KEM_SUITE) =>
    assert.rejects(combineCandidateKem(suite, fields, { digestProvider, kmac256() { calls++; } }));
  for (const name of ['hqcSecret','mlSecret','hqcKey','mlKey','hqcCiphertext','mlCiphertext']) {
    for (const delta of [-1, 1]) await reject({ ...base, [name]: new Uint8Array(base[name].length + delta) });
    await reject({ ...base, [name]: new Uint8Array(new SharedArrayBuffer(base[name].length)) });
    await reject({ ...base, [name]: new Uint8Array(new ArrayBuffer(base[name].length, { maxByteLength: base[name].length })) });
  }
  for (const suite of [null, {}, '', '1', COMPOSITE_KEM_SUITE.toLowerCase()]) await reject(base, suite);
  for (const field of ['formatGeneration', 'suiteCode']) {
    for (const value of [0, -1, 12, false, String(base.context[field])]) {
      await reject({ ...base, context: { ...base.context, [field]: value } });
    }
  }
  for (const context of [null, new Uint8Array(32), 'opaque', { ...base.context, extra: 0 },
    { ...base.context, carrierSalt: new Uint8Array(31) },
    { ...base.context, recipientKeyRef: { ...base.context.recipientKeyRef, digestValue: '0'.repeat(128) } },
    { ...base.context, recipientKeyRef: { ...base.context.recipientKeyRef, objectType: 'manifest' } }]) {
    await reject({ ...base, context });
  }
  const getterContext = { ...base.context };
  let reads = 0;
  Object.defineProperty(getterContext, 'carrierSalt', { get() { reads++; } });
  await reject({ ...base, context: getterContext });
  await reject({ ...base, extra: 'unused' });
  await reject({ ...base, mlCiphertext: base.hqcCiphertext, hqcCiphertext: base.mlCiphertext });
  for (const [name, index] of [['hqcCiphertext',7204], ['hqcKey',7236]]) {
    const value = base[name].slice();
    value[index] |= 0x80;
    await reject({ ...base, [name]: value });
  }
  const mlKey = base.mlKey.slice();
  mlKey.fill(0xff, 0, 2);
  await reject({ ...base, mlKey });
  assert.equal(reads, 0);
  assert.equal(calls, 0);
});

test('provider failures are terminal and owned secret buffers are cleared on every exit', options, async () => {
  const { base, digestProvider } = await fixture();
  const original = structuredClone(base);
  for (const mode of ['throw', 'short', 'pass']) {
    let calls = 0;
    let input;
    let output;
    const kmac256 = request => {
      calls++;
      input = request.input;
      assert.deepEqual(request.key, new Uint8Array(132));
      assert.equal(new TextDecoder().decode(request.customization), 'KDF');
      assert.equal(request.outputBytes, 32);
      assert.deepEqual(input.subarray(0, 4), Uint8Array.of(0, 0, 0, 1));
      assert.deepEqual(input.subarray(4, 36), base.mlSecret);
      assert.deepEqual(input.subarray(36, 68), base.hqcSecret);
      if (mode === 'throw') throw new Error('provider-fault');
      output = new Uint8Array(mode === 'short' ? 31 : 32).fill(91);
      return output;
    };
    const run = combineCandidateKem(COMPOSITE_KEM_SUITE, base, { digestProvider, kmac256 });
    if (mode === 'pass') assert.deepEqual(await run, new Uint8Array(32).fill(91));
    else await assert.rejects(run);
    assert.equal(calls, 1);
    assert.ok(input.every(byte => byte === 0));
    if (output) assert.ok(output.every(byte => byte === 0));
    assert.deepEqual(base, original);
  }
});
