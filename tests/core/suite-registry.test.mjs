import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { admitSuite, suiteOperationRefusal, SUITES } from '../../src/core/crypto/suite-registry.js';
import { createQvcs, openQvcs, openQvcsSource, withQvcsCreationSource } from '../../src/core/crypto/qvcs.js';
import { createMemoryByteSource } from '../../src/core/crypto/byte-source.js';

const cases = JSON.parse(readFileSync(new URL('../experiments/suite-registry/refusals.json', import.meta.url)));

test('the static suite registry reproduces the closed candidate contract and refusal corpus', () => {
  execFileSync(process.execPath, ['tests/experiments/suite-registry/generate-suite-registry.mjs', '--check']);
  for (const item of cases) {
    const result = item.syntheticRetired
      ? suiteOperationRefusal({ lifecycle: 'retired', operations: ['open'] }, item.operation)
      : admitSuite(item.family, item.selector, item.operation);
    assert.equal(result, item.detail, JSON.stringify(item));
  }
  for (const invalid of [0, null, '1', 'toString', {}, 65536]) assert.equal(admitSuite('sealed', invalid, 'open'), 'unknown');
  assert.equal(admitSuite('signature', 3, 'verify', SUITES.compositeQsig.id), null);
  assert.equal(admitSuite('sealed', 2, 'open', SUITES.sealed2.id), 'provider-unavailable');
});

test('reserved sealed suite is refused by both reader paths and before any creation work', async () => {
  let work = 0;
  const touch = () => { work++; throw Error('unexpected work'); };
  const observed = new Proxy([], { get: touch });
  for (const headerLength of [SUITES.sealed1.headerBytes, SUITES.sealed2.headerBytes]) {
    // Class 3 is 1 MiB with a single record (8-byte record header and 16-byte tag).
    const bytes = new Uint8Array(headerLength + (1 << 20) + 24);
    const h = new DataView(bytes.buffer);
    bytes.set([81, 86, 67, 83]); h.setUint16(4, 3); h.setUint16(8, 2);
    h.setUint16(10, 3); h.setUint32(12, 1); h.setUint32(16, 1 << 20);
    h.setBigUint64(20, 1n << 20n); h.setBigUint64(28, (1n << 20n) + 24n);
    for (const open of [
      args => openQvcs({ ...args, bytes }),
      args => openQvcsSource({ ...args, source: createMemoryByteSource(bytes) }),
    ]) {
      await assert.rejects(open({ authorizeSecretWork: touch, operations: observed, candidates: observed }),
        { code: 'unsupported-suite', detail: 'provider-unavailable' });
    }
  }
  await assert.rejects(createQvcs({ suiteId: SUITES.sealed2.id, authorizeCreation: touch, operations: observed }),
    { code: 'unsupported-suite', detail: 'provider-unavailable' });
  await assert.rejects(withQvcsCreationSource({ suiteId: SUITES.sealed2.id,
    get openCarrierStore() { return touch(); }, authorizeCreation: touch, operations: observed }, touch),
    { code: 'unsupported-suite', detail: 'provider-unavailable' });
  assert.equal(work, 0);
});
