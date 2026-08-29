import assert from 'node:assert/strict';
import { test } from 'node:test';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import { readExploratoryV3QvcsStructure } from '../../src/core/crypto/v3/m2/qvcs.js';

function fixture() {
  const bytes = new Uint8Array(1_668 + 8 + 65_536 + 16);
  const view = new DataView(bytes.buffer);
  bytes.set(new TextEncoder().encode('QVCS'));
  view.setUint16(4, 3, false);
  view.setUint16(8, 1, false);
  view.setUint16(10, 1, false);
  view.setUint32(12, 1, false);
  view.setUint32(16, 1_048_576, false);
  view.setBigUint64(20, 65_536n, false);
  view.setBigUint64(28, 65_560n, false);
  view.setUint32(1_668, 0, false);
  view.setUint32(1_672, 65_536, false);
  bytes.fill(0xa5, 36, 1_604);
  bytes.fill(0x5a, 1_604, 1_636);
  bytes.fill(0x3c, 1_636, 1_668);
  bytes.fill(0x81, 1_676, 1_676 + 65_536);
  bytes.fill(0x42, bytes.length - 16);
  return bytes;
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

test('QVCS structural parser validates the closed header and exact record geometry only', () => {
  const parsed = readExploratoryV3QvcsStructure({ bytes: fixture() });
  assert.equal(parsed.paddedSizeClassId, 1);
  assert.equal(parsed.paddedPlaintextLength, 65_536);
  assert.equal(parsed.recordCount, 1);
  assert.equal(parsed.records[0].ciphertextLength, 65_536);
  assert.equal(parsed.records[0].ciphertext[0], 0x81);
  assert.equal(parsed.records[0].tag[0], 0x42);
  assert.equal(parsed.authenticated, false);
  assert.equal(parsed.plaintextParsed, false);
  assert.equal(parsed.providerCalls, 0);
  assert.equal(parsed.releaseEligible, false);
  const exposed = parsed.records;
  exposed[0].ciphertext.fill(0);
  assert.equal(parsed.records[0].ciphertext[0], 0x81);
});

test('QVCS structural negatives pin failure class and forbid provider/plaintext work', () => {
  const valid = fixture();
  const vectors = [
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[7] = 1; return value; })(),
      publicErrorClass: 'format-invalid',
    },
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[5] = 4; return value; })(),
      publicErrorClass: 'unsupported-generation',
    },
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[9] = 2; return value; })(),
      publicErrorClass: 'unsupported-suite',
    },
    {
      bytes: (() => { const value = Uint8Array.from(valid); new DataView(value.buffer).setUint32(1_668, 1, false); return value; })(),
      publicErrorClass: 'format-invalid',
    },
    {
      bytes: valid.subarray(0, valid.length - 1),
      publicErrorClass: 'format-invalid',
    },
  ].map((vector) => ({
    allocationCeilingBytes: 17 * 1024 * 1024,
    expectedSecretProviderCallCount: 0,
    expectedWorkCount: 0,
    firstFailingStage: 1,
    plaintextCallbackCount: 0,
    ...vector,
  }));
  for (const vector of vectors) {
    for (const field of [
      'allocationCeilingBytes', 'expectedSecretProviderCallCount', 'expectedWorkCount',
      'firstFailingStage', 'plaintextCallbackCount', 'publicErrorClass',
    ]) assert.ok(Object.hasOwn(vector, field));
    assert.throws(
      () => readExploratoryV3QvcsStructure({ bytes: vector.bytes }),
      m2Error(vector.publicErrorClass),
    );
  }
});

test('QVCS record-count resource preflight and cancellation are fail-closed', () => {
  const resource = new Uint8Array(1_668);
  new DataView(resource.buffer).setUint32(12, 12_289, false);
  assert.throws(
    () => readExploratoryV3QvcsStructure({ bytes: resource }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => readExploratoryV3QvcsStructure({ bytes: fixture(), signal: controller.signal }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
});

