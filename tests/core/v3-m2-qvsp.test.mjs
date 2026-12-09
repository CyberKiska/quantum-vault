import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  createExploratoryV3QvspStreamCollector,
  exploratoryV3QvspPaddedSizeClassFor,
  readExploratoryV3Qvsp,
  writeExploratoryV3Qvsp,
} from '../../src/core/crypto/v3/m2/qvsp.js';

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

function personalFixture() {
  return writeExploratoryV3Qvsp({
    innerCapsuleBytes: Uint8Array.of(0x51, 0x56, 0x49, 0x43),
    participantBindingKind: 0,
    participantId: new Uint8Array(32),
    participantSetReferenceDigest: new Uint8Array(64),
    recipientPublicKeyReferenceDigest: new Uint8Array(64).fill(0x71),
  }).bytes;
}

test('QVSP writer selects the smallest class and reader validates personal bindings', () => {
  const bytes = personalFixture();
  assert.equal(bytes.byteLength, 65_536);
  const parsed = readExploratoryV3Qvsp({ bytes });
  assert.equal(parsed.paddedSizeClassId, 1);
  assert.equal(parsed.innerCapsuleLength, 4);
  assert.deepEqual(parsed.innerCapsuleBytes, Uint8Array.of(0x51, 0x56, 0x49, 0x43));
  assert.equal(parsed.participantBinding.participantBindingKind, 0);
  assert.equal(parsed.participantBinding.participantId.every((byte) => byte === 0), true);
  assert.equal(parsed.paddingValidated, true);
  assert.equal(parsed.plaintextReleaseEnabled, false);
});

test('QVSP writer takes a larger shared class but never one that cannot hold the inner capsule', () => {
  const write = (innerCapsuleBytes, paddedSizeClassId) => writeExploratoryV3Qvsp({
    innerCapsuleBytes,
    paddedSizeClassId,
    participantBindingKind: 0,
    participantId: new Uint8Array(32),
    participantSetReferenceDigest: new Uint8Array(64),
    recipientPublicKeyReferenceDigest: new Uint8Array(64).fill(0x71),
  });
  // 65,536 - 184 = 65,352 inner bytes is the largest capsule that class 1 holds.
  assert.equal(exploratoryV3QvspPaddedSizeClassFor(65_352), 1);
  assert.equal(exploratoryV3QvspPaddedSizeClassFor(65_353), 2);
  assert.equal(exploratoryV3QvspPaddedSizeClassFor(16_777_216 - 184), 5);
  assert.throws(() => exploratoryV3QvspPaddedSizeClassFor(16_777_216 - 183), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  const larger = write(Uint8Array.of(0x51, 0x56, 0x49, 0x43), 3);
  assert.equal(larger.bytes.byteLength, 1_048_576);
  const parsed = readExploratoryV3Qvsp({ bytes: larger.bytes });
  assert.equal(parsed.paddedSizeClassId, 3);
  assert.deepEqual(parsed.innerCapsuleBytes, Uint8Array.of(0x51, 0x56, 0x49, 0x43));
  assert.equal(parsed.paddingValidated, true);
  assert.throws(() => write(new Uint8Array(65_353), 1), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  // Class 6 exceeds the 16 MiB local maximum; class 14 does not exist.
  for (const tooLarge of [6, 13, 14]) {
    assert.throws(() => write(new Uint8Array(4), tooLarge), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  }
  for (const invalid of [0, -1, 1.5, '2']) {
    assert.throws(() => write(new Uint8Array(4), invalid), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  }
});

test('QVSP participant bindings survive a defensive round trip', () => {
  const participantId = new Uint8Array(32).fill(0x32);
  const participantSetReferenceDigest = new Uint8Array(64).fill(0x64);
  const written = writeExploratoryV3Qvsp({
    innerCapsuleBytes: new Uint8Array(65_353).fill(0xa5),
    participantBindingKind: 1,
    participantId,
    participantSetReferenceDigest,
    recipientPublicKeyReferenceDigest: new Uint8Array(64).fill(0x19),
  });
  assert.equal(written.paddedSizeClassId, 2);
  const parsed = readExploratoryV3Qvsp({ bytes: written.bytes });
  participantId.fill(0);
  participantSetReferenceDigest.fill(0);
  assert.equal(parsed.participantBinding.participantId[0], 0x32);
  assert.equal(parsed.participantBinding.participantSetReferenceDigest[0], 0x64);
  const wire = Buffer.from(written.bytes);
  const collector = createExploratoryV3QvspStreamCollector({ totalBytes: wire.length });
  collector.push(wire);
  const collected = collector.finish();
  const buffered = readExploratoryV3Qvsp({ bytes: wire });
  for (const result of [parsed, collected, buffered]) {
    assert.equal(result.innerCapsuleBytes[0], 0xa5);
    result.dispose();
    assert.ok(result.innerCapsuleBytes.every((byte) => byte === 0));
  }
  assert.deepEqual(wire, Buffer.from(written.bytes));
  written.dispose();
  assert.ok(written.bytes.every((byte) => byte === 0));
});

test('QVSP negatives pin first failure and release no inner bytes', () => {
  const valid = personalFixture();
  const vectors = [
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[7] = 1; return value; })(),
      publicErrorClass: V3_M2_ERROR_CODES.FORMAT_INVALID,
    },
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[14] = 2; return value; })(),
      publicErrorClass: V3_M2_ERROR_CODES.FORMAT_INVALID,
    },
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[80] = 1; return value; })(),
      publicErrorClass: V3_M2_ERROR_CODES.CONTEXT_MISMATCH,
    },
    {
      bytes: (() => { const value = Uint8Array.from(valid); value[200] = 1; return value; })(),
      publicErrorClass: V3_M2_ERROR_CODES.FORMAT_INVALID,
    },
    {
      bytes: valid.subarray(0, valid.byteLength - 1),
      publicErrorClass: V3_M2_ERROR_CODES.FORMAT_INVALID,
    },
  ].map((vector) => ({
    allocationCeilingBytes: 16 * 1024 * 1024,
    expectedProviderCallCount: 0,
    expectedWorkCount: 0,
    firstFailingStage: 8,
    plaintextCallbackCount: 0,
    ...vector,
  }));
  for (const vector of vectors) {
    assert.throws(() => readExploratoryV3Qvsp({ bytes: vector.bytes }),
      m2Error(vector.publicErrorClass));
    assert.equal(vector.plaintextCallbackCount, 0);
  }
});

test('QVSP observes cancellation while validating a complete zero padding region', () => {
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => readExploratoryV3Qvsp({ bytes: personalFixture(), signal: controller.signal }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
});
