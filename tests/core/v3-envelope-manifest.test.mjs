import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../../src/core/crypto/v3/archive-objects/common.js';
import {
  V3_ENVELOPE_MAXIMUM_SLOTS,
  readExploratoryV3EnvelopeDocument,
} from '../../src/core/crypto/v3/archive-objects/envelope-manifest.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const KAT_PATH = 'docs/schema/corpus/v3/crypto-suite/composition.kat.json';

let envelope;
let envelopeBytes;

before(async () => {
  const kat = JSON.parse(await readFile(KAT_PATH, 'utf8'));
  const frame = Uint8Array.from(Buffer.from(kat.expected.envelopeFrameHex, 'hex'));
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const declaredLength = view.getUint32(8, false);
  envelopeBytes = frame.slice(12);
  assert.equal(envelopeBytes.byteLength, declaredLength);
  envelope = JSON.parse(new TextDecoder().decode(envelopeBytes));
});

function cloneEnvelope() {
  return structuredClone(envelope);
}

function read(value = envelope) {
  return readExploratoryV3EnvelopeDocument({ bytes: canonicalizeJsonToBytes(value) });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof V3ArchiveObjectError
    && error.code === code
    && !error.message.includes('93e668')
    && !error.message.includes('secret');
}

function reference(objectType, digit) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: digit.repeat(128),
    objectType,
  };
}

function mlKemSlot(slotDigit = '5', recipientDigit = '6', acceptanceDigit = '7') {
  return {
    kemCiphertext: '44'.repeat(1_568),
    recipientAcceptanceKeyRef: reference('public-key', acceptanceDigit),
    recipientKeyRef: reference('public-key', recipientDigit),
    schema: 'quantum-vault-envelope-slot/v3',
    slotId: slotDigit.repeat(64),
    slotKind: 'ml-kem-recipient',
    slotSuiteId: 'QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1',
    version: 3,
    wrappedDEK: '66'.repeat(40),
  };
}

function thresholdSlot(slotDigit, routeDigit) {
  return {
    recoveryRouteRef: reference('recovery-route', routeDigit),
    schema: 'quantum-vault-envelope-slot/v3',
    slotId: slotDigit.repeat(64),
    slotKind: 'threshold-recovery',
    slotSuiteId: 'QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1',
    version: 3,
    wrappedDEK: '55'.repeat(40),
  };
}

test('envelope reader accepts the exact composition-KAT manifest bytes', () => {
  const result = readExploratoryV3EnvelopeDocument({ bytes: envelopeBytes });
  assert.equal(toHex(result.canonicalBytes), toHex(envelopeBytes));
  assert.equal(result.slotCount, 1);
  assert.equal(result.thresholdSlotCount, 1);
  assert.equal(result.mlKemSlotCount, 0);
});

test('envelope parsing enables no unwrap, tag, possession, authority, or byte claim', () => {
  const result = read();
  assert.deepEqual({
    authorityEstablished: result.authorityEstablished,
    conformingBytesEnabled: result.conformingBytesEnabled,
    operationallyEnabled: result.operationallyEnabled,
    recipientKeyPossessionEstablished: result.recipientKeyPossessionEstablished,
    slotSetTagVerified: result.slotSetTagVerified,
    status: result.status,
    unwrapEnabled: result.unwrapEnabled,
  }, {
    authorityEstablished: false,
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    recipientKeyPossessionEstablished: false,
    slotSetTagVerified: false,
    status: 'exploratory-disabled',
    unwrapEnabled: false,
  });
});

test('envelope reader accepts exact slot variants and requires distinct recipient roles', () => {
  const candidate = cloneEnvelope();
  candidate.manifest.slots.push(mlKemSlot());
  const result = read(candidate);
  assert.deepEqual({
    acceptanceKeyCount: result.acceptanceKeyCount,
    mlKemSlotCount: result.mlKemSlotCount,
    slotCount: result.slotCount,
    thresholdSlotCount: result.thresholdSlotCount,
  }, {
    acceptanceKeyCount: 1,
    mlKemSlotCount: 1,
    slotCount: 2,
    thresholdSlotCount: 1,
  });

  const sameRoleKey = cloneEnvelope();
  const slot = mlKemSlot();
  slot.recipientAcceptanceKeyRef = structuredClone(slot.recipientKeyRef);
  sameRoleKey.manifest.slots.push(slot);
  assert.throws(
    () => read(sameRoleKey),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const missingAcceptance = cloneEnvelope();
  const missingSlot = mlKemSlot();
  delete missingSlot.recipientAcceptanceKeyRef;
  missingAcceptance.manifest.slots.push(missingSlot);
  assert.throws(
    () => read(missingAcceptance),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});

test('envelope reader enforces slot-ID order and semantic recipient/route multiplicity', () => {
  const reversed = cloneEnvelope();
  reversed.manifest.slots = [mlKemSlot('5'), structuredClone(reversed.manifest.slots[0])];
  assert.throws(
    () => read(reversed),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const duplicateRecipient = cloneEnvelope();
  duplicateRecipient.manifest.slots = [
    mlKemSlot('1', '6', '7'),
    mlKemSlot('2', '6', '8'),
  ];
  assert.throws(
    () => read(duplicateRecipient),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const duplicateRoute = cloneEnvelope();
  duplicateRoute.manifest.slots = [
    thresholdSlot('1', 'a'),
    thresholdSlot('2', 'a'),
  ];
  assert.throws(
    () => read(duplicateRoute),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('envelope reader rejects variant widening and exact byte-size substitutions', () => {
  const variantWidening = cloneEnvelope();
  variantWidening.manifest.slots[0].recipientKeyRef = null;
  assert.throws(
    () => read(variantWidening),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  for (const mutate of [
    (value) => { value.slotSetTag = '7'.repeat(62); },
    (value) => { value.manifest.slots[0].wrappedDEK = '5'.repeat(78); },
    (value) => { value.manifest.slots[0].slotId = 'A'.repeat(64); },
  ]) {
    const candidate = cloneEnvelope();
    mutate(candidate);
    assert.throws(
      () => read(candidate),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
    );
  }

  const shortKem = cloneEnvelope();
  const slot = mlKemSlot();
  slot.kemCiphertext = slot.kemCiphertext.slice(2);
  shortKem.manifest.slots.push(slot);
  assert.throws(
    () => read(shortKem),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});

test('envelope reader enforces the one-through-255 slot bound before slot work', () => {
  const empty = cloneEnvelope();
  empty.manifest.slots = [];
  assert.throws(
    () => read(empty),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const overMaximum = cloneEnvelope();
  overMaximum.manifest.slots = Array.from(
    { length: V3_ENVELOPE_MAXIMUM_SLOTS + 1 },
    (_, index) => {
      const slot = thresholdSlot('1', 'a');
      slot.slotId = index.toString(16).padStart(64, '0');
      slot.recoveryRouteRef.digestValue = (index + 1).toString(16).padStart(128, '0');
      return slot;
    },
  );
  assert.throws(
    () => read(overMaximum),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('envelope result owns its canonical byte snapshot', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), toHex(envelopeBytes));
});
