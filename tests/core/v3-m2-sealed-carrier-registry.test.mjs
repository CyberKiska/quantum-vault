import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  V3_SEALED_CARRIER_CONTEXTS,
  encodeExploratoryV3SealedCarrierContext,
} from '../../src/core/crypto/v3/qenc/contexts.js';
import { verifyV3M2SealedCarrierRegistry } from '../../scripts/verify-v3-m2-sealed-carrier-registry.mjs';

const load = async (path) => JSON.parse(await readFile(path, 'utf8'));
const base = Object.freeze({
  algorithms: await load('docs/schema/v3/registry/algorithms.json'),
  kats: await load('docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json'),
  providerOperations: await load('docs/schema/v3/registry/provider-operations.json'),
  registry: await load('docs/schema/v3/m2/sealed-carrier-registry.json'),
  reviewPhase: await load('docs/schema/v3/registry/review-phase.json'),
  wireProfile: await load('docs/schema/v3/m2/wire-profiles.json'),
});

function request(mutator = () => {}) {
  const value = structuredClone(base);
  mutator(value);
  return value;
}

test('sealed-carrier registry closes three QVHF contexts and provider roles without enabling a path', () => {
  assert.deepEqual(verifyV3M2SealedCarrierRegistry(request()), {
    contexts: 3,
    conformingBytesEnabled: false,
    providerOperationsEnabled: false,
    providerRoles: 10,
    status: 'proposed-disabled',
    suiteId: 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1',
  });
  assert.equal(Object.isFrozen(V3_SEALED_CARRIER_CONTEXTS), true);
  assert.equal(Object.values(V3_SEALED_CARRIER_CONTEXTS).every(Object.isFrozen), true);
});

test('sealed-carrier registry rejects gate, suite, context, and provider-dispatch drift', () => {
  for (const [mutator, pattern] of [
    [(value) => { value.registry.providerOperationsEnabled = true; }, /must keep providerOperationsEnabled false/],
    [(value) => { value.registry.suite.id = 'QV-CAPSULE-SUBSTITUTED-v1'; }, /suite registration mismatch/],
    [(value) => { value.algorithms.algorithms.find(({ kind }) => kind === 'sealed-carrier-suite').ownerAdr = '009'; }, /algorithm-registry entry mismatch/],
    [(value) => { value.registry.contexts[0].purposeId = 'sealed-carrier-key-context/v2'; }, /key-context purpose mismatch/],
    [(value) => { value.registry.contexts[1].fields[0].exactBytes = 1_667; }, /geometry constraints mismatch/],
    [(value) => { value.registry.semanticValidation.outerCore = 'length-only'; }, /semantic-validation contract mismatch/],
    [(value) => { value.registry.providerDispatch[3].customizationAscii += '-changed'; }, /key-check KMAC dispatch mismatch/],
    [(value) => { value.registry.providerDispatch[8].aadContextId = 'sealedCarrierRecordKeyContext'; }, /record-encryption AES-GCM dispatch mismatch/],
    [(value) => { value.providerOperations.operations.find(({ id }) => id === 'aes-256-gcm-decrypt').semanticContract.compositionBindings[1].carrierDependentProviderFailurePublicResult = 'provider-failure'; }, /record-decryption AES-GCM dispatch mismatch/],
    [(value) => { value.providerOperations.operations.find(({ id }) => id === 'kmac256-l256').status = 'accepted-disabled'; }, /unavailable or enabled primitive/],
    [(value) => { value.wireProfile.sealedCarrier.recordContext.aadPurposeId = 'sealed-carrier-record-aad/v2'; }, /wire-profile record-AAD purpose differs/],
    [(value) => { value.reviewPhase.phase = 'm2-implementation'; }, /must not promote the review phase/],
  ]) assert.throws(() => verifyV3M2SealedCarrierRegistry(request(mutator)), pattern);
});

test('sealed-carrier exact context KAT and purpose-substitution negatives are immutable', () => {
  assert.throws(() => verifyV3M2SealedCarrierRegistry(request((value) => {
    value.kats.contexts[0].expectedFrameHex = `00${value.kats.contexts[0].expectedFrameHex.slice(2)}`;
  })), /KAT corpus differs/);
  assert.throws(() => verifyV3M2SealedCarrierRegistry(request((value) => {
    value.kats.purposeSubstitutionNegatives[0].expectedProviderCallCount = 1;
  })), /KAT corpus differs/);
  assert.throws(() => verifyV3M2SealedCarrierRegistry(request((value) => {
    value.kats.purposeSubstitutionNegatives[1].suppliedContextId = 'sealedCarrierRecordAad';
  })), /KAT corpus differs/);
});

test('sealed-carrier context dispatch accepts only registered context IDs, never purpose strings', () => {
  const inputs = base.kats.inputs;
  const header = Buffer.concat([
    Buffer.from(inputs.outerCoreHex, 'hex'),
    Buffer.from(inputs.keyCheckHex, 'hex'),
  ]);
  const recordValues = [
    header,
    inputs.record.recordIndex,
    inputs.record.plaintextLength,
    inputs.record.ciphertextLength,
    inputs.record.recordCount,
  ];
  const recordKeyFrame = encodeExploratoryV3SealedCarrierContext(
    'sealedCarrierRecordKeyContext',
    recordValues,
  );
  const recordAadFrame = encodeExploratoryV3SealedCarrierContext(
    'sealedCarrierRecordAad',
    recordValues,
  );
  assert.notDeepEqual(recordKeyFrame, recordAadFrame);
  assert.throws(
    () => encodeExploratoryV3SealedCarrierContext(
      'sealed-carrier-record-aad/v1',
      recordValues,
    ),
    /V3 QENC context is invalid/,
  );
  assert.throws(
    () => encodeExploratoryV3SealedCarrierContext('unregisteredContext', recordValues),
    /V3 QENC context is invalid/,
  );
});

test('sealed-carrier context dispatch enforces every frozen padding class and record geometry', () => {
  const capacities = [
    65_536n,
    262_144n,
    1_048_576n,
    4_194_304n,
    16_777_216n,
    67_108_864n,
    268_435_456n,
    536_870_912n,
    1_073_741_824n,
    2_147_483_648n,
    4_294_967_296n,
    8_589_934_592n,
    12_884_901_888n,
  ];
  const reference = base.kats.inputs.recipientPublicKeyReference;
  const keyCheck = Buffer.from(base.kats.inputs.keyCheckHex, 'hex');
  for (const [offset, capacity] of capacities.entries()) {
    const outerCore = Buffer.from(base.kats.inputs.outerCoreHex, 'hex');
    const recordCount = Number((capacity + 1_048_575n) / 1_048_576n);
    outerCore.writeUInt16BE(offset + 1, 10);
    outerCore.writeUInt32BE(recordCount, 12);
    outerCore.writeBigUInt64BE(capacity, 20);
    outerCore.writeBigUInt64BE(capacity + (24n * BigInt(recordCount)), 28);
    assert.doesNotThrow(() => encodeExploratoryV3SealedCarrierContext(
      'sealedCarrierKeyContext',
      [3, base.registry.suite.id, base.registry.suite.sealingContextProfileId, outerCore, reference],
    ));
    const header = Buffer.concat([outerCore, keyCheck]);
    const recordIndex = recordCount - 1;
    const finalBytes = Number(capacity - (BigInt(recordIndex) * 1_048_576n));
    for (const contextId of ['sealedCarrierRecordKeyContext', 'sealedCarrierRecordAad']) {
      assert.doesNotThrow(() => encodeExploratoryV3SealedCarrierContext(
        contextId,
        [header, recordIndex, finalBytes, finalBytes, recordCount],
      ));
    }
  }
});

test('sealed-carrier context dispatch rejects semantic geometry before QVHF encoding', () => {
  const inputs = base.kats.inputs;
  const outerCore = Buffer.from(inputs.outerCoreHex, 'hex');
  const reference = inputs.recipientPublicKeyReference;
  const keyValues = [
    3,
    base.registry.suite.id,
    base.registry.suite.sealingContextProfileId,
    outerCore,
    reference,
  ];
  const header = Buffer.concat([outerCore, Buffer.from(inputs.keyCheckHex, 'hex')]);
  const recordValues = [header, 0, 65_536, 65_536, 1];
  for (const values of [
    [4, ...keyValues.slice(1)],
    [keyValues[0], 'QV-CAPSULE-SUBSTITUTED-v1', ...keyValues.slice(2)],
    [...keyValues.slice(0, 3), outerCore.subarray(0, 1_635), reference],
    [...keyValues.slice(0, 4), { ...reference, objectType: 'private-key' }],
    [...keyValues.slice(0, 4), { ...reference, extra: false }],
  ]) assert.throws(
    () => encodeExploratoryV3SealedCarrierContext('sealedCarrierKeyContext', values),
    /V3 QENC context is invalid/,
  );

  const wrongClassCapacity = Buffer.from(outerCore);
  wrongClassCapacity.writeUInt16BE(2, 10);
  const wrongRecordCount = Buffer.from(outerCore);
  wrongRecordCount.writeUInt32BE(2, 12);
  const wrongRecordArea = Buffer.from(outerCore);
  wrongRecordArea.writeBigUInt64BE(65_561n, 28);
  const invalidClass = Buffer.from(outerCore);
  invalidClass.writeUInt16BE(14, 10);
  for (const invalidOuterCore of [
    wrongClassCapacity,
    wrongRecordCount,
    wrongRecordArea,
    invalidClass,
  ]) assert.throws(
    () => encodeExploratoryV3SealedCarrierContext(
      'sealedCarrierKeyContext',
      [...keyValues.slice(0, 3), invalidOuterCore, reference],
    ),
    /V3 QENC context is invalid/,
  );
  for (const values of [
    [header.subarray(0, 1_667), ...recordValues.slice(1)],
    [header, 1, 65_536, 65_536, 1],
    [header, 0, 0, 0, 1],
    [header, 0, 65_536, 65_535, 1],
    [header, 0, 65_536, 65_536, 2],
  ]) assert.throws(
    () => encodeExploratoryV3SealedCarrierContext('sealedCarrierRecordAad', values),
    /V3 QENC context is invalid/,
  );

  let objectTypeReads = 0;
  const accessorReference = {
    digestAlgorithm: reference.digestAlgorithm,
    digestValue: reference.digestValue,
    get objectType() {
      objectTypeReads += 1;
      return 'public-key';
    },
  };
  assert.doesNotThrow(() => encodeExploratoryV3SealedCarrierContext(
    'sealedCarrierKeyContext',
    [...keyValues.slice(0, 4), accessorReference],
  ));
  assert.equal(objectTypeReads, 1, 'public-key reference must be snapshotted exactly once');

  if (typeof SharedArrayBuffer !== 'undefined') {
    const sharedOuterCore = new Uint8Array(new SharedArrayBuffer(outerCore.byteLength));
    sharedOuterCore.set(outerCore);
    const sharedHeader = new Uint8Array(new SharedArrayBuffer(header.byteLength));
    sharedHeader.set(header);
    assert.throws(
      () => encodeExploratoryV3SealedCarrierContext(
        'sealedCarrierKeyContext',
        [...keyValues.slice(0, 3), sharedOuterCore, reference],
      ),
      /V3 QENC context is invalid/,
    );
    assert.throws(
      () => encodeExploratoryV3SealedCarrierContext(
        'sealedCarrierRecordKeyContext',
        [sharedHeader, ...recordValues.slice(1)],
      ),
      /V3 QENC context is invalid/,
    );
  }
});
