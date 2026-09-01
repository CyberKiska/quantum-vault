import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../../src/core/crypto/v3/digest-profile.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  createExploratoryV3PersonalArchivePackage,
} from '../../src/core/crypto/v3/m2/archive-package.js';
import {
  aggregateExploratoryV3RecoveryCapsules,
  reconstructExploratoryV3Archive,
  reconstructExploratoryV3ArchiveToTransactionalPublication,
  reconstructExploratoryV3ArchiveWithTransactionalSpool,
} from '../../src/core/crypto/v3/m2/recovery.js';
import {
  createExploratoryV3MemoryByteSource,
  defineExploratoryV3ImmutableByteSource,
} from '../../src/core/crypto/v3/m2/byte-source.js';
import {
  V3_QVCS_HEADER_BYTES,
  V3_QVCS_LOCAL_MAXIMUM_BYTES,
  V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES,
  createExploratoryV3Qvcs,
  createExploratoryV3QvcsCreationTransaction,
  defineExploratoryV3QvcsOperations,
  openExploratoryV3Qvcs,
  openExploratoryV3QvcsSource,
  readExploratoryV3QvcsStructureSource,
  rollbackExploratoryV3SourceBackedQvcsCapsule,
} from '../../src/core/crypto/v3/m2/qvcs.js';
import {
  defineExploratoryV3TransactionalSpoolOperations,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import { isExploratoryV3VerifiedQvic } from '../../src/core/crypto/v3/m2/qvic.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { buildV3M2RecoveryFixture } from '../helpers/v3-m2-recovery-fixture.mjs';

const PRIVATE_PREFIX = Uint8Array.from(Buffer.from(
  '3054020100300b060960864801650304040304428040', 'hex',
));
const te = new TextEncoder();
let candidate;
let carrier;
let digestProvider;
let multiRecordCarrierPromise;
let operations;
let recipientPublicKey;

function reference(publicKey) {
  const digest = digestExploratoryV3HashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-KEY-OBJECT-GENERATION-1' }),
      Object.freeze({ id: 2, type: 'ASCII_ID', value: 'ML-KEM-1024-FIPS203-v1' }),
      Object.freeze({ id: 3, type: 'ASCII_ID', value: 'ML-KEM-1024-RAW-EK-v1' }),
      Object.freeze({ id: 4, type: 'OCTETS', value: publicKey }),
    ]),
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  return createExploratoryV3TypedReference({ digest, purpose: V3_DIGEST_PURPOSES.publicKeyRef });
}

function seedDer(seed) {
  const output = new Uint8Array(86);
  output.set(PRIVATE_PREFIX);
  output.set(seed, PRIVATE_PREFIX.byteLength);
  return output;
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

async function multiRecordCarrier() {
  multiRecordCarrierPromise ??= (async () => {
    const fixture = await buildV3M2RecoveryFixture({ qvrpByteLength: 2_200_000 });
    const sealed = await createExploratoryV3Qvcs({
      authorizeCreation: async () => true,
      creationTransaction: createExploratoryV3QvcsCreationTransaction(),
      digestProvider,
      innerCapsuleBytes: fixture.capsules[0],
      operations,
      participantBindingKind: 0,
      participantId: new Uint8Array(32),
      participantSetReferenceDigest: new Uint8Array(64),
      recipientPublicKey,
      recipientPublicKeyRef: candidate.claimedPublicKeyRef,
    });
    const bytes = sealed.bytes;
    const structure = await readExploratoryV3QvcsStructureSource({
      source: createExploratoryV3MemoryByteSource(bytes),
    });
    assert.ok(structure.recordCount > 1);
    return { bytes, structure };
  })();
  return multiRecordCarrierPromise;
}

function recordTagOffset(structure, targetIndex) {
  let offset = V3_QVCS_HEADER_BYTES;
  for (let index = 0; index < structure.recordCount; index += 1) {
    const length = index + 1 < structure.recordCount
      ? V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
      : structure.paddedPlaintextLength
        - (index * V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
    offset += 8 + length;
    if (index === targetIndex) return offset;
    offset += 16;
  }
  throw new RangeError('QVCS record index is outside the fixture');
}

async function aesKey(key, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, [usage]);
}

function spoolHarness({ cleanupFails = false, controller, tamperRead = false } = {}) {
  const stores = [];
  const counters = { decrypt: 0, encrypt: 0, remove: 0 };
  const spoolOperations = defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      const store = { chunks: [], data: null, removed: false };
      stores.push(store);
      return store;
    },
    decryptRecord: ({ aad, ciphertext, key, nonce, tag }) => {
      counters.decrypt += 1;
      const decipher = nodeCrypto.createDecipheriv('aes-256-gcm', key, nonce, {
        authTagLength: 16,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      return Uint8Array.from(Buffer.concat([
        decipher.update(ciphertext), decipher.final(),
      ]));
    },
    encryptRecord: ({ aad, key, nonce, plaintext }) => {
      counters.encrypt += 1;
      const cipher = nodeCrypto.createCipheriv('aes-256-gcm', key, nonce, {
        authTagLength: 16,
      });
      cipher.setAAD(aad);
      const ciphertext = Uint8Array.from(Buffer.concat([
        cipher.update(plaintext), cipher.final(),
      ]));
      controller?.abort();
      return { ciphertext, tag: Uint8Array.from(cipher.getAuthTag()) };
    },
    finishStore: async ({ expectedByteLength, store }) => {
      const total = store.chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
      store.data = new Uint8Array(total);
      let offset = 0;
      for (const chunk of store.chunks) {
        store.data.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return BigInt(total) === expectedByteLength;
    },
    quarantineStore: async ({ store }) => {
      if (cleanupFails) return false;
      store.removed = true;
      return true;
    },
    randomBytes: async ({ bytes }) => Uint8Array.from({ length: bytes }, (_, index) => index),
    readStore: async ({ length, offset, store }) => {
      const output = store.data.slice(Number(offset), Number(offset) + length);
      if (tamperRead && output.byteLength > 0) output[output.byteLength - 1] ^= 1;
      return output;
    },
    removeStore: async ({ store }) => {
      counters.remove += 1;
      if (cleanupFails) return false;
      store.removed = true;
      store.data?.fill(0);
      return true;
    },
    writeStore: async ({ bytes, store }) => {
      store.chunks.push(Uint8Array.from(bytes));
      return true;
    },
  });
  return { counters, spoolOperations, stores };
}

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  let encapsulationCounter = 0;
  let randomCounter = 0;
  const preflightSeed = new Uint8Array(64).fill(0x55);
  const preflightKeys = ml_kem1024.keygen(preflightSeed);
  const preflightPair = ml_kem1024.encapsulate(preflightKeys.publicKey, new Uint8Array(32).fill(0x66));
  operations = defineExploratoryV3QvcsOperations({
    decapsulate: ({ ciphertext, privateKey }) => Uint8Array.from(
      ml_kem1024.decapsulate(ciphertext, privateKey),
    ),
    decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
      const combined = new Uint8Array(ciphertext.byteLength + tag.byteLength);
      combined.set(ciphertext);
      combined.set(tag, ciphertext.byteLength);
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.decrypt(
        { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
        await aesKey(key, 'decrypt'),
        combined,
      ));
    },
    encryptRecord: async ({ aad, key, nonce, plaintext }) => {
      const combined = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt(
        { additionalData: aad, iv: nonce, name: 'AES-GCM', tagLength: 128 },
        await aesKey(key, 'encrypt'),
        plaintext,
      ));
      return {
        ciphertext: combined.slice(0, -16),
        tag: combined.slice(-16),
      };
    },
    encapsulate: ({ publicKey }) => {
      encapsulationCounter += 1;
      const randomness = new Uint8Array(32).fill(encapsulationCounter & 0xff);
      const result = ml_kem1024.encapsulate(publicKey, randomness);
      return {
        ciphertext: Uint8Array.from(result.cipherText),
        sharedSecret: Uint8Array.from(result.sharedSecret),
      };
    },
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(
      kmac256(key, input, { dkLen: outputBytes, personalization: te.encode(customization) }),
    ),
    preflight: () => ({
      ciphertext: Uint8Array.from(preflightPair.cipherText),
      privateKey: Uint8Array.from(preflightKeys.secretKey),
      publicKey: Uint8Array.from(preflightKeys.publicKey),
      sharedSecret: Uint8Array.from(preflightPair.sharedSecret),
    }),
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill((++randomCounter) & 0xff),
    seedExpand: ({ seed }) => {
      const result = ml_kem1024.keygen(seed);
      return {
        privateKey: Uint8Array.from(result.secretKey),
        publicKey: Uint8Array.from(result.publicKey),
      };
    },
    sha3_256: ({ bytes }) => Uint8Array.from(sha3_256(bytes)),
  });
  const seed = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
  const keys = ml_kem1024.keygen(seed);
  recipientPublicKey = Uint8Array.from(keys.publicKey);
  const claimedPublicKeyRef = reference(keys.publicKey);
  candidate = {
    claimedPublicKeyRef,
    kemSuiteId: 'ML-KEM-1024-FIPS203-v1',
    keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
    privateKeyDer: seedDer(seed),
    privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1',
  };
  const innerCapsuleBytes = Uint8Array.from(await readFile(
    'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
  ));
  carrier = (await createExploratoryV3Qvcs({
    authorizeCreation: async () => true,
    creationTransaction: createExploratoryV3QvcsCreationTransaction(),
    digestProvider,
    innerCapsuleBytes,
    operations,
    participantBindingKind: 0,
    participantId: new Uint8Array(32),
    participantSetReferenceDigest: new Uint8Array(64),
    recipientPublicKey: keys.publicKey,
    recipientPublicKeyRef: claimedPublicKeyRef,
  })).bytes;
});

test('QVCS opens only after fixed candidate checks and complete record authentication', async () => {
  const counter = {};
  const opened = await openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: carrier,
    candidates: [candidate],
    digestProvider,
    operations,
    testOnlyWorkCounter: counter,
  });
  assert.equal(opened.authenticated, true);
  assert.equal(opened.innerCapsuleVerified, true);
  assert.equal(opened.verifiedCapsule.stage9Eligible, true);
  assert.equal(opened.decryptionPasses, 1);
  assert.deepEqual({
    carrierDecapsulationCalls: counter.carrierDecapsulationCalls,
    gcmDecryptCalls: counter.gcmDecryptCalls,
    pairwiseDecapsulationCalls: counter.pairwiseDecapsulationCalls,
    pairwiseEncapsulationCalls: counter.pairwiseEncapsulationCalls,
    preflightCalls: counter.preflightCalls,
    seedExpandCalls: counter.seedExpandCalls,
  }, {
    carrierDecapsulationCalls: 1,
    gcmDecryptCalls: 1,
    pairwiseDecapsulationCalls: 1,
    pairwiseEncapsulationCalls: 1,
    preflightCalls: 1,
    seedExpandCalls: 1,
  });
  assert.equal(opened.plaintextReleaseEnabled, false);
});

test('the transactional recovery facade coarsens authenticated QVCS coverage failure', async () => {
  const opened = await openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: carrier,
    candidates: [candidate],
    digestProvider,
    operations,
  });
  const expectedStateRef = opened.verifiedCapsule.closure.records.find(
    ({ reference: recordReference }) => recordReference.objectType === 'archive-state',
  ).reference;
  const stage10 = aggregateExploratoryV3RecoveryCapsules({
    capsules: [opened.verifiedCapsule],
    recoveryIntent: { expectedStateRef },
  });
  let commitCalls = 0;
  let releaseAuthorizationCalls = 0;
  let secretAuthorizationCalls = 0;
  await assert.rejects(reconstructExploratoryV3ArchiveToTransactionalPublication({
    authorizePlaintextRelease: async () => {
      releaseAuthorizationCalls += 1;
      return true;
    },
    authorizeSecretWork: async () => {
      secretAuthorizationCalls += 1;
      return true;
    },
    stage10,
    stage12PublicationOperations: {
      commit: async () => { commitCalls += 1; return true; },
    },
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(secretAuthorizationCalls, 0);
  assert.equal(releaseAuthorizationCalls, 0);
  assert.equal(commitCalls, 0);
});

test('QVCS validates and trial-decrypts every sorted candidate without early success', async () => {
  const otherSeed = new Uint8Array(64).fill(0x91);
  const otherKeys = ml_kem1024.keygen(otherSeed);
  const other = {
    ...candidate,
    claimedPublicKeyRef: reference(otherKeys.publicKey),
    privateKeyDer: seedDer(otherSeed),
  };
  const counter = {};
  const opened = await openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: carrier,
    candidates: [other, candidate],
    digestProvider,
    operations,
    testOnlyWorkCounter: counter,
  });
  assert.equal(opened.authenticated, true);
  assert.equal(counter.seedExpandCalls, 2);
  assert.equal(counter.pairwiseEncapsulationCalls, 2);
  assert.equal(counter.pairwiseDecapsulationCalls, 2);
  assert.equal(counter.carrierDecapsulationCalls, 2);
});

test('QVCS candidate inconsistency completes pairwise work but performs no carrier trial', async () => {
  const first = candidate.claimedPublicKeyRef.digestValue[0] === '0' ? '1' : '0';
  const wrongReference = {
    ...candidate.claimedPublicKeyRef,
    digestValue: `${first}${candidate.claimedPublicKeyRef.digestValue.slice(1)}`,
  };
  const inconsistent = { ...candidate, claimedPublicKeyRef: wrongReference };
  const counter = {};
  await assert.rejects(openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: carrier,
    candidates: [inconsistent],
    digestProvider,
    operations,
    testOnlyWorkCounter: counter,
  }), m2Error(V3_M2_ERROR_CODES.POLICY_INELIGIBLE));
  assert.equal(counter.seedExpandCalls, 1);
  assert.equal(counter.pairwiseEncapsulationCalls, 1);
  assert.equal(counter.pairwiseDecapsulationCalls, 1);
  assert.equal(counter.carrierDecapsulationCalls ?? 0, 0);
  assert.equal(counter.gcmDecryptCalls ?? 0, 0);
});

test('zero and structurally invalid candidates perform no provider preflight', async () => {
  for (const candidates of [[], [{ ...candidate, privateKeyDer: new Uint8Array(85) }]]) {
    const counter = {};
    await assert.rejects(openExploratoryV3Qvcs({
      authorizeSecretWork: async () => true,
      bytes: carrier,
      candidates,
      digestProvider,
      operations,
      testOnlyWorkCounter: counter,
    }), m2Error(candidates.length === 0
      ? V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT : V3_M2_ERROR_CODES.POLICY_INELIGIBLE));
    assert.equal(counter.preflightCalls ?? 0, 0);
    assert.equal(counter.gcmDecryptCalls ?? 0, 0);
  }
});

test('QVCS key-check and record-tag tamper are coarsened with zero capsule release', async () => {
  const keyCheck = Uint8Array.from(carrier);
  keyCheck[1_636] ^= 1;
  const recordTag = Uint8Array.from(carrier);
  recordTag[recordTag.byteLength - 1] ^= 1;
  const vectors = [
    { bytes: keyCheck, expectedGcm: 0 },
    { bytes: recordTag, expectedGcm: 1 },
  ];
  for (const vector of vectors) {
    const counter = {};
    await assert.rejects(openExploratoryV3Qvcs({
      authorizeSecretWork: async () => true,
      bytes: vector.bytes,
      candidates: [candidate],
      digestProvider,
      operations,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
    assert.equal(counter.gcmDecryptCalls ?? 0, vector.expectedGcm);
  }
});

test('QVCS consumes the immutable cross-language open and tamper corpus', async () => {
  const root = 'docs/schema/corpus/v3/m2/qvcs-open';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  assert.equal(index.status, 'exploratory-disabled');
  assert.equal(index.networkResolutionCount, 0);
  for (const vector of index.vectors) {
    const bytes = Uint8Array.from(await readFile(`${root}/${vector.file}`));
    assert.equal(nodeCrypto.createHash('sha3-512').update(bytes).digest('hex'), vector.sha3_512);
    const counter = {};
    const opening = openExploratoryV3Qvcs({
      authorizeSecretWork: async () => true,
      bytes,
      candidates: [candidate],
      digestProvider,
      operations,
      testOnlyWorkCounter: counter,
    });
    if (vector.outcome === 'positive') {
      const opened = await opening;
      assert.equal(opened.innerCapsuleVerified, true);
      assert.equal(vector.expectedInnerCapsuleCallbackCount, 1);
    } else {
      await assert.rejects(opening, m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
      assert.equal(vector.expectedInnerCapsuleCallbackCount, 0);
    }
    assert.deepEqual(counter, vector.expectedWork);
  }
});

test('personal sealed archive package creation independently self-checks and reopens', async () => {
  const innerCapsuleBytes = Uint8Array.from(await readFile(
    'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
  ));
  const archivePackage = await createExploratoryV3PersonalArchivePackage({
    authorizeCreation: async () => true,
    carrierKind: 'qvcs',
    digestProvider,
    innerCapsuleBytes: [innerCapsuleBytes],
    operations,
    sealedRecipients: [{
      recipientPublicKey,
      recipientPublicKeyRef: candidate.claimedPublicKeyRef,
    }],
  });
  assert.equal(archivePackage.selfChecked, true);
  assert.equal(archivePackage.capsuleCount, 1);
  const opened = await openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: archivePackage.carriers[0],
    candidates: [candidate],
    digestProvider,
    operations,
  });
  assert.equal(opened.verifiedCapsule.stage9Eligible, true);
  assert.equal(opened.plaintextReleaseEnabled, false);
});

test('sealed carriers open into the full authenticated stage-11 recovery pipeline', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const vector = index.vectors[0];
  const opened = [];
  let outerProviderWork = 0;
  for (const capsule of vector.capsules) {
    const counter = {};
    opened.push((await openExploratoryV3Qvcs({
      authorizeSecretWork: async () => true,
      bytes: Uint8Array.from(await readFile(`${root}/${capsule.file}`)),
      candidates: [candidate],
      digestProvider,
      operations,
      testOnlyWorkCounter: counter,
    })).verifiedCapsule);
    outerProviderWork += Object.values(counter).reduce((sum, count) => sum + count, 0);
  }
  const stage10 = aggregateExploratoryV3RecoveryCapsules({
    capsules: opened,
    recoveryIntent: { expectedStateRef: index.expectedStateRef },
  });
  const fixture = await buildV3M2RecoveryFixture();
  const rs = {};
  let callbackCount = 0;
  await reconstructExploratoryV3Archive({
    authorizePlaintextRelease: async () => true,
    authorizeSecretWork: async () => true,
    consume: (_plaintext, context) => {
      callbackCount += 1;
      assert.deepEqual(context.qvrp.entries, [fixture.expectedEntry]);
    },
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10,
    testOnlyRsWorkCounter: rs,
  });
  assert.equal(rs.chargedWorkUnits, BigInt(vector.expectedWorkCount));
  assert.equal(callbackCount, vector.expectedPlaintextCallbackCount);
  assert.equal(outerProviderWork + 8, vector.expectedProviderWorkCount);
});

test('source-native sealed carriers recover through encrypted QVFR handoffs and clean them', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const vector = index.vectors[0];
  const spool = spoolHarness();
  const opened = [];
  for (const capsule of vector.capsules) {
    opened.push((await openExploratoryV3QvcsSource({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      digestProvider,
      operations,
      source: createExploratoryV3MemoryByteSource(Uint8Array.from(
        await readFile(`${root}/${capsule.file}`),
      )),
      spoolOperations: spool.spoolOperations,
    })).verifiedCapsule);
  }
  const stage10 = aggregateExploratoryV3RecoveryCapsules({
    capsules: opened,
    recoveryIntent: { expectedStateRef: index.expectedStateRef },
  });
  const fixture = await buildV3M2RecoveryFixture();
  let callbackCount = 0;
  await reconstructExploratoryV3ArchiveWithTransactionalSpool({
    authorizePlaintextRelease: async () => true,
    authorizeSecretWork: async () => true,
    consume: () => {
      callbackCount += 1;
      assert.ok(spool.stores.slice(0, opened.length).every(({ removed }) => removed));
    },
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10,
    transactionalSpoolOperations: spool.spoolOperations,
  });
  assert.equal(callbackCount, 1);
  assert.equal(spool.stores.length, opened.length + 1);
  assert.equal(spool.counters.decrypt, spool.stores.length);
  assert.ok(spool.stores.every(({ removed }) => removed));
  assert.ok(spool.stores.every(({ data }) => data === null
    || data.every((byte) => byte === 0)));
  assert.ok(opened.every(({ capsule }) => capsule.share.evaluations.every((byte) => byte === 0)));
  assert.ok(opened.every((capsule) => !isExploratoryV3VerifiedQvic(capsule)));
});

test('QVCS cancellation after provider return schedules no later secret work', async () => {
  const controller = new AbortController();
  const cancelling = defineExploratoryV3QvcsOperations({
    ...operations,
    preflight: async (input) => {
      const result = await operations.preflight(input);
      controller.abort();
      return result;
    },
  });
  const counter = {};
  await assert.rejects(openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: carrier,
    candidates: [candidate],
    digestProvider,
    operations: cancelling,
    signal: controller.signal,
    testOnlyWorkCounter: counter,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(counter.preflightCalls, 1);
  assert.equal(counter.seedExpandCalls ?? 0, 0);
  assert.equal(counter.gcmDecryptCalls ?? 0, 0);
});

test('source-native QVCS performs fixed two-pass opening and hands off only encrypted QVFR', async () => {
  const spool = spoolHarness();
  const counter = {};
  const opened = await openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: createExploratoryV3MemoryByteSource(carrier),
    spoolOperations: spool.spoolOperations,
    testOnlyWorkCounter: counter,
  });
  assert.equal(opened.authenticated, true);
  assert.equal(opened.sourceNative, true);
  assert.equal(opened.decryptionPasses, 2);
  assert.equal(opened.authenticatedQvfrSpoolHandoff, true);
  assert.equal(opened.verifiedCapsule.stage9Eligible, true);
  assert.equal(opened.plaintextReleaseEnabled, false);
  assert.equal(counter.gcmDecryptCalls, 2);
  assert.equal(spool.counters.encrypt, 1);
  assert.equal(spool.counters.decrypt, 0);
  assert.equal(spool.stores[0].removed, false);
  await rollbackExploratoryV3SourceBackedQvcsCapsule({
    verifiedCapsule: opened.verifiedCapsule,
  });
  assert.equal(spool.counters.remove, 1);
  assert.equal(spool.stores[0].removed, true);
  assert.ok(spool.stores[0].data.every((byte) => byte === 0));
  assert.ok(opened.verifiedCapsule.capsule.share.evaluations.every((byte) => byte === 0));
  assert.equal(isExploratoryV3VerifiedQvic(opened.verifiedCapsule), false);
  assert.ok(opened.verifiedCapsule.capsule.descriptorBytes.every((byte) => byte === 0));
  assert.ok(opened.verifiedCapsule.capsule.closureCarrierBytes.every((byte) => byte === 0));
  assert.ok(opened.verifiedCapsule.capsule.merkleProof.every((byte) => byte === 0));
});

test('source-native multi-record QVCS authenticates exactly two passes and ignores pass-1 hidden fields', {
  timeout: 30_000,
}, async () => {
  const fixture = await multiRecordCarrier();
  assert.ok(fixture.structure.paddedPlaintextLength > 1_048_576);
  const inMemoryCounter = {};
  const inMemory = await openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: fixture.bytes,
    candidates: [candidate],
    digestProvider,
    operations,
    testOnlyWorkCounter: inMemoryCounter,
  });
  assert.equal(inMemory.verifiedCapsule.stage9Eligible, true);
  assert.equal(inMemoryCounter.gcmDecryptCalls, fixture.structure.recordCount);
  let providerDecryptCalls = 0;
  const pass1HiddenFault = defineExploratoryV3QvcsOperations({
    ...operations,
    decryptRecord: async (input) => {
      const plaintext = await operations.decryptRecord(input);
      if (providerDecryptCalls < fixture.structure.recordCount) plaintext[0] ^= 0xff;
      providerDecryptCalls += 1;
      return plaintext;
    },
  });
  const spool = spoolHarness();
  const counter = {};
  const opened = await openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations: pass1HiddenFault,
    source: createExploratoryV3MemoryByteSource(fixture.bytes),
    spoolOperations: spool.spoolOperations,
    testOnlyWorkCounter: counter,
  });
  assert.equal(opened.verifiedCapsule.stage9Eligible, true);
  assert.equal(counter.gcmDecryptCalls, 2 * fixture.structure.recordCount);
  assert.equal(providerDecryptCalls, 2 * fixture.structure.recordCount);
  assert.ok(spool.counters.encrypt > 1);
  await rollbackExploratoryV3SourceBackedQvcsCapsule({
    verifiedCapsule: opened.verifiedCapsule,
  });
  assert.ok(spool.stores.every(({ removed }) => removed));
});

test('source-native multi-record QVCS has exact record-f failure schedules and zero release', {
  timeout: 30_000,
}, async () => {
  const fixture = await multiRecordCarrier();
  const pass1FailureIndex = 1;
  const pass1Tamper = Uint8Array.from(fixture.bytes);
  pass1Tamper[recordTagOffset(fixture.structure, pass1FailureIndex)] ^= 1;
  const pass1Spool = spoolHarness();
  const pass1Counter = {};
  let releasedCapsule;
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: createExploratoryV3MemoryByteSource(pass1Tamper),
    spoolOperations: pass1Spool.spoolOperations,
    testOnlyWorkCounter: pass1Counter,
  }).then((opened) => { releasedCapsule = opened.verifiedCapsule; }),
  m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(releasedCapsule, undefined);
  assert.equal(pass1Counter.gcmDecryptCalls, pass1FailureIndex + 1);
  assert.equal(pass1Spool.stores.length, 0);

  const pass2FailureIndex = Math.min(2, fixture.structure.recordCount - 1);
  const targetTagOffset = BigInt(recordTagOffset(fixture.structure, pass2FailureIndex));
  let targetTagReads = 0;
  const changingSource = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(fixture.bytes.byteLength),
    read: ({ length, offset }) => {
      const output = fixture.bytes.slice(Number(offset), Number(offset) + length);
      if (offset === targetTagOffset && length === 16) {
        targetTagReads += 1;
        if (targetTagReads === 2) output[0] ^= 1;
      }
      return output;
    },
  });
  const pass2Spool = spoolHarness();
  const pass2Counter = {};
  releasedCapsule = undefined;
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: changingSource,
    spoolOperations: pass2Spool.spoolOperations,
    testOnlyWorkCounter: pass2Counter,
  }).then((opened) => { releasedCapsule = opened.verifiedCapsule; }),
  m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(releasedCapsule, undefined);
  assert.equal(targetTagReads, 2);
  assert.equal(
    pass2Counter.gcmDecryptCalls,
    fixture.structure.recordCount + pass2FailureIndex + 1,
  );
  assert.equal(pass2Spool.stores.length, 1);
  assert.ok(pass2Spool.stores.every(({ removed }) => removed));
  assert.ok(pass2Spool.stores.every(({ data }) => data === null
    || data.every((byte) => byte === 0)));
});

test('source-native QVCS propagates an early digest failure without rendezvous deadlock', {
  timeout: 2_000,
}, async () => {
  let streamCalls = 0;
  const failingDigestProvider = Object.freeze({
    ...digestProvider,
    createStream: (options) => {
      streamCalls += 1;
      if (streamCalls === 2) throw new Error('injected digest initialization failure');
      return digestProvider.createStream(options);
    },
  });
  const spool = spoolHarness();
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider: failingDigestProvider,
    operations,
    source: createExploratoryV3MemoryByteSource(carrier),
    spoolOperations: spool.spoolOperations,
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(streamCalls >= 2, true);
  assert.ok(spool.stores.every(({ removed }) => removed));
});

test('source-native QVCS rejects advertised-maximum excess before reads or secret work', async () => {
  let authorizationCalls = 0;
  let reads = 0;
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(V3_QVCS_LOCAL_MAXIMUM_BYTES) + 1n,
    read: ({ length }) => {
      reads += 1;
      return new Uint8Array(length);
    },
  });
  const counter = {};
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => {
      authorizationCalls += 1;
      return true;
    },
    candidates: [candidate],
    digestProvider,
    operations,
    source,
    spoolOperations: spoolHarness().spoolOperations,
    testOnlyWorkCounter: counter,
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  assert.equal(reads, 0);
  assert.equal(authorizationCalls, 0);
  assert.equal(counter.preflightCalls ?? 0, 0);
});

test('in-memory recovery rejects source-backed capsules before secret work and cleans them', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const spool = spoolHarness();
  const capsule = index.vectors[0].capsules[0];
  const opened = await openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: createExploratoryV3MemoryByteSource(Uint8Array.from(
      await readFile(`${root}/${capsule.file}`),
    )),
    spoolOperations: spool.spoolOperations,
  });
  const stage10 = aggregateExploratoryV3RecoveryCapsules({
    capsules: [opened.verifiedCapsule],
    recoveryIntent: { expectedStateRef: index.expectedStateRef },
  });
  const recoveryFixture = await buildV3M2RecoveryFixture();
  let authorizationCalls = 0;
  await assert.rejects(reconstructExploratoryV3Archive({
    authorizePlaintextRelease: async () => true,
    authorizeSecretWork: async () => {
      authorizationCalls += 1;
      return true;
    },
    consume: () => assert.fail('plaintext must not be released'),
    digestProvider: recoveryFixture.digestProvider,
    payloadOperations: recoveryFixture.payloadOperations,
    slotOperations: recoveryFixture.slotOperations,
    stage10,
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.equal(authorizationCalls, 0);
  assert.equal(spool.stores.length, 1);
  assert.equal(spool.stores[0].removed, true);
});

test('source-native QVCS tamper and cancellation release no capsule and clean staging', async () => {
  const tampered = Uint8Array.from(carrier);
  tampered[tampered.byteLength - 1] ^= 1;
  const beforeSpool = spoolHarness();
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: createExploratoryV3MemoryByteSource(tampered),
    spoolOperations: beforeSpool.spoolOperations,
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(beforeSpool.stores.length, 0);

  let tagReads = 0;
  const changingSource = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(carrier.byteLength),
    read: ({ length, offset }) => {
      const output = carrier.slice(Number(offset), Number(offset) + length);
      if (offset === BigInt(carrier.byteLength - 16) && length === 16) {
        tagReads += 1;
        if (tagReads === 2) output[15] ^= 1;
      }
      return output;
    },
  });
  const changingSpool = spoolHarness();
  const changingCounter = {};
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: changingSource,
    spoolOperations: changingSpool.spoolOperations,
    testOnlyWorkCounter: changingCounter,
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(tagReads, 2);
  assert.equal(changingCounter.gcmDecryptCalls, 2);
  assert.equal(changingSpool.stores.length, 0);

  const controller = new AbortController();
  const cancellingSpool = spoolHarness({ controller });
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    signal: controller.signal,
    source: createExploratoryV3MemoryByteSource(carrier),
    spoolOperations: cancellingSpool.spoolOperations,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(cancellingSpool.stores.length, 1);
  assert.equal(cancellingSpool.stores[0].removed, true);
  assert.equal(cancellingSpool.counters.remove, 1);
});

test('source-native QVCS coarsens an unrecoverable encrypted-spool cleanup failure', async () => {
  const spool = spoolHarness({ cleanupFails: true, tamperRead: true });
  await assert.rejects(openExploratoryV3QvcsSource({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    digestProvider,
    operations,
    source: createExploratoryV3MemoryByteSource(carrier),
    spoolOperations: spool.spoolOperations,
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(spool.stores.length, 1);
  assert.equal(spool.counters.remove, 1);
  assert.equal(spool.stores[0].removed, false);
});

test('source-native QVCS validates wire-maximum geometry without reading record bodies', async () => {
  const paddedPlaintextLength = 12_884_901_888n;
  const recordCount = 12_288;
  const recordStride = 1_048_600n;
  const byteLength = 12_885_198_468n;
  const header = new Uint8Array(1_668);
  const view = new DataView(header.buffer);
  header.set(new TextEncoder().encode('QVCS'));
  view.setUint16(4, 3, false);
  view.setUint16(8, 1, false);
  view.setUint16(10, 13, false);
  view.setUint32(12, recordCount, false);
  view.setUint32(16, 1_048_576, false);
  view.setBigUint64(20, paddedPlaintextLength, false);
  view.setBigUint64(28, paddedPlaintextLength + (24n * BigInt(recordCount)), false);
  let maximumRead = 0;
  let reads = 0;
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength,
    read: ({ length, offset }) => {
      reads += 1;
      maximumRead = Math.max(maximumRead, length);
      if (offset === 0n && length === header.byteLength) return Uint8Array.from(header);
      const relative = offset - 1_668n;
      if (length !== 8 || relative < 0n || relative % recordStride !== 0n) {
        throw new Error('unexpected maximum-geometry body read');
      }
      const index = Number(relative / recordStride);
      const recordHeader = new Uint8Array(8);
      const recordView = new DataView(recordHeader.buffer);
      recordView.setUint32(0, index, false);
      recordView.setUint32(4, 1_048_576, false);
      return recordHeader;
    },
  });
  const structure = await readExploratoryV3QvcsStructureSource({ source });
  assert.equal(structure.recordCount, recordCount);
  assert.equal(structure.paddedPlaintextLength, Number(paddedPlaintextLength));
  assert.equal(reads, recordCount + 1);
  assert.equal(maximumRead, header.byteLength);
  assert.equal(structure.plaintextReleaseEnabled, false);
});
