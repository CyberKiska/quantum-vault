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
} from '../../src/core/crypto/v3/m2/recovery.js';
import {
  createExploratoryV3Qvcs,
  createExploratoryV3QvcsCreationTransaction,
  defineExploratoryV3QvcsOperations,
  openExploratoryV3Qvcs,
} from '../../src/core/crypto/v3/m2/qvcs.js';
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

async function aesKey(key, usage) {
  return nodeCrypto.webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, [usage]);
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
