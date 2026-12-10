import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  defineExploratoryV3PayloadOperations,
} from '../../src/core/crypto/v3/qenc/payload.js';
import {
  defineExploratoryV3SlotOperations,
  unwrapExploratoryV3DekWithWebCrypto,
} from '../../src/core/crypto/v3/qenc/slots.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../../src/core/crypto/v3/digest-profile.js';
import {
  V3_M2_ERROR_CODES,
  V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  createExploratoryV3PersonalArchivePackage,
} from '../../src/core/crypto/v3/m2/archive-package.js';
import {
  aggregateExploratoryV3RecoveryCapsules,
  publicExploratoryV3RecoveryAdmissionResult,
  reconstructExploratoryV3Archive,
  reconstructExploratoryV3ArchiveToTransactionalPublication,
  reconstructExploratoryV3ArchiveWithTransactionalSpool,
} from '../../src/core/crypto/v3/m2/recovery.js';
import {
  importExploratoryV3RecoveryIntent,
} from '../../src/core/crypto/v3/m2/recovery-intent.js';
import {
  createExploratoryV3MemoryByteSource,
  createExploratoryV3VerifiedSnapshotByteSource,
  isExploratoryV3StableSnapshotByteSource,
  readExploratoryV3ByteSource,
  defineExploratoryV3ImmutableByteSource,
} from '../../src/core/crypto/v3/m2/byte-source.js';
import {
  V3_QVCS_HEADER_BYTES,
  V3_QVCS_LOCAL_MAXIMUM_BYTES,
  V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES,
  createExploratoryV3Qvcs,
  withExploratoryV3QvcsCreationSource,
  createExploratoryV3QvcsCreationTransaction,
  defineExploratoryV3QvcsOperations,
  openExploratoryV3Qvcs,
  openExploratoryV3QvcsSource,
  readExploratoryV3QvcsStructure,
  readExploratoryV3QvcsStructureSource,
  resealExploratoryV3Qvcs,
  rollbackExploratoryV3SourceBackedQvcsCapsule,
  withExploratoryV3QvcsRecoveryBatch,
  withExploratoryV3QvcsSourceRecoveryBatch,
} from '../../src/core/crypto/v3/m2/qvcs.js';
import {
  defineExploratoryV3TransactionalSpoolOperations,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import {
  disposeExploratoryV3VerifiedQvic,
  isExploratoryV3VerifiedQvic,
} from '../../src/core/crypto/v3/m2/qvic.js';
import {
  openExploratoryV3QvctSource,
  writeExploratoryV3Qvct,
} from '../../src/core/crypto/v3/m2/qvct.js';
import {
  V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS,
  V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
  createExploratoryV3RecoveryProviderPlan,
  isExploratoryV3RecoveryProviderPreflightReceipt,
} from '../../src/core/crypto/v3/m2/recovery-provider-preflight.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  bindV3M2TestRecoveryProvider,
  buildV3M2RecoveryFixture,
} from '../helpers/v3-m2-recovery-fixture.mjs';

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

function invalidDigestProviders(provider) {
  const { createStream: _createStream, ...missingCreateStream } = provider;
  return [
    {
      id: 'descriptor',
      provider: { ...provider, format: `${provider.format}-invalid` },
    },
    { id: 'member', provider: missingCreateStream },
    {
      id: 'status',
      provider: { ...provider, status: 'operational' },
    },
  ];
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
  const counters = { readHeaders: 0, remove: 0, stagedRecords: 0 };
  const spoolOperations = defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      const store = { chunks: [], data: null, removed: false };
      stores.push(store);
      return store;
    },
    decryptRecord: operations.decryptRecord,
    encryptRecord: operations.encryptRecord,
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
    randomBytes: operations.randomBytes,
    readStore: async ({ length, offset, store }) => {
      if (length === 8) counters.readHeaders += 1;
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
      if (bytes.byteLength === 8) counters.stagedRecords += 1;
      store.chunks.push(Uint8Array.from(bytes));
      controller?.abort();
      return true;
    },
  });
  return { counters, spoolOperations, stores };
}

function stage11OperationsBoundToRecoveryProvider(fixture) {
  return Object.freeze({
    payloadOperations: defineExploratoryV3PayloadOperations({
      decryptRecord: operations.decryptRecord,
      encryptRecord: operations.encryptRecord,
      kmac256: operations.kmac256,
    }),
    slotOperations: defineExploratoryV3SlotOperations({
      kmac256: operations.kmac256,
      unwrapDek: operations.unwrapDek,
      wrapDek: fixture.slotOperations.wrapDek,
    }),
  });
}

function recoveryProviderPlan({
  payloadOperations = operations,
  slotOperations = operations,
  transactionalSpoolOperations = operations,
} = {}) {
  return createExploratoryV3RecoveryProviderPlan({
    carrierKind: 'qvcs',
    carrierOperations: operations,
    payloadOperations,
    slotOperations,
    transactionalSpoolOperations,
  });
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
    decapsulate: ({ ciphertext, seed }) => {
      const { secretKey } = ml_kem1024.keygen(seed);
      try { return Uint8Array.from(ml_kem1024.decapsulate(ciphertext, secretKey)); } finally { secretKey.fill(0); }
    },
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
      publicKey: Uint8Array.from(preflightKeys.publicKey),
      seed: Uint8Array.from(preflightSeed),
      sharedSecret: Uint8Array.from(preflightPair.sharedSecret),
    }),
    randomBytes: ({ bytes }) => new Uint8Array(bytes).fill((++randomCounter) & 0xff),
    seedExpand: ({ seed }) => {
      const result = ml_kem1024.keygen(seed);
      try { return { publicKey: Uint8Array.from(result.publicKey) }; } finally { result.secretKey.fill(0); }
    },
    unwrapDek: ({ kek, wrappedDek }) => unwrapExploratoryV3DekWithWebCrypto({ subtle: nodeCrypto.webcrypto.subtle, kek, wrappedDek }),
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

test('one readable transparent or real sealed 3-of-4 capsule has no private inventory or dictionary oracle', async () => {
  const guesses = ['authenticated recovery output\n', 'unrelated alternative content\n'];
  assert.equal(te.encode(guesses[0]).length, te.encode(guesses[1]).length);
  const entryDigests = guesses.map((guess) => digestExploratoryV3HashFrame({
    digestProvider,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
    fields: [
      { id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' },
      { id: 2, type: 'UINT64', value: te.encode(guess).length },
      { id: 3, type: 'OCTETS', value: te.encode(guess) },
    ],
  }));
  const sentinels = [
    ...guesses, 'restored/output.txt', 'text/plain', 'a5'.repeat(32),
    ...entryDigests.map((bytes) => Buffer.from(bytes).toString('hex')),
  ];
  const binarySentinels = [
    ...sentinels.map((value) => Buffer.from(value)),
    Buffer.alloc(32, 0xa5), ...entryDigests.map((bytes) => Buffer.from(bytes)),
  ];
  // The observer receives one carrier and, for QVCS, its opening key only.
  function inspectObserverResult(observation, verified, bytes) {
    const closure = verified.closure;
    assert.deepEqual(closure.qvcl.closure.value.requiredRoots.map(({ role }) => role),
      ['cohort', 'envelope', 'recovery-route', 'state']);
    assert.deepEqual(closure.records.map(({ reference }) => reference.objectType),
      ['archive-state', 'custody-cohort', 'envelope', 'recovery-route']);
    assert.deepEqual(closure.qvcl.snapshot.value.inventory,
      closure.qvcl.closure.value.dependencies);
    const terminals = closure.extractionTrace.filter(({ target }) => (
      target.objectType === 'representation-manifest'
    ));
    assert.equal(terminals.length, 1);
    assert.equal(terminals[0].source.objectType, 'archive-state');
    assert.equal(terminals[0].path, '/representationManifestRef');
    assert.equal(closure.records.find(({ reference }) => (
      reference.objectType === 'custody-cohort'
    )).value.shareThreshold, 3);
    const seen = new Set();
    function visit(value) {
      if (!value || typeof value !== 'object' || seen.has(value)) return;
      seen.add(value);
      if (value instanceof Uint8Array) {
        for (const sentinel of binarySentinels) {
          assert.equal(Buffer.from(value).includes(sentinel), false);
        }
        return;
      }
      assert.notEqual(value.objectType, 'representation-entry');
      for (const [key, child] of Object.entries(value)) {
        assert.ok(!['entries', 'logicalName', 'mediaType', 'salt'].includes(key));
        if (typeof child === 'string') {
          for (const sentinel of sentinels) assert.equal(child.includes(sentinel), false);
        } else visit(child);
      }
    }
    visit(observation);
    visit(bytes);
  }
  for (const entryText of guesses) {
    const fixture = await buildV3M2RecoveryFixture({ entryText, shareCount: 4, shareThreshold: 3 });
    const before = { ...fixture.workCounter };
    const transparent = await writeExploratoryV3Qvct({
      digestProvider, innerCapsuleBytes: fixture.capsules[0],
    });
    const publicResult = await openExploratoryV3QvctSource({
      source: createExploratoryV3MemoryByteSource(transparent.bytes), digestProvider,
    });
    const sealed = await createExploratoryV3Qvcs({
      authorizeCreation: async () => true,
      creationTransaction: createExploratoryV3QvcsCreationTransaction(),
      digestProvider, innerCapsuleBytes: fixture.capsules[0], operations,
      participantBindingKind: 0, participantId: new Uint8Array(32),
      participantSetReferenceDigest: new Uint8Array(64), recipientPublicKey,
      recipientPublicKeyRef: candidate.claimedPublicKeyRef,
    });
    const counts = {};
    const opened = await openExploratoryV3Qvcs({
      authorizeSecretWork: async () => true, bytes: sealed.bytes,
      candidates: [candidate], digestProvider, operations, testOnlyWorkCounter: counts,
    });
    try {
      inspectObserverResult(publicResult, publicResult.verifiedCapsule, transparent.bytes);
      inspectObserverResult(opened, opened.verifiedCapsule, sealed.bytes);
      assert.equal(counts.carrierDecapsulationCalls, 1);
      assert.equal(opened.authenticated, true);
      assert.deepEqual(fixture.workCounter, before, 'no payload reconstruction or decryption');
    } finally {
      disposeExploratoryV3VerifiedQvic({ verifiedCapsule: publicResult.verifiedCapsule });
      disposeExploratoryV3VerifiedQvic({ verifiedCapsule: opened.verifiedCapsule });
    }
  }
});

test('the in-memory recovery batch preflights and normalizes once before all carrier trials',
  async () => {
    const counter = {};
    const authorizationOrder = [];
    let batchInfo;
    let verifiedCapsules;
    await withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async ({ carrierIndex }) => {
        authorizationOrder.push(carrierIndex);
        return true;
      },
      candidates: [candidate],
      carriers: [carrier, carrier],
      consume: async (capsules, info) => {
        verifiedCapsules = capsules;
        batchInfo = info;
        assert.ok(capsules.every((capsule) => capsule.stage9Eligible));
        return true;
      },
      digestProvider,
      operations,
      testOnlyWorkCounter: counter,
    });
    assert.deepEqual(authorizationOrder, [0, 1]);
    assert.equal(batchInfo.recoveryWideProviderPreflight, true);
    assert.equal(batchInfo.providerPreflightCalls, 1);
    assert.equal(batchInfo.candidateNormalizationPasses, 1);
    assert.equal(batchInfo.carrierCount, 2);
    assert.equal(isExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind: 'qvcs',
      digestProvider,
      operations,
      receipt: batchInfo.providerPreflightReceipt,
    }), true);
    assert.equal(isExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind: 'qvcs',
      digestProvider,
      operations,
      receipt: Object.freeze({}),
    }), false);
    assert.equal(isExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind: 'qvcs',
      digestProvider,
      operations: defineExploratoryV3QvcsOperations({ ...operations }),
      receipt: batchInfo.providerPreflightReceipt,
    }), false);
    assert.equal(isExploratoryV3RecoveryProviderPreflightReceipt({
      carrierKind: 'qvcs',
      digestProvider: Object.freeze({ ...digestProvider }),
      operations,
      receipt: batchInfo.providerPreflightReceipt,
    }), false);
    assert.ok(verifiedCapsules.every((capsule) => !isExploratoryV3VerifiedQvic(capsule)));
    assert.ok(verifiedCapsules.every(({ capsule }) => (
      capsule.share.evaluations.every((byte) => byte === 0)
    )));
    assert.equal(counter.preflightCalls, 1);
    assert.deepEqual(
      counter.recoveryProviderPreflightOperationCalls,
      V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_CALL_COUNTS,
    );
    assert.deepEqual(
      counter.recoveryProviderPreflightTrace,
      V3_QVCS_RECOVERY_PROVIDER_PREFLIGHT_TRACE,
    );
    assert.equal(counter.seedExpandCalls, 1);
    assert.equal(counter.pairwiseEncapsulationCalls, 1);
    assert.equal(counter.pairwiseDecapsulationCalls, 1);
    assert.equal(counter.carrierDecapsulationCalls, 2);
    assert.equal(counter.gcmDecryptCalls, 2);
  });

test('the recovery batch can exclude unopened carriers and copies while opening every carrier exactly once',
  async () => {
    const innerCapsuleBytes = Uint8Array.from(await readFile(
      'docs/schema/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic',
    ));
    const seal = async (publicKey) => (await createExploratoryV3Qvcs({
      authorizeCreation: async () => true,
      creationTransaction: createExploratoryV3QvcsCreationTransaction(),
      digestProvider,
      innerCapsuleBytes: Uint8Array.from(innerCapsuleBytes),
      operations,
      participantBindingKind: 0,
      participantId: new Uint8Array(32),
      participantSetReferenceDigest: new Uint8Array(64),
      recipientPublicKey: publicKey,
      recipientPublicKeyRef: reference(publicKey),
    })).bytes;
    const resealed = await seal(recipientPublicKey);
    const foreign = await seal(Uint8Array.from(ml_kem1024.keygen(new Uint8Array(64).fill(9)).publicKey));
    const damaged = Uint8Array.from(carrier);
    damaged[damaged.length - 1] ^= 1;
    assert.notDeepEqual(resealed, carrier);

    // A locked carrier, a damaged one and a second carrier of the same inner capsule contribute nothing;
    // each of the four carriers is trialled exactly once under one preflight and one normalization.
    const counter = {};
    const report = {};
    let consumed;
    await withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier, damaged, resealed, foreign],
      consume: async (capsules, info) => { consumed = { count: capsules.length, carrierCount: info.carrierCount }; },
      digestProvider,
      excludeUnopened: true,
      operations,
      report,
      testOnlyWorkCounter: counter,
    });
    assert.deepEqual(report.carrierStatuses, ['opened', 'locked-or-corrupt', 'duplicate', 'locked-or-corrupt']);
    assert.deepEqual(consumed, { count: 1, carrierCount: 1 });
    assert.equal(counter.preflightCalls, 1);
    assert.equal(counter.carrierDecapsulationCalls, 4);
    assert.equal(counter.gcmDecryptCalls, 3);

    // Without the option the batch is all-or-nothing, exactly as before.
    let strictConsumers = 0;
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier, damaged],
      consume: async () => { strictConsumers += 1; },
      digestProvider,
      operations,
    }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
    assert.equal(strictConsumers, 0);

    // Nothing opened is still a refusal, and the statuses survive it.
    const nothing = {};
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [damaged, foreign],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      excludeUnopened: true,
      operations,
      report: nothing,
    }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
    assert.deepEqual(nothing.carrierStatuses, ['locked-or-corrupt', 'locked-or-corrupt']);

    // With no key at all every carrier stays locked, and says so, with no provider work.
    const keyless = {};
    const keylessCounter = {};
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [],
      carriers: [carrier, resealed],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      excludeUnopened: true,
      operations,
      report: keyless,
      testOnlyWorkCounter: keylessCounter,
    }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
    assert.deepEqual(keyless.carrierStatuses, ['locked-or-corrupt', 'locked-or-corrupt']);
    assert.equal(keylessCounter.carrierDecapsulationCalls ?? 0, 0);

    // Only a carrier that does not open is excluded: framing faults and cancellation still fail the batch.
    const malformed = Uint8Array.from(carrier);
    malformed[0] ^= 1;
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier, malformed],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      excludeUnopened: true,
      operations,
    }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
    // The provider fails inside the carrier's own record authentication (its last decryption; a dry run counts them,
    // the earlier ones being the preflight's) while the batch is being cancelled: a cancellation, never a locked carrier.
    let decryptions = 0;
    let failAt = Infinity;
    const cancellation = new AbortController();
    const cancellingProvider = defineExploratoryV3QvcsOperations({
      ...operations,
      decryptRecord: async (input) => {
        decryptions += 1;
        if (decryptions === failAt) {
          cancellation.abort();
          throw new Error('provider failed during cancellation');
        }
        return operations.decryptRecord(input);
      },
    });
    await withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true, candidates: [candidate], carriers: [carrier], consume: async () => true,
      digestProvider, excludeUnopened: true, operations: cancellingProvider,
    });
    failAt = decryptions;
    decryptions = 0;
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      excludeUnopened: true,
      operations: cancellingProvider,
      signal: cancellation.signal,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  });

test('the in-memory recovery batch finishes authorization and candidate checks before preflight',
  async () => {
    for (const vector of [
      {
        authorizeSecretWork: async ({ carrierIndex }) => carrierIndex === 0,
        candidates: [candidate],
        expected: V3_M2_ERROR_CODES.POLICY_INELIGIBLE,
      },
      {
        authorizeSecretWork: async () => true,
        candidates: [{ ...candidate, privateKeyDer: new Uint8Array(85) }],
        expected: V3_M2_ERROR_CODES.POLICY_INELIGIBLE,
      },
    ]) {
      const counter = {};
      await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
        authorizeSecretWork: vector.authorizeSecretWork,
        candidates: vector.candidates,
        carriers: [carrier, carrier],
        consume: async () => { throw new Error('must not be reached'); },
        digestProvider,
        operations,
        testOnlyWorkCounter: counter,
      }), m2Error(vector.expected));
      assert.equal(counter.preflightCalls ?? 0, 0);
      assert.equal(counter.seedExpandCalls ?? 0, 0);
      assert.equal(counter.carrierDecapsulationCalls ?? 0, 0);
      assert.equal(counter.gcmDecryptCalls ?? 0, 0);
    }

    const counter = {};
    const failingProvider = defineExploratoryV3QvcsOperations({
      ...operations,
      kmac256: async () => { throw new Error('provider unavailable'); },
    });
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier, carrier],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      operations: failingProvider,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.PROVIDER_FAILURE));
    assert.equal(counter.preflightCalls, 1);
    assert.equal(counter.seedExpandCalls ?? 0, 0);
    assert.equal(counter.carrierDecapsulationCalls ?? 0, 0);
    assert.equal(counter.gcmDecryptCalls ?? 0, 0);

    const cancellation = new AbortController();
    const cancellationCounter = {};
    let cancellationConsumers = 0;
    const cancellingProvider = defineExploratoryV3QvcsOperations({
      ...operations,
      kmac256: async (input) => {
        const output = await operations.kmac256(input);
        cancellation.abort();
        return output;
      },
    });
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier, carrier],
      consume: async () => { cancellationConsumers += 1; },
      digestProvider,
      operations: cancellingProvider,
      signal: cancellation.signal,
      testOnlyWorkCounter: cancellationCounter,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(cancellationCounter.preflightCalls, 1);
    assert.equal(cancellationCounter.seedExpandCalls ?? 0, 0);
    assert.equal(cancellationCounter.carrierDecapsulationCalls ?? 0, 0);
    assert.equal(cancellationCounter.gcmDecryptCalls ?? 0, 0);
    assert.equal(cancellationConsumers, 0);
  });

test('QVCS stage 5 maps invalid digest descriptor, member, and status to provider failure',
  async () => {
    for (const vector of invalidDigestProviders(digestProvider)) {
      const counter = {};
      let authorizationCalls = 0;
      let consumeCalls = 0;
      await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
        authorizeSecretWork: async () => { authorizationCalls += 1; return true; },
        candidates: [candidate],
        carriers: [carrier],
        consume: async () => { consumeCalls += 1; },
        digestProvider: vector.provider,
        operations,
        testOnlyWorkCounter: counter,
      }), m2Error(V3_M2_ERROR_CODES.PROVIDER_FAILURE), vector.id);
      assert.equal(authorizationCalls, 1, vector.id);
      assert.equal(counter.preflightCalls, 1, vector.id);
      assert.equal(counter.seedExpandCalls ?? 0, 0, vector.id);
      assert.equal(counter.carrierDecapsulationCalls ?? 0, 0, vector.id);
      assert.equal(counter.gcmDecryptCalls ?? 0, 0, vector.id);
      assert.equal(consumeCalls, 0, vector.id);
    }
  });

test('the recovery batch snapshots candidates before preflight and releases no partial batch',
  async () => {
    const snapshottedCandidate = {
      ...candidate,
      privateKeyDer: Uint8Array.from(candidate.privateKeyDer),
    };
    const mutatingPreflight = defineExploratoryV3QvcsOperations({
      ...operations,
      kmac256: async (input) => {
        snapshottedCandidate.privateKeyDer.fill(0);
        return operations.kmac256(input);
      },
    });
    let consumeCalls = 0;
    await withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [snapshottedCandidate],
      carriers: [carrier],
      consume: async () => { consumeCalls += 1; return true; },
      digestProvider,
      operations: mutatingPreflight,
    });
    assert.equal(consumeCalls, 1);

    const tampered = Uint8Array.from(carrier);
    tampered[tampered.byteLength - 1] ^= 1;
    consumeCalls = 0;
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate],
      carriers: [carrier, tampered],
      consume: async () => { consumeCalls += 1; },
      digestProvider,
      operations,
    }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
    assert.equal(consumeCalls, 0);
  });

test('the recovery batch never executes a provider function swapped after preflight', async () => {
  let decapsulationCalls = 0;
  let swappedDecryptCalls = 0;
  let consumeCalls = 0;
  const mutableOperations = { ...operations };
  mutableOperations.decapsulate = async (input) => {
    const output = await operations.decapsulate(input);
    decapsulationCalls += 1;
    if (decapsulationCalls === 2) {
      mutableOperations.decryptRecord = async () => {
        swappedDecryptCalls += 1;
        return new Uint8Array(0);
      };
    }
    return output;
  };
  const plan = createExploratoryV3RecoveryProviderPlan({
    carrierKind: 'qvcs',
    carrierOperations: mutableOperations,
    payloadOperations: mutableOperations,
    slotOperations: mutableOperations,
    transactionalSpoolOperations: mutableOperations,
  });
  await withExploratoryV3QvcsRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    carriers: [carrier],
    consume: async () => { consumeCalls += 1; },
    digestProvider,
    operations: mutableOperations,
    recoveryProviderPlan: plan,
  });
  assert.ok(decapsulationCalls >= 2);
  assert.equal(swappedDecryptCalls, 0);
  assert.equal(consumeCalls, 1);
});

test('the in-memory recovery batch owns carrier views and enforces its aggregate cap',
  async () => {
    const authorizationMutable = Uint8Array.from(carrier);
    const preflightMutable = Uint8Array.from(carrier);
    const mutatingOperations = defineExploratoryV3QvcsOperations({
      ...operations,
      kmac256: async (input) => {
        preflightMutable.fill(0);
        return operations.kmac256(input);
      },
    });
    let consumeCalls = 0;
    await withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async ({ carrierIndex }) => {
        if (carrierIndex === 0) authorizationMutable.fill(0);
        return true;
      },
      candidates: [candidate],
      carriers: [authorizationMutable, preflightMutable],
      consume: async () => { consumeCalls += 1; return true; },
      digestProvider,
      operations: mutatingOperations,
    });
    assert.equal(consumeCalls, 1);
    assert.ok(authorizationMutable.every((byte) => byte === 0));
    assert.ok(preflightMutable.every((byte) => byte === 0));

    const aggregateExcessCarrier = new Uint8Array(
      (V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES / 4) + 1,
    );
    let authorizations = 0;
    const counter = {};
    await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => { authorizations += 1; return true; },
      candidates: [candidate],
      carriers: Array(4).fill(aggregateExcessCarrier),
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      operations,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
    assert.equal(authorizations, 0);
    assert.equal(counter.preflightCalls ?? 0, 0);
    assert.equal(counter.carrierDecapsulationCalls ?? 0, 0);

    const aggregateExcessSource = createExploratoryV3MemoryByteSource(
      aggregateExcessCarrier,
    );
    const spool = spoolHarness();
    await assert.rejects(withExploratoryV3QvcsSourceRecoveryBatch({
      authorizeSecretWork: async () => { authorizations += 1; return true; },
      candidates: [candidate],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      operations,
      recoveryProviderPlan: recoveryProviderPlan({
        transactionalSpoolOperations: spool.spoolOperations,
      }),
      sources: Array(4).fill(aggregateExcessSource),
      spoolOperations: spool.spoolOperations,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
    assert.equal(authorizations, 0);
    assert.equal(counter.preflightCalls ?? 0, 0);

    const exactAggregateSource = createExploratoryV3MemoryByteSource(
      aggregateExcessCarrier.subarray(
        0, V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES / 4,
      ),
    );
    await assert.rejects(withExploratoryV3QvcsSourceRecoveryBatch({
      authorizeSecretWork: async () => { authorizations += 1; return true; },
      candidates: [candidate],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      operations,
      recoveryProviderPlan: recoveryProviderPlan({
        transactionalSpoolOperations: spool.spoolOperations,
      }),
      sources: Array(4).fill(exactAggregateSource),
      spoolOperations: spool.spoolOperations,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
    assert.equal(authorizations, 0);
    assert.equal(counter.preflightCalls ?? 0, 0);

    let unverifiedSourceReads = 0;
    const unverifiedSource = defineExploratoryV3ImmutableByteSource({
      byteLength: BigInt(carrier.byteLength),
      read: ({ length, offset }) => {
        unverifiedSourceReads += 1;
        return carrier.slice(Number(offset), Number(offset) + length);
      },
    });
    await assert.rejects(withExploratoryV3QvcsSourceRecoveryBatch({
      authorizeSecretWork: async () => { authorizations += 1; return true; },
      candidates: [candidate],
      consume: async () => { throw new Error('must not be reached'); },
      digestProvider,
      operations,
      recoveryProviderPlan: recoveryProviderPlan({
        transactionalSpoolOperations: spool.spoolOperations,
      }),
      sources: [unverifiedSource],
      spoolOperations: spool.spoolOperations,
      testOnlyWorkCounter: counter,
    }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
    assert.equal(unverifiedSourceReads, 0);
    assert.equal(authorizations, 0);
  });

test('the source-native recovery batch shares one preflight and cleans every handoff', async () => {
  const spool = spoolHarness();
  const counter = {};
  let batchInfo;
  let verifiedCapsules;
  await withExploratoryV3QvcsSourceRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    consume: async (capsules, info) => {
      verifiedCapsules = capsules;
      batchInfo = info;
      assert.ok(capsules.every((capsule) => capsule.stage9Eligible));
      return true;
    },
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      transactionalSpoolOperations: spool.spoolOperations,
    }),
    sources: [
      createExploratoryV3MemoryByteSource(carrier),
      createExploratoryV3MemoryByteSource(carrier),
    ],
    spoolOperations: spool.spoolOperations,
    testOnlyWorkCounter: counter,
  });
  assert.equal(batchInfo.recoveryWideProviderPreflight, true);
  assert.equal(batchInfo.carrierCount, 2);
  assert.equal(counter.preflightCalls, 1);
  assert.equal(counter.seedExpandCalls, 1);
  assert.equal(counter.pairwiseEncapsulationCalls, 1);
  assert.equal(counter.pairwiseDecapsulationCalls, 1);
  assert.equal(counter.carrierDecapsulationCalls, 2);
  assert.equal(counter.gcmDecryptCalls, 4);
  assert.equal(spool.stores.length, 2);
  assert.ok(verifiedCapsules.every((capsule) => !isExploratoryV3VerifiedQvic(capsule)));
  assert.ok(verifiedCapsules.every(({ capsule }) => (
    capsule.share.evaluations.every((byte) => byte === 0)
  )));
  assert.ok(spool.stores.every(({ removed }) => removed));
  assert.ok(spool.stores.every(({ data }) => data.every((byte) => byte === 0)));
});

test('a verified snapshot authenticates whole blocks before returning bounded partial reads', async () => {
  // Node Buffer.slice is a borrowed view. A stable in-memory source owns a copy.
  const caller = Buffer.from([1, 2]);
  const memory = createExploratoryV3MemoryByteSource(caller);
  caller.fill(0);
  assert.deepEqual(await readExploratoryV3ByteSource({ source: memory, length: 2, offset: 0n }), Uint8Array.of(1, 2));
  const bytes = new Uint8Array(65_540).fill(7);
  let maximum = 0;
  let lastOutput;
  let cancelOnRead;
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength: bytes.length,
    read: ({ length, offset }) => {
      maximum = Math.max(maximum, length);
      lastOutput = bytes.slice(Number(offset), Number(offset) + length);
      cancelOnRead?.abort();
      return lastOutput;
    },
  });
  const verified = await createExploratoryV3VerifiedSnapshotByteSource({ digestProvider, source });
  assert.equal(verified.sha3_512, Buffer.from(digestProvider.oneShot(bytes)).toString('hex'));
  assert.ok(isExploratoryV3StableSnapshotByteSource(verified.source, digestProvider));
  assert.equal(isExploratoryV3StableSnapshotByteSource(verified.source, { ...digestProvider }), false);
  assert.deepEqual(await readExploratoryV3ByteSource({ source: verified.source, offset: 65_535n, length: 2 }), bytes.slice(65_535, 65_537));
  bytes[65_539] ^= 1;
  await assert.rejects(readExploratoryV3ByteSource({ source: verified.source, offset: 65_535n, length: 2 }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  cancelOnRead = new AbortController();
  await assert.rejects(createExploratoryV3VerifiedSnapshotByteSource({ digestProvider, source, signal: cancelOnRead.signal }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.ok(lastOutput.every((byte) => byte === 0));
  assert.equal(maximum, 65_536);
});

test('the source batch excludes unopened and repeated sealed capsules and cleans all handoffs', async () => {
  const spool = spoolHarness();
  const unmatched = Uint8Array.from(carrier);
  unmatched[V3_QVCS_HEADER_BYTES - 1] ^= 1;
  const report = {};
  const wrap = async (bytes) => (await createExploratoryV3VerifiedSnapshotByteSource({
    source: defineExploratoryV3ImmutableByteSource({
      byteLength: bytes.byteLength,
      read: ({ offset, length }) => Uint8Array.from(bytes.subarray(Number(offset), Number(offset) + length)),
    }),
    digestProvider,
  })).source;
  await withExploratoryV3QvcsSourceRecoveryBatch({
    authorizeSecretWork: async () => true, candidates: [candidate], digestProvider,
    consume: (capsules) => assert.equal(capsules.length, 1),
    excludeUnopened: true, operations, report, spoolOperations: spool.spoolOperations,
    recoveryProviderPlan: recoveryProviderPlan({ transactionalSpoolOperations: spool.spoolOperations }),
    sources: await Promise.all([carrier, unmatched, carrier].map(wrap)),
  });
  assert.deepEqual(report.carrierStatuses, ['opened', 'locked-or-corrupt', 'duplicate']);
  assert.ok(spool.stores.every(({ removed }) => removed));
});

test('an ambiguous source record decryption failure aborts even after an intact pair opened', async () => {
  const dir = 'docs/schema/corpus/v3/m2/sealed-recovery/';
  const carriers = await Promise.all([0, 1, 2].map((i) => readFile(dir + `capsule-${i}.qvcs`)));
  const offset = V3_QVCS_HEADER_BYTES + 8;
  const sparePrefix = carriers[2].subarray(offset, offset + 16);
  const spool = spoolHarness();
  const report = {};
  let consumed = false;
  let injected = 0;
  const provider = defineExploratoryV3QvcsOperations({
    ...operations,
    decryptRecord: (input) => {
      if (sparePrefix.equals(input.ciphertext.subarray(0, 16))) {
        injected++;
        throw new DOMException('provider unavailable', 'OperationError');
      }
      return operations.decryptRecord(input);
    },
  });
  await assert.rejects(withExploratoryV3QvcsSourceRecoveryBatch({
    authorizeSecretWork: async () => true, candidates: [candidate], digestProvider,
    consume: () => { consumed = true; }, excludeUnopened: true, operations: provider, report,
    recoveryProviderPlan: createExploratoryV3RecoveryProviderPlan({ carrierKind: 'qvcs',
      carrierOperations: provider, payloadOperations: operations, slotOperations: operations,
      transactionalSpoolOperations: spool.spoolOperations }),
    sources: carriers.map(createExploratoryV3MemoryByteSource), spoolOperations: spool.spoolOperations,
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.deepEqual(report.carrierStatuses, ['opened', 'opened']);
  assert.equal(injected, 1);
  assert.equal(consumed, false);
  assert.ok(spool.stores.every(({ removed }) => removed));
});

test('a later source-batch carrier failure rolls back every earlier encrypted handoff', async () => {
  const tampered = Uint8Array.from(carrier);
  tampered[tampered.byteLength - 1] ^= 1;
  const spool = spoolHarness();
  let consumeCalls = 0;
  await assert.rejects(withExploratoryV3QvcsSourceRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    consume: async () => { consumeCalls += 1; },
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      transactionalSpoolOperations: spool.spoolOperations,
    }),
    sources: [
      createExploratoryV3MemoryByteSource(carrier),
      createExploratoryV3MemoryByteSource(tampered),
    ],
    spoolOperations: spool.spoolOperations,
  }), m2Error(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT));
  assert.equal(consumeCalls, 0);
  assert.ok(spool.stores.length >= 1);
  assert.ok(spool.stores.every(({ removed }) => removed));
  assert.ok(spool.stores.every(({ data }) => data === null
    || data.every((byte) => byte === 0)));
});

test('a source-batch spool-role mismatch fails before preflight or candidate work', async () => {
  const declaredSpool = spoolHarness();
  const suppliedSpool = spoolHarness();
  const counter = {};
  let authorizationCalls = 0;
  await assert.rejects(withExploratoryV3QvcsSourceRecoveryBatch({
    authorizeSecretWork: async () => { authorizationCalls += 1; return true; },
    candidates: [candidate],
    consume: async () => assert.fail('no capsule may be released'),
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      transactionalSpoolOperations: declaredSpool.spoolOperations,
    }),
    sources: [createExploratoryV3MemoryByteSource(carrier)],
    spoolOperations: suppliedSpool.spoolOperations,
    testOnlyWorkCounter: counter,
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.equal(authorizationCalls, 1);
  assert.equal(counter.preflightCalls ?? 0, 0);
  assert.equal(counter.seedExpandCalls ?? 0, 0);
  assert.equal(counter.carrierDecapsulationCalls ?? 0, 0);
  assert.equal(declaredSpool.stores.length, 0);
  assert.equal(suppliedSpool.stores.length, 0);
});

test('the transactional recovery facade coarsens authenticated QVCS coverage failure', async () => {
  const providerFixture = await buildV3M2RecoveryFixture();
  const opened = await openExploratoryV3Qvcs({
    authorizeSecretWork: async () => true,
    bytes: carrier,
    candidates: [candidate],
    digestProvider,
    operations,
  });
  await bindV3M2TestRecoveryProvider({
    digestProvider,
    payloadOperations: providerFixture.payloadOperations,
    slotOperations: providerFixture.slotOperations,
    verifiedCapsules: [opened.verifiedCapsule],
  });
  const expectedCohortRef = opened.verifiedCapsule.closure.records.find(
    ({ reference: recordReference }) => recordReference.objectType === 'custody-cohort',
  ).reference;
  const stage10 = aggregateExploratoryV3RecoveryCapsules({
    capsules: [opened.verifiedCapsule],
    recoveryIntent: { expectedCohortRef },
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

test('a reseal keeps the padding class of its source carrier', async () => {
  const bytes = Uint8Array.from(await readFile('docs/schema/corpus/v3/m2/qvcs-open/nonminimal-class.qvcs'));
  assert.equal(readExploratoryV3QvcsStructure({ bytes }).paddedSizeClassId, 2);
  const opened = await openExploratoryV3Qvcs({ authorizeSecretWork: async () => true, bytes,
    candidates: [candidate], digestProvider, operations });
  const expectedCohortRef = opened.verifiedCapsule.capsule.descriptor.cohortRef;
  disposeExploratoryV3VerifiedQvic({ verifiedCapsule: opened.verifiedCapsule });
  const target = ml_kem1024.keygen(new Uint8Array(64).fill(0x77));
  const resealed = await resealExploratoryV3Qvcs({ authorizeCreation: async () => true,
    authorizeSecretWork: async () => true, bytes, candidates: [candidate], digestProvider, expectedCohortRef,
    operations, recipientPublicKey: target.publicKey, recipientPublicKeyRef: reference(target.publicKey) });
  const structure = readExploratoryV3QvcsStructure({ bytes: resealed.bytes });
  assert.equal(structure.paddedSizeClassId, 2);
  assert.equal(resealed.bytes.byteLength, bytes.byteLength);
  assert.notDeepEqual(resealed.bytes, bytes);
  target.secretKey.fill(0);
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
  const carriers = await Promise.all(vector.capsules.map(async (capsule) => (
    Uint8Array.from(await readFile(`${root}/${capsule.file}`))
  )));
  const fixture = await buildV3M2RecoveryFixture();
  const bound = stage11OperationsBoundToRecoveryProvider(fixture);
  const rs = {};
  const counter = {};
  let callbackCount = 0;
  await withExploratoryV3QvcsRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    carriers,
    consume: (capsules) => {
      const stage10 = aggregateExploratoryV3RecoveryCapsules({
        capsules,
        recoveryIntent: { expectedCohortRef: index.expectedCohortRef },
      });
      return reconstructExploratoryV3Archive({
        authorizePlaintextRelease: async () => true,
        authorizeSecretWork: async () => true,
        consume: (_plaintext, context) => {
          callbackCount += 1;
          assert.deepEqual(context.qvrp.entries, [fixture.expectedEntry]);
        },
        digestProvider,
        payloadOperations: bound.payloadOperations,
        slotOperations: bound.slotOperations,
        stage10,
        testOnlyRsWorkCounter: rs,
      });
    },
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      payloadOperations: bound.payloadOperations,
      slotOperations: bound.slotOperations,
    }),
    testOnlyWorkCounter: counter,
  });
  assert.equal(rs.chargedWorkUnits, BigInt(vector.expectedWorkCount));
  assert.equal(callbackCount, vector.expectedPlaintextCallbackCount);
  assert.equal(counter.preflightCalls, 1);
  assert.equal(counter.seedExpandCalls, 1);
  assert.equal(counter.carrierDecapsulationCalls, vector.capsules.length);
  assert.equal(Object.values(counter).filter(Number.isInteger)
    .reduce((sum, count) => sum + count, 0), 25);
});

test('stage 11 rejects a role-function mutation after the exact stage-5 preflight', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const carriers = await Promise.all(index.vectors[0].capsules.map(async (capsule) => (
    Uint8Array.from(await readFile(`${root}/${capsule.file}`))
  )));
  const fixture = await buildV3M2RecoveryFixture();
  const bound = stage11OperationsBoundToRecoveryProvider(fixture);
  const mutablePayloadOperations = { ...bound.payloadOperations };
  const plan = recoveryProviderPlan({
    payloadOperations: mutablePayloadOperations,
    slotOperations: bound.slotOperations,
  });
  let secretAuthorizationCalls = 0;
  let plaintextCalls = 0;
  await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    carriers,
    consume: (capsules) => {
      mutablePayloadOperations.kmac256 = () => new Uint8Array(32);
      const stage10 = aggregateExploratoryV3RecoveryCapsules({
        capsules,
        recoveryIntent: { expectedCohortRef: index.expectedCohortRef },
      });
      return reconstructExploratoryV3Archive({
        authorizePlaintextRelease: async () => true,
        authorizeSecretWork: async () => { secretAuthorizationCalls += 1; return true; },
        consume: () => { plaintextCalls += 1; },
        digestProvider,
        payloadOperations: mutablePayloadOperations,
        slotOperations: bound.slotOperations,
        stage10,
      });
    },
    digestProvider,
    operations,
    recoveryProviderPlan: plan,
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.equal(secretAuthorizationCalls, 0);
  assert.equal(plaintextCalls, 0);
});

test('stage 11 rejects an unpreflighted digest instance before secret work', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const carriers = await Promise.all(index.vectors[0].capsules.map(async (capsule) => (
    Uint8Array.from(await readFile(`${root}/${capsule.file}`))
  )));
  const fixture = await buildV3M2RecoveryFixture();
  const bound = stage11OperationsBoundToRecoveryProvider(fixture);
  let secretAuthorizationCalls = 0;
  let plaintextCalls = 0;
  await assert.rejects(withExploratoryV3QvcsRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    carriers,
    consume: (capsules) => {
      const stage10 = aggregateExploratoryV3RecoveryCapsules({
        capsules,
        recoveryIntent: { expectedCohortRef: index.expectedCohortRef },
      });
      return reconstructExploratoryV3Archive({
        authorizePlaintextRelease: async () => true,
        authorizeSecretWork: async () => { secretAuthorizationCalls += 1; return true; },
        consume: () => { plaintextCalls += 1; },
        digestProvider: fixture.digestProvider,
        payloadOperations: bound.payloadOperations,
        slotOperations: bound.slotOperations,
        stage10,
      });
    },
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      payloadOperations: bound.payloadOperations,
      slotOperations: bound.slotOperations,
    }),
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.notEqual(fixture.digestProvider, digestProvider);
  assert.equal(secretAuthorizationCalls, 0);
  assert.equal(plaintextCalls, 0);
});

test('stage 11 executes only the provider-role snapshot bound by preflight', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const carriers = await Promise.all(index.vectors[0].capsules.map(async (capsule) => (
    Uint8Array.from(await readFile(`${root}/${capsule.file}`))
  )));
  const fixture = await buildV3M2RecoveryFixture();
  const bound = stage11OperationsBoundToRecoveryProvider(fixture);
  const mutablePayloadOperations = { ...bound.payloadOperations };
  let stage11Started = false;
  let swappedDecryptCalls = 0;
  let plaintextCalls = 0;
  mutablePayloadOperations.kmac256 = async (input) => {
    const output = await bound.payloadOperations.kmac256(input);
    if (stage11Started) {
      mutablePayloadOperations.decryptRecord = async () => {
        swappedDecryptCalls += 1;
        return new Uint8Array(0);
      };
    }
    return output;
  };
  await withExploratoryV3QvcsRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    carriers,
    consume: (capsules) => {
      stage11Started = true;
      const stage10 = aggregateExploratoryV3RecoveryCapsules({
        capsules,
        recoveryIntent: { expectedCohortRef: index.expectedCohortRef },
      });
      return reconstructExploratoryV3Archive({
        authorizePlaintextRelease: async () => true,
        authorizeSecretWork: async () => true,
        consume: () => { plaintextCalls += 1; },
        digestProvider,
        payloadOperations: mutablePayloadOperations,
        slotOperations: bound.slotOperations,
        stage10,
      });
    },
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      payloadOperations: mutablePayloadOperations,
      slotOperations: bound.slotOperations,
    }),
  });
  assert.equal(swappedDecryptCalls, 0);
  assert.equal(plaintextCalls, 1);
});

test('source-native sealed carriers recover through encrypted QVFR handoffs and clean them', async () => {
  const root = 'docs/schema/corpus/v3/m2/sealed-recovery';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  const vector = index.vectors[0];
  const spool = spoolHarness();
  const sources = await Promise.all(vector.capsules.map(async (capsule) => (
    createExploratoryV3MemoryByteSource(Uint8Array.from(
      await readFile(`${root}/${capsule.file}`),
    ))
  )));
  const fixture = await buildV3M2RecoveryFixture();
  const bound = stage11OperationsBoundToRecoveryProvider(fixture);
  const counter = {};
  let opened = [];
  let callbackCount = 0;
  await withExploratoryV3QvcsSourceRecoveryBatch({
    authorizeSecretWork: async () => true,
    candidates: [candidate],
    consume: (capsules) => {
      opened = capsules;
      const stage10 = aggregateExploratoryV3RecoveryCapsules({
        capsules,
        recoveryIntent: { expectedCohortRef: index.expectedCohortRef },
      });
      return reconstructExploratoryV3ArchiveWithTransactionalSpool({
        authorizePlaintextRelease: async () => true,
        authorizeSecretWork: async () => true,
        consume: () => {
          callbackCount += 1;
          assert.ok(spool.stores.slice(0, opened.length).every(({ removed }) => removed));
        },
        digestProvider,
        payloadOperations: bound.payloadOperations,
        slotOperations: bound.slotOperations,
        stage10,
        transactionalSpoolOperations: spool.spoolOperations,
      });
    },
    digestProvider,
    operations,
    recoveryProviderPlan: recoveryProviderPlan({
      payloadOperations: bound.payloadOperations,
      slotOperations: bound.slotOperations,
      transactionalSpoolOperations: spool.spoolOperations,
    }),
    sources,
    spoolOperations: spool.spoolOperations,
    testOnlyWorkCounter: counter,
  });
  assert.equal(callbackCount, 1);
  assert.equal(counter.preflightCalls, 1);
  assert.equal(counter.seedExpandCalls, 1);
  assert.equal(spool.stores.length, opened.length + 1);
  assert.equal(spool.counters.readHeaders, spool.stores.length * 2);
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
  assert.equal(spool.counters.stagedRecords, 1);
  assert.equal(spool.counters.readHeaders, 1);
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
  assert.ok(spool.counters.stagedRecords > 1);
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
  const recoveryFixture = await buildV3M2RecoveryFixture();
  await bindV3M2TestRecoveryProvider({
    digestProvider,
    payloadOperations: recoveryFixture.payloadOperations,
    slotOperations: recoveryFixture.slotOperations,
    transactionalSpoolOperations: spool.spoolOperations,
    verifiedCapsules: [opened.verifiedCapsule],
  });
  const stage10 = aggregateExploratoryV3RecoveryCapsules({
    capsules: [opened.verifiedCapsule],
    recoveryIntent: { expectedCohortRef: index.expectedCohortRef },
  });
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

test('failed source key derivation and failed encrypted-spool cleanup both wipe owned carrier keys', async (t) => {
  const originals = new WeakMap();
  const copies = [];
  const byteFrom = Uint8Array.from;
  // Observe the reader's actual defensive copies, not just the provider output
  // that kmac always wipes. The test runner restores the original after this test.
  t.mock.method(Uint8Array, 'from', function(value, ...args) {
    const copy = byteFrom.call(this, value, ...args);
    const label = originals.get(value);
    if (label) copies.push({ copy, label });
    return copy;
  });
  for (const failDerivation of [true, false]) {
    copies.length = 0;
    const provider = defineExploratoryV3QvcsOperations({
      ...operations,
      decapsulate: async (args) => {
        const secret = await operations.decapsulate(args);
        originals.set(secret, 'shared secret');
        return secret;
      },
      kmac256: async (args) => {
        if (failDerivation && args.customization === 'QV-v3 sealed carrier IV key') throw new Error('unavailable');
        const out = await operations.kmac256(args);
        if (args.customization === 'QV-v3 sealed carrier record root') originals.set(out, 'record root');
        if (args.customization === 'QV-v3 sealed carrier nonce prefix') originals.set(out, 'nonce prefix');
        return out;
      },
    });
    const spool = spoolHarness({ cleanupFails: true, tamperRead: true });
    await assert.rejects(openExploratoryV3QvcsSource({
      authorizeSecretWork: async () => true, candidates: [candidate], digestProvider,
      operations: provider, source: createExploratoryV3MemoryByteSource(carrier),
      spoolOperations: spool.spoolOperations,
    }));
    assert.equal(spool.counters.remove, failDerivation ? 0 : 1);
    for (const label of failDerivation ? ['record root', 'shared secret'] : ['record root', 'shared secret', 'nonce prefix']) {
      const actual = copies.filter((entry) => entry.label === label);
      assert.ok(actual.length > 0, label);
      assert.ok(actual.every(({ copy }) => copy.every((byte) => byte === 0)), `${label} survived ${failDerivation ? 'key derivation' : 'failed cleanup'}`);
    }
  }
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

test('real sealed replacement distribution requires explicit portable cohort adoption', async () => {
  const root = 'docs/schema/corpus/v3/m2/recovery-intent';
  const fixture = await buildV3M2RecoveryFixture();
  const original = importExploratoryV3RecoveryIntent(Uint8Array.from(
    await readFile(`${root}/original-pin.json`),
  ));
  const adopted = importExploratoryV3RecoveryIntent(Uint8Array.from(
    await readFile(`${root}/replacement-pin.json`),
  ));
  const inner = await Promise.all([0, 1].map(async (n) => Uint8Array.from(
    await readFile(`${root}/replacement-capsule-${n}.qvic`),
  )));
  const created = await createExploratoryV3PersonalArchivePackage({
    authorizeCreation: async () => true, carrierKind: 'qvcs', digestProvider,
    innerCapsuleBytes: inner, operations,
    sealedRecipients: inner.map(() => ({ recipientPublicKey,
      recipientPublicKeyRef: candidate.claimedPublicKeyRef })),
  });
  const bound = stage11OperationsBoundToRecoveryProvider(fixture);
  let secretAuthorizations = 0;
  let releases = 0;
  for (const recoveryIntent of [original, adopted]) {
    const operation = withExploratoryV3QvcsRecoveryBatch({
      authorizeSecretWork: async () => true,
      candidates: [candidate], carriers: created.carriers, digestProvider, operations,
      recoveryProviderPlan: recoveryProviderPlan(bound),
      consume: (capsules) => {
        const stage10 = aggregateExploratoryV3RecoveryCapsules({ capsules, recoveryIntent });
        const diagnostic = JSON.stringify(publicExploratoryV3RecoveryAdmissionResult(stage10));
        assert.ok(!diagnostic.includes(adopted.expectedCohortRef.digestValue));
        assert.ok(!diagnostic.includes(fixture.expectedStateRef.digestValue));
        return reconstructExploratoryV3Archive({
          authorizePlaintextRelease: async () => true,
          authorizeSecretWork: async () => { secretAuthorizations += 1; return true; },
          consume: (_bytes, context) => {
            releases += 1;
            assert.deepEqual(context.qvrp.entries, [fixture.expectedEntry]);
          },
          digestProvider, ...bound, stage10,
        });
      },
    });
    if (recoveryIntent === original) {
      await assert.rejects(operation, m2Error(V3_M2_ERROR_CODES.UNANCHORED));
      assert.equal(secretAuthorizations, 0);
      assert.equal(releases, 0);
    } else await operation;
  }
  assert.equal(secretAuthorizations, 1);
  assert.equal(releases, 1);
});

test('sealed creator reads bounded QVSP records, checks ciphertext readback and expires the source', async () => {
  const fixture = await buildV3M2RecoveryFixture({});
  const inner = fixture.capsules[0], view = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
  const descEnd = 32 + view.getUint32(8), shareEnd = descEnd + view.getUint16(12), closureEnd = shareEnd + Number(view.getBigUint64(16));
  for (const corrupt of [false, true]) {
    let closed = 0, calls = 0, escaped;
    const chunks = [];
    const attempt = withExploratoryV3QvcsCreationSource({
      authorizeCreation: () => true, creationTransaction: createExploratoryV3QvcsCreationTransaction(),
      descriptorBytes: inner.subarray(32, descEnd), shareBytes: inner.subarray(descEnd, shareEnd),
      closureCarrierBytes: inner.subarray(shareEnd, closureEnd), fragmentSource: createExploratoryV3MemoryByteSource(inner.subarray(closureEnd)),
      digestProvider, operations, recipientPublicKey, recipientPublicKeyRef: candidate.claimedPublicKeyRef, paddedSizeClassId: 3,
      participantBindingKind: 0, participantId: new Uint8Array(32), participantSetReferenceDigest: new Uint8Array(64),
      openCarrierStore() {
        return { write(bytes) { assert.ok(bytes.length <= 1048576); chunks.push(Uint8Array.from(bytes)); return true; },
          finish() { if (corrupt) chunks.at(-1)[0] ^= 1; return createExploratoryV3MemoryByteSource(Buffer.concat(chunks)); },
          remove() { closed++; chunks.forEach(chunk => chunk.fill(0)); return true; } };
      },
    }, async ({ source, sha3_512 }) => {
      calls++; escaped = source;
      assert.equal(source.byteLength, 1_050_268n);
      const combined = Buffer.concat(chunks);
      assert.equal(nodeCrypto.createHash('sha3-512').update(combined).digest('hex'), sha3_512);
      const opened = await openExploratoryV3Qvcs({ bytes: combined, candidates: [candidate], authorizeSecretWork: () => true,
        digestProvider, operations });
      disposeExploratoryV3VerifiedQvic({ verifiedCapsule: opened.verifiedCapsule });
    });
    if (corrupt) await assert.rejects(attempt, m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
    else await attempt;
    assert.equal(calls, corrupt ? 0 : 1);
    assert.equal(closed, 1);
    if (escaped) await assert.rejects(readExploratoryV3ByteSource({ source: escaped, length: 1, offset: 0n }),
      m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  }
});
