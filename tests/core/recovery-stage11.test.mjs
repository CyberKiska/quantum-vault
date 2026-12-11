import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import {
  ERROR_CODES,
  QvError,
} from '../../src/core/crypto/common.js';
import { verifyQvic } from '../../src/core/crypto/qvic.js';
import {
  aggregateRecoveryCapsules,
  reconstructArchive,
} from '../../src/core/crypto/recovery.js';
import {
  bindTestRecoveryProvider,
  buildRecoveryFixture,
} from '../helpers/recovery-fixture.mjs';

let fixture;
let verified;

before(async () => {
  fixture = await buildRecoveryFixture();
  verified = await Promise.all(fixture.capsules.map((bytes) => verifyQvic({
    bytes,
    digestProvider: fixture.digestProvider,
  })));
  await bindTestRecoveryProvider({
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    verifiedCapsules: verified,
  });
});

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

function secretProviderCalls(counter) {
  return counter.kmacCalls + counter.unwrapCalls + counter.gcmDecryptCalls;
}

function stage10(capsules) {
  return aggregateRecoveryCapsules({
    capsules,
    recoveryIntent: { expectedCohortRef: fixture.expectedCohortRef },
  });
}

async function recover(capsules, overrides = {}) {
  return reconstructArchive({
    authorizePlaintextRelease: async () => true,
    authorizeSecretWork: async () => true,
    consume: (plaintext, context) => ({
      entry: context.qvrp.entries[0],
      qvrpBytes: Uint8Array.from(plaintext),
      stage11Complete: context.stage11Complete,
    }),
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10: stage10(capsules),
    ...overrides,
  });
}

test('stage 11 completes all nine orders and releases only authenticated QVRP bytes', async () => {
  const rsWork = {};
  const shamirWork = {};
  let borrowedQvrp;
  const result = await recover(verified, {
    authorizePlaintextRelease: ({ representation }) => {
      assert.deepEqual(Object.keys(representation).sort(), ['metrics', 'representationReference']);
      return true;
    },
    consume: (plaintext, context) => {
      borrowedQvrp = context.qvrp;
      return { entry: borrowedQvrp.entries[0], qvrpBytes: Uint8Array.from(plaintext),
        stage11Complete: context.stage11Complete };
    },
    testOnlyRsWorkCounter: rsWork,
    testOnlyShamirWorkCounter: shamirWork,
  });
  assert.deepEqual(result.entry, fixture.expectedEntry);
  assert.ok(borrowedQvrp.entries[0].every((byte) => byte === 0));
  assert.equal(result.stage11Complete, true);
  assert.equal(result.qvrpBytes.subarray(0, 4).toString(), '81,86,82,80');
  assert.equal(rsWork.extraFragments, 1);
  assert.equal(shamirWork.extraEvaluations, 1);
});

test('stage 11 binds the sole internal manifest to both payload and state commitments', async () => {
  for (const manifestCommitmentTamper of ['payload', 'state', 'both']) {
    const changed = await buildRecoveryFixture({ manifestCommitmentTamper });
    const capsules = await Promise.all(changed.capsules.map((bytes) => verifyQvic({
      bytes, digestProvider: changed.digestProvider,
    })));
    await bindTestRecoveryProvider({
      digestProvider: changed.digestProvider, payloadOperations: changed.payloadOperations,
      slotOperations: changed.slotOperations, verifiedCapsules: capsules,
    });
    const before = { ...changed.workCounter };
    let releaseCalls = 0;
    const shamir = {};
    await assert.rejects(reconstructArchive({
      authorizePlaintextRelease: async () => { releaseCalls += 1; return true; },
      authorizeSecretWork: async () => true,
      consume: () => assert.fail('substituted commitment cannot release plaintext'),
      digestProvider: changed.digestProvider, payloadOperations: changed.payloadOperations,
      slotOperations: changed.slotOperations,
      stage10: aggregateRecoveryCapsules({
        capsules, recoveryIntent: { expectedCohortRef: changed.expectedCohortRef },
      }),
      testOnlyShamirWorkCounter: shamir,
    }), qvError(ERROR_CODES.FIXITY_FAILED));
    assert.equal(releaseCalls, 0);
    if (manifestCommitmentTamper !== 'both') {
      assert.deepEqual(changed.workCounter, before, 'header/state mismatch precedes secret work');
      assert.deepEqual(shamir, {});
    } else {
      assert.ok(changed.workCounter.gcmDecryptCalls > before.gcmDecryptCalls,
        'internally substituted commitment is checked after authenticated payload decryption');
    }
  }
});

test('stage 11 recovers from every threshold subset and never searches alternate subsets', async () => {
  for (const subset of [[0, 1], [0, 2], [1, 2]]) {
    const result = await recover(subset.map((index) => verified[index]));
    assert.deepEqual(result.entry, fixture.expectedEntry);
  }
});

test('stage 11 tests fragment coverage before share coverage and performs no release work', async () => {
  let releaseCalls = 0;
  let consumeCalls = 0;
  await assert.rejects(reconstructArchive({
    authorizePlaintextRelease: async () => { releaseCalls += 1; return true; },
    authorizeSecretWork: async () => true,
    consume: () => { consumeCalls += 1; },
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10: stage10([verified[0]]),
  }), qvError(ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE));
  assert.equal(releaseCalls, 0);
  assert.equal(consumeCalls, 0);
});

test('stage 11 rejects share loss independently after fragment coverage succeeds', async () => {
  const shareThree = await buildRecoveryFixture({ shareCount: 4, shareThreshold: 3 });
  const capsules = await Promise.all(shareThree.capsules.slice(0, 2).map((bytes) => (
    verifyQvic({ bytes, digestProvider: shareThree.digestProvider })
  )));
  await bindTestRecoveryProvider({
    digestProvider: shareThree.digestProvider,
    payloadOperations: shareThree.payloadOperations,
    slotOperations: shareThree.slotOperations,
    verifiedCapsules: capsules,
  });
  const anchored = aggregateRecoveryCapsules({
    capsules,
    recoveryIntent: { expectedCohortRef: shareThree.expectedCohortRef },
  });
  let releaseCalls = 0;
  await assert.rejects(reconstructArchive({
    authorizePlaintextRelease: async () => { releaseCalls += 1; return true; },
    authorizeSecretWork: async () => true,
    consume: () => assert.fail('share loss cannot release plaintext'),
    digestProvider: shareThree.digestProvider,
    payloadOperations: shareThree.payloadOperations,
    slotOperations: shareThree.slotOperations,
    stage10: anchored,
  }), qvError(ERROR_CODES.INSUFFICIENT_SHARE_COVERAGE));
  assert.equal(releaseCalls, 0);
});

test('stage 11 requires explicit secret-work authorization before RS, Shamir, or providers', async () => {
  const rsWork = {};
  const shamirWork = {};
  let secretAuthorizationCalls = 0;
  let releaseCalls = 0;
  let consumeCalls = 0;
  const beforeProviderCalls = secretProviderCalls(fixture.workCounter);
  await assert.rejects(reconstructArchive({
    authorizePlaintextRelease: async () => { releaseCalls += 1; return true; },
    authorizeSecretWork: async (context) => {
      secretAuthorizationCalls += 1;
      assert.equal(context.eligibleCapsuleCount, 2);
      assert.equal(context.fragmentRecoveryCount, 2);
      assert.equal(context.shareThreshold, 2);
      assert.deepEqual(context.anchoredStateRef, fixture.expectedStateRef);
      return false;
    },
    consume: () => { consumeCalls += 1; },
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10: stage10(verified.slice(0, 2)),
    testOnlyRsWorkCounter: rsWork,
    testOnlyShamirWorkCounter: shamirWork,
  }), qvError(ERROR_CODES.POLICY_INELIGIBLE));
  assert.equal(secretAuthorizationCalls, 1);
  assert.equal(releaseCalls, 0);
  assert.equal(consumeCalls, 0);
  assert.deepEqual(rsWork, {});
  assert.deepEqual(shamirWork, {});
  assert.equal(secretProviderCalls(fixture.workCounter), beforeProviderCalls);
});

test('stage 11 release authorization denial leaves the plaintext callback at zero', async () => {
  let consumeCalls = 0;
  await assert.rejects(reconstructArchive({
    authorizePlaintextRelease: async () => false,
    authorizeSecretWork: async () => true,
    consume: () => { consumeCalls += 1; },
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10: stage10(verified.slice(0, 2)),
  }), qvError(ERROR_CODES.POLICY_INELIGIBLE));
  assert.equal(consumeCalls, 0);
});

test('stage 11 cancellation and RS work limits fail before plaintext release', async () => {
  let consumeCalls = 0;
  await assert.rejects(reconstructArchive({
    authorizePlaintextRelease: async () => true,
    authorizeSecretWork: async () => true,
    consume: () => { consumeCalls += 1; },
    digestProvider: fixture.digestProvider,
    maximumRsWorkUnits: 1n,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    stage10: stage10(verified),
  }), qvError(ERROR_CODES.RESOURCE_LIMIT));
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(reconstructArchive({
    authorizePlaintextRelease: async () => true,
    authorizeSecretWork: async () => true,
    consume: () => { consumeCalls += 1; },
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    signal: controller.signal,
    slotOperations: fixture.slotOperations,
    stage10: stage10(verified),
  }), qvError(ERROR_CODES.CANCELLED));
  assert.equal(consumeCalls, 0);
});

test('stage 11 slot, payload, and QVRP tamper vectors release zero plaintext', async () => {
  const vectors = [
    { expectedProviderWorkCount: 4, options: { slotTagTamper: true }, publicErrorClass: ERROR_CODES.SLOT_AUTHENTICATION_FAILED },
    { expectedProviderWorkCount: 8, options: { payloadTagTamper: true }, publicErrorClass: ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED },
    { expectedProviderWorkCount: 8, options: { qvrpEntryTamper: true }, publicErrorClass: ERROR_CODES.FIXITY_FAILED },
  ].map((vector) => ({
    allocationCeilingBytes: 1_048_576,
    expectedPlaintextCallbackCount: 0,
    firstFailingStage: 11,
    ...vector,
  }));
  for (const vector of vectors) {
    for (const field of [
      'allocationCeilingBytes', 'expectedPlaintextCallbackCount', 'firstFailingStage',
      'expectedProviderWorkCount', 'publicErrorClass',
    ]) assert.ok(Object.hasOwn(vector, field));
    const tampered = await buildRecoveryFixture(vector.options);
    const capsules = await Promise.all(tampered.capsules.map((bytes) => (
      verifyQvic({ bytes, digestProvider: tampered.digestProvider })
    )));
    await bindTestRecoveryProvider({
      digestProvider: tampered.digestProvider,
      payloadOperations: tampered.payloadOperations,
      slotOperations: tampered.slotOperations,
      verifiedCapsules: capsules,
    });
    const anchored = aggregateRecoveryCapsules({
      capsules,
      recoveryIntent: { expectedCohortRef: tampered.expectedCohortRef },
    });
    let authorizeCalls = 0;
    let consumeCalls = 0;
    const beforeProviderCalls = secretProviderCalls(tampered.workCounter);
    await assert.rejects(reconstructArchive({
      authorizePlaintextRelease: async () => { authorizeCalls += 1; return true; },
      authorizeSecretWork: async () => true,
      consume: () => { consumeCalls += 1; },
      digestProvider: tampered.digestProvider,
      payloadOperations: tampered.payloadOperations,
      slotOperations: tampered.slotOperations,
      stage10: anchored,
    }), qvError(vector.publicErrorClass));
    assert.equal(authorizeCalls, 0);
    assert.equal(consumeCalls, 0);
    assert.equal(
      secretProviderCalls(tampered.workCounter) - beforeProviderCalls,
      vector.expectedProviderWorkCount,
    );
  }
});

test('stage 11 consumes the immutable recovery corpus with exact work and release counts', async () => {
  const root = 'docs/schema/corpus/v3/m2/recovery-pipeline';
  const index = JSON.parse(await readFile(`${root}/index.json`, 'utf8'));
  assert.equal(index.status, 'exploratory-disabled');
  assert.equal(index.networkResolutionCount, 0);
  for (const vector of index.vectors) {
    const capsules = [];
    for (const item of vector.capsules) {
      const bytes = Uint8Array.from(await readFile(`${root}/${item.file}`));
      assert.equal(createHash('sha3-512').update(bytes).digest('hex'), item.sha3_512);
      capsules.push(await verifyQvic({
        bytes,
        digestProvider: fixture.digestProvider,
      }));
    }
    await bindTestRecoveryProvider({
      digestProvider: fixture.digestProvider,
      payloadOperations: fixture.payloadOperations,
      slotOperations: fixture.slotOperations,
      verifiedCapsules: capsules,
    });
    const anchored = aggregateRecoveryCapsules({
      capsules,
      recoveryIntent: { expectedCohortRef: vector.expectedCohortRef },
    });
    let callbackCount = 0;
    const before = secretProviderCalls(fixture.workCounter);
    const operation = reconstructArchive({
      authorizePlaintextRelease: async () => true,
      authorizeSecretWork: async () => true,
      consume: (_plaintext, context) => {
        callbackCount += 1;
        assert.equal(Buffer.from(context.qvrp.entries[0]).toString('hex'), index.expectedEntryHex);
      },
      digestProvider: fixture.digestProvider,
      payloadOperations: fixture.payloadOperations,
      slotOperations: fixture.slotOperations,
      stage10: anchored,
    });
    if (vector.outcome === 'positive') await operation;
    else await assert.rejects(operation, qvError(vector.publicErrorClass));
    assert.equal(callbackCount, vector.expectedPlaintextCallbackCount);
    assert.equal(
      secretProviderCalls(fixture.workCounter) - before,
      vector.expectedProviderWorkCount,
    );
  }
});
