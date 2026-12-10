import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv } from 'node:crypto';
import { before, test } from 'node:test';

import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import { verifyExploratoryV3Qvic } from '../../src/core/crypto/v3/m2/qvic.js';
import {
  aggregateExploratoryV3RecoveryCapsules,
  reconstructExploratoryV3ArchiveToTransactionalPublication,
} from '../../src/core/crypto/v3/m2/recovery.js';
import {
  createExploratoryV3BoundedPrivateBufferTracker,
  defineExploratoryV3Stage12QvrpPublicationOperations,
  defineExploratoryV3TransactionalSpoolOperations,
  isExploratoryV3BoundedPrivateBufferTracker,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import {
  bindV3M2TestRecoveryProvider,
  buildV3M2RecoveryFixture,
} from '../helpers/v3-m2-recovery-fixture.mjs';

let fixture;
let verified;

before(async () => {
  fixture = await buildV3M2RecoveryFixture({ largeEntry: true });
  verified = await Promise.all(fixture.capsules.map((bytes) => (
    verifyExploratoryV3Qvic({ bytes, digestProvider: fixture.digestProvider })
  )));
});

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

function aesEncrypt({ aad, key, nonce, plaintext }) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  return {
    ciphertext: Uint8Array.from(Buffer.concat([cipher.update(plaintext), cipher.final()])),
    tag: Uint8Array.from(cipher.getAuthTag()),
  };
}

function aesDecrypt({ aad, ciphertext, key, nonce, tag }) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Uint8Array.from(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
}

function spoolHarness({
  abortOuterCleanup,
  cancelOnOuterDecrypt,
  controller,
  outerCleanupFails = false,
  tamperOuter = false,
  tamperOuterAfterDecryptions,
} = {}) {
  const events = [];
  const decryptKeyMarkers = [];
  const keyInputs = [];
  const plaintextInputs = [];
  const stores = [];
  let committed = false;
  let externalCallsAfterCommit = 0;
  let tampered = false;
  let randomCalls = 0;
  let faultsArmed = false;

  function external(event) {
    if (committed) externalCallsAfterCommit += 1;
    events.push(event);
  }

  const operations = defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      const store = { chunks: [], data: undefined, id: stores.length, removed: false };
      stores.push(store);
      external(`store-create:${store.id}`);
      return store;
    },
    decryptRecord: async (input) => {
      external('decrypt');
      decryptKeyMarkers.push(input.key[0]);
      keyInputs.push(input.key);
      const plaintext = aesDecrypt(input);
      plaintextInputs.push(plaintext);
      if (faultsArmed && cancelOnOuterDecrypt && controller
        && events.filter((event) => event === 'decrypt').length === 1) {
        controller.abort();
      }
      return plaintext;
    },
    encryptRecord: async (input) => {
      external('encrypt');
      keyInputs.push(input.key);
      plaintextInputs.push(input.plaintext);
      return aesEncrypt(input);
    },
    finishStore: async ({ expectedByteLength, store }) => {
      const length = store.chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
      store.data = new Uint8Array(length);
      let offset = 0;
      for (const chunk of store.chunks) {
        store.data.set(chunk, offset);
        offset += chunk.byteLength;
        chunk.fill(0);
      }
      store.chunks = [];
      external(`store-finish:${store.id}`);
      return BigInt(length) === expectedByteLength;
    },
    quarantineStore: async ({ store }) => {
      external(`store-quarantine:${store.id}`);
      if (outerCleanupFails && store.id === 0) throw new Error('outer quarantine fault');
      store.removed = true;
      store.data?.fill(0);
      return true;
    },
    randomBytes: async ({ bytes }) => {
      randomCalls += 1;
      return new Uint8Array(bytes).fill(0x20 + randomCalls);
    },
    readStore: async ({ length, offset, store }) => {
      external(`store-read:${store.id}`);
      const outerDecryptions = decryptKeyMarkers.filter((marker) => marker === 0x21).length;
      if (faultsArmed && store.id === 0 && !tampered
        && (tamperOuter
          || (Number.isSafeInteger(tamperOuterAfterDecryptions)
            && outerDecryptions >= tamperOuterAfterDecryptions))) {
        tampered = true;
        store.data[8] ^= 1;
      }
      const start = Number(offset);
      return store.data.slice(start, Math.min(store.data.byteLength, start + length));
    },
    removeStore: async ({ store }) => {
      external(`store-remove:${store.id}`);
      if (store.id === 0) abortOuterCleanup?.();
      if (outerCleanupFails && store.id === 0) throw new Error('outer removal fault');
      store.removed = true;
      store.data?.fill(0);
      return true;
    },
    writeStore: async ({ bytes, store }) => {
      external(`store-write:${store.id}`);
      store.chunks.push(Uint8Array.from(bytes));
      return true;
    },
  });
  return {
    armAfterPreflight() {
      events.length = 0;
      decryptKeyMarkers.length = 0;
      keyInputs.length = 0;
      plaintextInputs.length = 0;
      committed = false;
      externalCallsAfterCommit = 0;
      tampered = false;
      randomCalls = 0;
      faultsArmed = true;
    },
    decryptKeyMarkers,
    events,
    get externalCallsAfterCommit() { return externalCallsAfterCommit; },
    keyInputs,
    markCommitted() { committed = true; },
    operations,
    plaintextInputs,
    stores,
  };
}

async function recoverBoundaryFixture(boundaryFixture, {
  authorizePlaintextRelease = async () => true,
  authorizeSecretWork = async () => true,
  controller,
  maximumQvplBytes,
  maximumRepresentationBytes,
  publication: suppliedPublication,
  spool: suppliedSpool,
  spoolOptions,
  work: suppliedWork,
} = {}) {
  const boundaryVerified = await Promise.all(boundaryFixture.capsules.map((bytes) => (
    verifyExploratoryV3Qvic({ bytes, digestProvider: boundaryFixture.digestProvider })
  )));
  const spool = suppliedSpool ?? spoolHarness({ controller, ...spoolOptions });
  const publication = suppliedPublication ?? publicationHarness({
    events: spool.events,
    markCommitted: () => spool.markCommitted(),
  });
  const work = suppliedWork ?? { payload: {}, rs: {}, shamir: {} };
  await bindV3M2TestRecoveryProvider({
    digestProvider: boundaryFixture.digestProvider,
    payloadOperations: boundaryFixture.payloadOperations,
    slotOperations: boundaryFixture.slotOperations,
    transactionalSpoolOperations: spool.operations,
    verifiedCapsules: boundaryVerified,
  });
  spool.armAfterPreflight();
  const result = await reconstructExploratoryV3ArchiveToTransactionalPublication({
    maximumQvplBytes,
    maximumRepresentationBytes,
    authorizePlaintextRelease,
    authorizeSecretWork,
    digestProvider: boundaryFixture.digestProvider,
    payloadOperations: boundaryFixture.payloadOperations,
    signal: controller?.signal,
    slotOperations: boundaryFixture.slotOperations,
    stage10: aggregateExploratoryV3RecoveryCapsules({
      capsules: boundaryVerified.slice(0, 2),
      recoveryIntent: { expectedCohortRef: boundaryFixture.expectedCohortRef },
    }),
    stage12PublicationOperations: publication.operations,
    testOnlyPayloadWorkCounter: work.payload,
    testOnlyRsWorkCounter: work.rs,
    testOnlyShamirWorkCounter: work.shamir,
    transactionalSpoolOperations: spool.operations,
  });
  return { publication, result, spool, work };
}

function publicationHarness({ abortOnCommit, events, markCommitted }) {
  const published = new Map();
  let commitCalls = 0;
  let rollbackCalls = 0;
  const operations = defineExploratoryV3Stage12QvrpPublicationOperations({
    begin: async ({ entryCount }) => {
      events.push('publication-begin');
      return { entries: [], entryCount, finished: false };
    },
    beginEntry: async ({ expectedByteLength, logicalName, transaction }) => {
      const entry = { chunks: [], expectedByteLength, logicalName, offset: 0n };
      transaction.entries.push(entry);
      return entry;
    },
    commit: async ({ transaction }) => {
      events.push('publication-commit');
      commitCalls += 1;
      assert.equal(transaction.finished, true);
      for (const entry of transaction.entries) {
        const bytes = new Uint8Array(Number(entry.offset));
        let offset = 0;
        for (const chunk of entry.chunks) {
          bytes.set(chunk, offset);
          offset += chunk.byteLength;
        }
        published.set(entry.logicalName, bytes);
      }
      markCommitted();
      abortOnCommit?.();
      return true;
    },
    finish: async ({ transaction }) => {
      transaction.finished = transaction.entries.length === transaction.entryCount;
      return transaction.finished;
    },
    finishEntry: async ({ entryTransaction }) => (
      entryTransaction.offset === entryTransaction.expectedByteLength
    ),
    rollback: async ({ transaction }) => {
      events.push('publication-rollback');
      rollbackCalls += 1;
      for (const entry of transaction.entries) {
        for (const chunk of entry.chunks) chunk.fill(0);
      }
      published.clear();
      return true;
    },
    writeEntry: async ({ bytes, entryTransaction, offset }) => {
      assert.equal(offset, entryTransaction.offset);
      entryTransaction.chunks.push(Uint8Array.from(bytes));
      entryTransaction.offset += BigInt(bytes.byteLength);
      return true;
    },
  });
  return {
    get commitCalls() { return commitCalls; },
    operations,
    published,
    get rollbackCalls() { return rollbackCalls; },
  };
}

function stage10(capsuleIndices = [0, 1]) {
  return aggregateExploratoryV3RecoveryCapsules({
    capsules: capsuleIndices.map((index) => verified[index]),
    recoveryIntent: { expectedCohortRef: fixture.expectedCohortRef },
  });
}

async function recover({
  authorizePlaintextRelease,
  capsuleIndices,
  controller,
  publication,
  spool,
  work = {},
}) {
  await bindV3M2TestRecoveryProvider({
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    transactionalSpoolOperations: spool.operations,
    verifiedCapsules: verified,
  });
  spool.armAfterPreflight();
  return reconstructExploratoryV3ArchiveToTransactionalPublication({
    authorizePlaintextRelease,
    authorizeSecretWork: async () => true,
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    signal: controller?.signal,
    slotOperations: fixture.slotOperations,
    stage10: stage10(capsuleIndices),
    stage12PublicationOperations: publication.operations,
    testOnlyPayloadWorkCounter: work.payload,
    testOnlyRsWorkCounter: work.rs,
    testOnlyShamirWorkCounter: work.shamir,
    transactionalSpoolOperations: spool.operations,
  });
}

function assertSecretScratchWiped(spool) {
  assert.ok(spool.keyInputs.every((bytes) => bytes.every((byte) => byte === 0)));
  assert.ok(spool.plaintextInputs.every((bytes) => bytes.every((byte) => byte === 0)));
}

test('a product representation ceiling rejects cap plus one before any plaintext publication', async () => {
  const small = await buildV3M2RecoveryFixture();
  const eventLog = [];
  const publication = publicationHarness({ events: eventLog, markCommitted() {} });
  await assert.rejects(recoverBoundaryFixture(small, {
    maximumRepresentationBytes: small.qvrpByteLength - 1, publication,
  }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  assert.deepEqual(eventLog, []);
  const { result } = await recoverBoundaryFixture(small, { maximumRepresentationBytes: small.qvrpByteLength });
  assert.equal(result.committed, true);
});

test('stage 11 admits the authenticated QVPL length before authorizing reconstruction', async () => {
  const small = await buildV3M2RecoveryFixture();
  let authorizations = 0;
  const authorizeSecretWork = () => { authorizations++; return true; };
  const spool = spoolHarness();
  const work = { rs: {}, shamir: {}, payload: {} };
  for (const maximumQvplBytes of [0, 1.5, '4096', Number.MAX_SAFE_INTEGER]) {
    await assert.rejects(recoverBoundaryFixture(small, { authorizeSecretWork, maximumQvplBytes }),
      m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  }
  await assert.rejects(recoverBoundaryFixture(small, { authorizeSecretWork, spool, work,
    maximumQvplBytes: small.payloadFrameByteLength - 1 }), m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT));
  assert.equal(authorizations, 0);
  assert.deepEqual(spool.events, []);
  assert.deepEqual(work, { rs: {}, shamir: {}, payload: {} });
  const { result } = await recoverBoundaryFixture(small, { authorizeSecretWork,
    maximumQvplBytes: small.payloadFrameByteLength });
  assert.equal(authorizations, 1);
  assert.equal(result.committed, true);
});

test('bounded private-buffer trackers are branded and enforce live-zero completion', () => {
  assert.equal(isExploratoryV3BoundedPrivateBufferTracker(Object.freeze({
    finish() { return true; },
    hold() { return true; },
    release() { return true; },
  })), false);
  const tracker = createExploratoryV3BoundedPrivateBufferTracker();
  const privateBytes = new Uint8Array(32).fill(0xa5);
  assert.equal(isExploratoryV3BoundedPrivateBufferTracker(tracker), true);
  assert.equal(tracker.hold(privateBytes), true);
  assert.throws(() => tracker.finish(), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(tracker.release(privateBytes), true);
  assert.ok(privateBytes.every((byte) => byte === 0));
  assert.equal(tracker.finish(), true);
  assert.equal(tracker.diagnostics.liveBytes, 0);
});

test('large recovery succeeds for every threshold subset and validates the extra fragment', async () => {
  for (const capsuleIndices of [[0, 1], [0, 2], [1, 2], [0, 1, 2]]) {
    const spool = spoolHarness();
    const publication = publicationHarness({
      events: spool.events,
      markCommitted: () => spool.markCommitted(),
    });
    const work = { payload: {}, rs: {}, shamir: {} };
    let releaseCalls = 0;
    const result = await recover({
      authorizePlaintextRelease: async (context) => {
        releaseCalls += 1;
        assert.equal(context.payloadAuthenticated, true);
        assert.equal(context.stage11Complete, true);
        return true;
      },
      capsuleIndices,
      publication,
      spool,
      work,
    });
    assert.equal(result.committed, true);
    assert.equal(releaseCalls, 1);
    assert.deepEqual(publication.published.get('restored/output.txt'), fixture.expectedEntry);
    assert.equal(work.rs.extraFragments, capsuleIndices.length - 2);
    assert.equal(work.payload.passOnePayloadDecryptions, 9);
    assert.equal(work.payload.passTwoPayloadDecryptions, 9);
    assert.equal(spool.stores.length, 2);
    assert.equal(spool.events.filter((event) => event === 'decrypt').length, 36);
    assert.ok(spool.stores.every((store) => store.removed));
    const commitIndex = spool.events.indexOf('publication-commit');
    assert.ok(spool.events.indexOf('store-remove:1') < commitIndex);
    assert.ok(spool.events.indexOf('store-remove:0') < commitIndex);
    assert.equal(spool.externalCallsAfterCommit, 0);
    assertSecretScratchWiped(spool);
  }
});

test('large recovery denial, outer tamper, and cancellation publish no plaintext', async () => {
  for (const vector of [
    { expected: V3_M2_ERROR_CODES.POLICY_INELIGIBLE, kind: 'denial' },
    { expected: V3_M2_ERROR_CODES.STAGING_FAILED, kind: 'tamper' },
    { expected: V3_M2_ERROR_CODES.CANCELLED, kind: 'cancel' },
  ]) {
    const controller = vector.kind === 'cancel' ? new AbortController() : undefined;
    const spool = spoolHarness({
      cancelOnOuterDecrypt: vector.kind === 'cancel',
      controller,
      tamperOuter: vector.kind === 'tamper',
    });
    const publication = publicationHarness({
      events: spool.events,
      markCommitted: () => spool.markCommitted(),
    });
    let releaseCalls = 0;
    await assert.rejects(recover({
      authorizePlaintextRelease: async () => {
        releaseCalls += 1;
        return vector.kind !== 'denial';
      },
      controller,
      publication,
      spool,
    }), m2Error(vector.expected), vector.kind);
    assert.equal(publication.commitCalls, 0, vector.kind);
    assert.equal(publication.published.size, 0, vector.kind);
    assert.equal(spool.events.includes('publication-begin'), false, vector.kind);
    assert.equal(releaseCalls, vector.kind === 'denial' ? 1 : 0, vector.kind);
    assert.ok(spool.stores.every((store) => store.removed), vector.kind);
    assertSecretScratchWiped(spool);
  }
});

test('outer cleanup failure and cancellation during cleanup roll back Stage 12 before commit', async () => {
  for (const vector of ['cleanup-failure', 'cleanup-cancellation']) {
    const controller = vector === 'cleanup-cancellation' ? new AbortController() : undefined;
    const spool = spoolHarness({
      abortOuterCleanup: () => controller?.abort(),
      controller,
      outerCleanupFails: vector === 'cleanup-failure',
    });
    const publication = publicationHarness({
      events: spool.events,
      markCommitted: () => spool.markCommitted(),
    });
    await assert.rejects(recover({
      authorizePlaintextRelease: async () => true,
      controller,
      publication,
      spool,
    }), m2Error(vector === 'cleanup-failure'
      ? V3_M2_ERROR_CODES.STAGING_FAILED : V3_M2_ERROR_CODES.CANCELLED), vector);
    assert.equal(publication.commitCalls, 0, vector);
    assert.equal(publication.rollbackCalls, 1, vector);
    assert.equal(publication.published.size, 0, vector);
    assertSecretScratchWiped(spool);
  }
});

test('cancellation inside the actual commit cannot turn visible plaintext into failure', async () => {
  const controller = new AbortController();
  const spool = spoolHarness({ controller });
  const publication = publicationHarness({
    abortOnCommit: () => controller.abort(),
    events: spool.events,
    markCommitted: () => spool.markCommitted(),
  });
  const result = await recover({
    authorizePlaintextRelease: async () => true,
    controller,
    publication,
    spool,
  });
  assert.equal(result.committed, true);
  assert.equal(publication.commitCalls, 1);
  assert.deepEqual(publication.published.get('restored/output.txt'), fixture.expectedEntry);
  assert.equal(spool.externalCallsAfterCommit, 0);
});

test('throwing payload-work counter setters fail before publication visibility', async () => {
  const spool = spoolHarness();
  const publication = publicationHarness({
    events: spool.events,
    markCommitted: () => spool.markCommitted(),
  });
  const throwingCounter = new Proxy({}, {
    set() { throw new Error('injected test-only counter setter'); },
  });
  await assert.rejects(recover({
    authorizePlaintextRelease: async () => true,
    publication,
    spool,
    work: { payload: throwingCounter },
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(publication.commitCalls, 0);
  assert.equal(publication.published.size, 0);
  assert.equal(spool.events.includes('publication-begin'), false);
  assert.ok(spool.stores.every((store) => store.removed));
  assertSecretScratchWiped(spool);
});

test('a committed but inconsistent parity fragment fails before payload release', async () => {
  const inconsistent = await buildV3M2RecoveryFixture({
    largeEntry: true,
    largeParityTamper: true,
  });
  const capsules = await Promise.all(inconsistent.capsules.map((bytes) => (
    verifyExploratoryV3Qvic({ bytes, digestProvider: inconsistent.digestProvider })
  )));
  const spool = spoolHarness();
  const publication = publicationHarness({
    events: spool.events,
    markCommitted: () => spool.markCommitted(),
  });
  let releaseCalls = 0;
  await bindV3M2TestRecoveryProvider({
    digestProvider: inconsistent.digestProvider,
    payloadOperations: inconsistent.payloadOperations,
    slotOperations: inconsistent.slotOperations,
    transactionalSpoolOperations: spool.operations,
    verifiedCapsules: capsules,
  });
  spool.armAfterPreflight();
  await assert.rejects(reconstructExploratoryV3ArchiveToTransactionalPublication({
    authorizePlaintextRelease: async () => { releaseCalls += 1; return true; },
    authorizeSecretWork: async () => true,
    digestProvider: inconsistent.digestProvider,
    payloadOperations: inconsistent.payloadOperations,
    slotOperations: inconsistent.slotOperations,
    stage10: aggregateExploratoryV3RecoveryCapsules({
      capsules,
      recoveryIntent: { expectedCohortRef: inconsistent.expectedCohortRef },
    }),
    stage12PublicationOperations: publication.operations,
    transactionalSpoolOperations: spool.operations,
  }), m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
  assert.equal(releaseCalls, 0);
  assert.equal(publication.commitCalls, 0);
  assert.equal(publication.published.size, 0);
  assert.ok(spool.stores.every((store) => store.removed));
  assertSecretScratchWiped(spool);

});

test('streamed recovery uses the inner QVRP 8 MiB boundary and exact two/three-pass schedules', async () => {
  const localMaximum = 8 * 1024 * 1024;
  for (const target of [1024 * 1024, localMaximum, localMaximum + 1]) {
    const boundaryFixture = await buildV3M2RecoveryFixture({ qvrpByteLength: target });
    assert.equal(boundaryFixture.qvrpByteLength, target);
    assert.ok(boundaryFixture.payloadFrameByteLength > 1024 * 1024);
    let authorizationCalls = 0;
    let authorizationContext;
    const { publication, result, spool, work } = await recoverBoundaryFixture(
      boundaryFixture,
      { authorizePlaintextRelease: async (context) => {
        authorizationCalls += 1;
        authorizationContext = context;
        return true;
      } },
    );
    const payloadRecords = Math.ceil(target / (1024 * 1024));
    const outerSpoolRecords = Math.ceil(
      boundaryFixture.payloadFrameByteLength / (1024 * 1024),
    );
    const expectedOuterPasses = target <= localMaximum ? 2 : 3;
    assert.equal(result.committed, true);
    assert.deepEqual(
      publication.published.get('restored/output.txt'),
      boundaryFixture.expectedEntry,
    );
    assert.equal(publication.commitCalls, 1);
    assert.equal(authorizationCalls, 1);
    assert.equal(spool.externalCallsAfterCommit, 0);
    assert.equal(
      spool.decryptKeyMarkers.filter((marker) => marker === 0x21).length,
      outerSpoolRecords * expectedOuterPasses,
    );
    assert.equal(work.payload.passOnePayloadDecryptions, payloadRecords);
    assert.equal(
      work.payload.passTwoPayloadDecryptions,
      target <= localMaximum ? 0 : payloadRecords,
    );
    assert.equal(work.payload.qvrpSpoolCreated, target <= localMaximum ? 0 : 1);
    assert.equal(work.payload.qvrpValidationCompleted, 1);
    if (target <= localMaximum) {
      const accounting = work.payload.privateBufferAccounting;
      assert.deepEqual(Object.keys(authorizationContext).sort(), [
        'aggregateEntryBytes',
        'anchoredCohortRef',
        'anchoredStateRef',
        'disclosureFloorEvaluated',
        'distributionOrigin',
        'entryCount',
        'payloadAuthenticated',
        'representationReference',
        'stage11Complete',
        'stagingKind',
        'stateOrigin',
        'totalPlaintextLength',
      ]);
      assert.equal(work.payload.retainedPlaintextChunkCount, payloadRecords);
      assert.ok(work.payload.maximumRetainedPlaintextChunkBytes <= 1024 * 1024);
      assert.equal(accounting.ceilingBytes, 9 * 1024 * 1024);
      assert.equal(accounting.maximumRetainedBytes, localMaximum);
      assert.equal(accounting.maximumWorkingBytes, 1024 * 1024);
      assert.ok(accounting.peakLiveBytes <= accounting.ceilingBytes);
      assert.equal(accounting.liveBytes, 0);
      if (target === localMaximum) {
        assert.equal(accounting.peakLiveBytes, accounting.ceilingBytes);
      }
    }
    assert.ok(spool.stores.every((store) => store.removed));
    assertSecretScratchWiped(spool);
  }
});

test('the unified transactional-publication facade handles sub-1-MiB QVPL', async () => {
  const smallFixture = await buildV3M2RecoveryFixture();
  assert.ok(smallFixture.payloadFrameByteLength < 1024 * 1024);
  assert.ok(smallFixture.qvrpByteLength < 1024 * 1024);
  let authorizationCalls = 0;
  const { publication, result, spool, work } = await recoverBoundaryFixture(
    smallFixture,
    { authorizePlaintextRelease: async () => { authorizationCalls += 1; return true; } },
  );
  assert.equal(result.committed, true);
  assert.equal(authorizationCalls, 1);
  assert.equal(publication.commitCalls, 1);
  assert.deepEqual(
    publication.published.get('restored/output.txt'),
    smallFixture.expectedEntry,
  );
  assert.equal(spool.decryptKeyMarkers.filter((marker) => marker === 0x21).length, 2);
  assert.equal(spool.stores.length, 1);
  assert.equal(work.payload.passOnePayloadDecryptions, 1);
  assert.equal(work.payload.passTwoPayloadDecryptions, 0);
  assert.equal(work.payload.qvrpSpoolCreated, 0);
  const commitIndex = spool.events.indexOf('publication-commit');
  assert.ok(spool.events.indexOf('store-remove:0') < commitIndex);
  assert.equal(spool.externalCallsAfterCommit, 0);
  assert.ok(spool.stores.every((store) => store.removed));
  assertSecretScratchWiped(spool);
});

test('bounded-memory recovery rolls back when precommit outer cleanup fails or cancels', async () => {
  const boundaryFixture = await buildV3M2RecoveryFixture({
    qvrpByteLength: 1024 * 1024,
  });
  for (const kind of ['failure', 'cancellation']) {
    const controller = kind === 'cancellation' ? new AbortController() : undefined;
    const spool = spoolHarness({
      abortOuterCleanup: () => controller?.abort(),
      controller,
      outerCleanupFails: kind === 'failure',
    });
    const publication = publicationHarness({
      events: spool.events,
      markCommitted: () => spool.markCommitted(),
    });
    await assert.rejects(recoverBoundaryFixture(boundaryFixture, {
      controller,
      publication,
      spool,
    }), m2Error(kind === 'failure'
      ? V3_M2_ERROR_CODES.STAGING_FAILED : V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(publication.commitCalls, 0);
    assert.equal(publication.rollbackCalls, 1);
    assert.equal(publication.published.size, 0);
    if (kind === 'cancellation') {
      assert.ok(spool.stores.every((store) => store.removed));
    }
    assertSecretScratchWiped(spool);
  }
});

test('bounded-memory Stage 12 never rolls back an invalid begin result', async () => {
  const boundaryFixture = await buildV3M2RecoveryFixture({
    qvrpByteLength: 1024 * 1024,
  });
  for (const begin of [async () => false, async () => { throw new Error('begin fault'); }]) {
    const spool = spoolHarness();
    const publication = publicationHarness({
      events: spool.events,
      markCommitted: () => spool.markCommitted(),
    });
    const invalidPublication = {
      ...publication,
      operations: Object.freeze({ ...publication.operations, begin }),
    };
    await assert.rejects(recoverBoundaryFixture(boundaryFixture, {
      publication: invalidPublication,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
    assert.equal(publication.commitCalls, 0);
    assert.equal(publication.rollbackCalls, 0);
    assert.equal(publication.published.size, 0);
    assert.ok(spool.stores.every((store) => store.removed));
    assertSecretScratchWiped(spool);
  }
  const spool = spoolHarness();
  const publication = publicationHarness({
    events: spool.events,
    markCommitted: () => spool.markCommitted(),
  });
  const throwingCounter = new Proxy({}, {
    set() { throw new Error('injected small-lane counter setter'); },
  });
  await assert.rejects(recoverBoundaryFixture(boundaryFixture, {
    publication,
    spool,
    work: { payload: throwingCounter, rs: {}, shamir: {} },
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(publication.commitCalls, 0);
  assert.equal(publication.rollbackCalls, 0);
  assert.equal(spool.events.includes('publication-begin'), false);
  assert.equal(publication.published.size, 0);
  assert.ok(spool.stores.every((store) => store.removed));
  assertSecretScratchWiped(spool);

  const outerSpoolRecords = Math.ceil(
    boundaryFixture.payloadFrameByteLength / (1024 * 1024),
  );
  const tamperedSpool = spoolHarness({
    tamperOuterAfterDecryptions: outerSpoolRecords,
  });
  const tamperedPublication = publicationHarness({
    events: tamperedSpool.events,
    markCommitted: () => tamperedSpool.markCommitted(),
  });
  let authorizationCalls = 0;
  await assert.rejects(recoverBoundaryFixture(boundaryFixture, {
    authorizePlaintextRelease: async () => { authorizationCalls += 1; return true; },
    publication: tamperedPublication,
    spool: tamperedSpool,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(authorizationCalls, 0);
  assert.equal(tamperedPublication.commitCalls, 0);
  assert.equal(tamperedPublication.rollbackCalls, 0);
  assert.equal(tamperedSpool.events.includes('publication-begin'), false);
  assert.ok(tamperedSpool.stores.every((store) => store.removed));
  assertSecretScratchWiped(tamperedSpool);
});
