import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv } from 'node:crypto';
import { before, test } from 'node:test';
import {
  ERROR_CODES,
  QvError,
} from '../../src/core/crypto/common.js';
import { verifyQvic } from '../../src/core/crypto/qvic.js';
import {
  aggregateRecoveryCapsules,
  reconstructArchiveWithTransactionalSpool,
} from '../../src/core/crypto/recovery.js';
import {
  defineTransactionalSpoolOperations,
} from '../../src/core/crypto/transactional-spool.js';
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
});

function qvError(code) {
  return (error) => error instanceof QvError && error.code === code;
}

function concatenate(chunks) {
  const length = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function aesEncrypt({ aad, key, nonce, plaintext }) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Uint8Array.from(Buffer.concat([
    cipher.update(plaintext), cipher.final(),
  ]));
  return { ciphertext, tag: Uint8Array.from(cipher.getAuthTag()) };
}

function aesDecrypt({ aad, ciphertext, key, nonce, tag }) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Uint8Array.from(Buffer.concat([
    decipher.update(ciphertext), decipher.final(),
  ]));
}

function spoolHarness({ onRead } = {}) {
  const counters = { decrypt: 0, read: 0, remove: 0 };
  const sensitiveReferences = [];
  const stores = [];
  const operations = defineTransactionalSpoolOperations({
    createStore: async () => {
      const store = { chunks: [], data: undefined, removed: false };
      stores.push(store);
      return store;
    },
    decryptRecord: async (input) => {
      counters.decrypt += 1;
      sensitiveReferences.push(input.key);
      const plaintext = aesDecrypt(input);
      sensitiveReferences.push(plaintext);
      return plaintext;
    },
    encryptRecord: async (input) => {
      sensitiveReferences.push(input.key, input.plaintext);
      return aesEncrypt(input);
    },
    finishStore: async ({ expectedByteLength, store }) => {
      store.data = concatenate(store.chunks);
      return BigInt(store.data.byteLength) === expectedByteLength;
    },
    quarantineStore: async ({ store }) => {
      store.removed = true;
      store.data?.fill(0);
      for (const chunk of store.chunks) chunk.fill(0);
      return true;
    },
    randomBytes: async ({ bytes }) => {
      const output = Uint8Array.from({ length: bytes }, (_, index) => (index + 1) & 0xff);
      sensitiveReferences.push(output);
      return output;
    },
    readStore: async ({ length, offset, store }) => {
      counters.read += 1;
      onRead?.({ call: counters.read, store });
      if (store.removed) throw new Error('read after rollback');
      const start = Number(offset);
      return store.data.slice(start, Math.min(store.data.byteLength, start + length));
    },
    removeStore: async ({ store }) => {
      counters.remove += 1;
      store.removed = true;
      store.data?.fill(0);
      for (const chunk of store.chunks) chunk.fill(0);
      return true;
    },
    writeStore: async ({ bytes, store }) => {
      store.chunks.push(Uint8Array.from(bytes));
      return true;
    },
  });
  return {
    counters,
    operations,
    resetAfterPreflight() {
      counters.decrypt = 0;
      counters.read = 0;
      counters.remove = 0;
    },
    sensitiveReferences,
    stores,
  };
}

function stage10() {
  return aggregateRecoveryCapsules({
    capsules: verified,
    recoveryIntent: { expectedCohortRef: fixture.expectedCohortRef },
  });
}

async function recover({ authorizePlaintextRelease, consume, harness, signal }) {
  await bindTestRecoveryProvider({
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    slotOperations: fixture.slotOperations,
    transactionalSpoolOperations: harness.operations,
    verifiedCapsules: verified,
  });
  harness.resetAfterPreflight();
  return reconstructArchiveWithTransactionalSpool({
    authorizePlaintextRelease,
    authorizeSecretWork: async () => true,
    consume,
    digestProvider: fixture.digestProvider,
    payloadOperations: fixture.payloadOperations,
    signal,
    slotOperations: fixture.slotOperations,
    stage10: stage10(),
    transactionalSpoolOperations: harness.operations,
  });
}

function assertRolledBackAndWiped(harness) {
  assert.equal(harness.counters.remove, 1);
  assert.ok(harness.stores.every((store) => store.removed));
  assert.ok(harness.stores.every((store) => store.data.every((byte) => byte === 0)));
  assert.ok(harness.sensitiveReferences.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
}

test('streamed stage 11 authenticates the encrypted QVPL spool and always rolls it back', async () => {
  const harness = spoolHarness();
  let authorizeCalls = 0;
  let consumeCalls = 0;
  const result = await recover({
    authorizePlaintextRelease: async () => { authorizeCalls += 1; return true; },
    consume: (plaintext, context) => {
      consumeCalls += 1;
      return {
        entry: Uint8Array.from(context.qvrp.entries[0]),
        qvrp: Uint8Array.from(plaintext),
      };
    },
    harness,
  });
  assert.deepEqual(result.entry, fixture.expectedEntry);
  assert.deepEqual(result.qvrp.subarray(0, 4), Uint8Array.of(0x51, 0x56, 0x52, 0x50));
  assert.equal(authorizeCalls, 1);
  assert.equal(consumeCalls, 1);
  assert.equal(harness.counters.decrypt, 1);
  assertRolledBackAndWiped(harness);
});

test('streamed stage 11 release denial invokes no plaintext consumer and rolls back', async () => {
  const harness = spoolHarness();
  let consumeCalls = 0;
  await assert.rejects(recover({
    authorizePlaintextRelease: async () => false,
    consume: () => { consumeCalls += 1; },
    harness,
  }), qvError(ERROR_CODES.POLICY_INELIGIBLE));
  assert.equal(consumeCalls, 0);
  assertRolledBackAndWiped(harness);
});

test('streamed stage 11 detects ciphertext-store tamper before secret or plaintext release', async () => {
  let tampered = false;
  const harness = spoolHarness({
    onRead: ({ store }) => {
      if (!tampered) {
        tampered = true;
        store.data[8] ^= 1;
      }
    },
  });
  let authorizeCalls = 0;
  let consumeCalls = 0;
  await assert.rejects(recover({
    authorizePlaintextRelease: async () => { authorizeCalls += 1; return true; },
    consume: () => { consumeCalls += 1; },
    harness,
  }), qvError(ERROR_CODES.STAGING_FAILED));
  assert.equal(authorizeCalls, 0);
  assert.equal(consumeCalls, 0);
  assert.equal(harness.counters.decrypt, 0);
  assertRolledBackAndWiped(harness);
});

test('streamed stage 11 cancellation during spool revalidation releases nothing and cleans up', async () => {
  const controller = new AbortController();
  const harness = spoolHarness({ onRead: () => controller.abort() });
  let authorizeCalls = 0;
  let consumeCalls = 0;
  await assert.rejects(recover({
    authorizePlaintextRelease: async () => { authorizeCalls += 1; return true; },
    consume: () => { consumeCalls += 1; },
    harness,
    signal: controller.signal,
  }), qvError(ERROR_CODES.CANCELLED));
  assert.equal(authorizeCalls, 0);
  assert.equal(consumeCalls, 0);
  assert.equal(harness.counters.decrypt, 0);
  assertRolledBackAndWiped(harness);
});
