import assert from 'node:assert/strict';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  webcrypto,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import { readExploratoryV3ByteSource } from '../../src/core/crypto/v3/m2/byte-source.js';
import {
  V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
  createExploratoryV3EncryptedTransactionalSpool,
  defineExploratoryV3StagedPublicationFromOutputSink,
  defineExploratoryV3TransactionalSpoolOperations,
  publishExploratoryV3ReconstructedQvplSpool,
  rollbackExploratoryV3EncryptedTransactionalSpool,
  withExploratoryV3ReconstructedQvplSpoolSource,
  withExploratoryV3ReconstructedQvplSpoolRecords,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import {
  defineExploratoryV3QvfrTentativeOutputOperations,
  withExploratoryV3StreamedReconstructedQvpl,
} from '../../src/core/crypto/v3/m2/qvfr.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const PURPOSE = 'reconstructed-qvpl-before-payload-authentication';
const SOURCE_BINDING = Uint8Array.from(createHash('sha3-512')
  .update('V3 transactional spool test source', 'ascii').digest());
let digestProvider;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

function concatenate(chunks) {
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(total);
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
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext: Uint8Array.from(ciphertext), tag: Uint8Array.from(cipher.getAuthTag()) };
}

function aesDecrypt({ aad, ciphertext, key, nonce, tag }) {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Uint8Array.from(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
}

function harness({
  encryptMutation,
  maxReadChunk,
  onCreate,
  onDecrypt,
  onRandom,
  onRead,
  onWrite,
  quarantineFails = false,
  randomMaterial = Uint8Array.from({ length: 40 }, (_, index) => index),
  removeFails = false,
} = {}) {
  const counters = {
    create: 0,
    decrypt: 0,
    encrypt: 0,
    finish: 0,
    quarantine: 0,
    random: 0,
    read: 0,
    remove: 0,
    write: 0,
  };
  const stores = [];
  const randomOutputs = [];
  const providerKeyInputs = [];
  const providerPlaintextInputs = [];
  const events = [];
  const operations = defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      counters.create += 1;
      const store = {
        chunks: [],
        data: null,
        quarantined: false,
        removed: false,
        sealed: false,
      };
      stores.push(store);
      events.push('store-create');
      onCreate?.({ store });
      return store;
    },
    decryptRecord: async (input) => {
      counters.decrypt += 1;
      providerKeyInputs.push(input.key);
      const output = aesDecrypt(input);
      providerPlaintextInputs.push(output);
      onDecrypt?.({ output });
      return output;
    },
    encryptRecord: async (input) => {
      counters.encrypt += 1;
      providerKeyInputs.push(input.key);
      providerPlaintextInputs.push(input.plaintext);
      const output = aesEncrypt(input);
      encryptMutation?.(input, output);
      return output;
    },
    finishStore: async ({ expectedByteLength, store }) => {
      counters.finish += 1;
      store.data = concatenate(store.chunks);
      store.sealed = true;
      events.push('store-finish');
      return BigInt(store.data.byteLength) === expectedByteLength;
    },
    quarantineStore: async ({ store }) => {
      counters.quarantine += 1;
      events.push('store-quarantine');
      if (quarantineFails) throw new Error('injected quarantine failure');
      store.quarantined = true;
      return true;
    },
    randomBytes: async ({ bytes }) => {
      counters.random += 1;
      assert.equal(bytes, 40);
      const output = Uint8Array.from(randomMaterial);
      randomOutputs.push(output);
      onRandom?.({ output });
      return output;
    },
    readStore: async ({ length, offset, store }) => {
      counters.read += 1;
      const injected = onRead?.({
        call: counters.read,
        length,
        offset,
        store,
      });
      if (injected instanceof Uint8Array) return injected;
      if (store.removed) throw new Error('read after removal');
      const start = Number(offset);
      const bounded = Math.min(length, maxReadChunk ?? length);
      return store.data.slice(start, Math.min(store.data.byteLength, start + bounded));
    },
    removeStore: async ({ store }) => {
      counters.remove += 1;
      events.push('store-remove');
      if (removeFails) throw new Error('injected removal failure');
      store.removed = true;
      store.data?.fill(0);
      return true;
    },
    writeStore: async ({ bytes, store }) => {
      counters.write += 1;
      const snapshot = Uint8Array.from(bytes);
      store.chunks.push(snapshot);
      events.push('store-write');
      onWrite?.({ bytes, call: counters.write, snapshot, store });
      return true;
    },
  });
  return {
    counters,
    events,
    operations,
    providerKeyInputs,
    providerPlaintextInputs,
    randomOutputs,
    stores,
  };
}

async function createSpool(testHarness, plaintext, overrides = {}) {
  const source = [];
  for (let offset = 0; offset < plaintext.byteLength;
    offset += V3_TRANSACTIONAL_SPOOL_RECORD_BYTES) {
    source.push(plaintext.subarray(
      offset,
      Math.min(plaintext.byteLength, offset + V3_TRANSACTIONAL_SPOOL_RECORD_BYTES),
    ));
  }
  return createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations: testHarness.operations,
    source,
    sourceBindingSha3_512: SOURCE_BINDING,
    spoolPurpose: PURPOSE,
    totalPlaintextLength: plaintext.byteLength,
    ...overrides,
  });
}

async function readSpool(spool, overrides = {}) {
  const plaintext = [];
  const result = await withExploratoryV3ReconstructedQvplSpoolRecords({
    consume: (bytes) => { plaintext.push(Uint8Array.from(bytes)); },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
    ...overrides,
  });
  return { plaintext: concatenate(plaintext), result };
}

async function readMonotonicPass(source, lengths) {
  const chunks = [];
  let offset = 0n;
  try {
    for (const length of lengths) {
      const bytes = await readExploratoryV3ByteSource({ length, offset, source });
      chunks.push(bytes);
      offset += BigInt(length);
    }
    return concatenate(chunks);
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function assertDestroyedAndWiped(testHarness) {
  assert.equal(testHarness.counters.remove, 1);
  assert.ok(testHarness.stores.every((store) => store.removed));
  assert.ok(testHarness.stores.every(
    (store) => store.data === null || store.data.every((byte) => byte === 0),
  ));
  assert.ok(testHarness.randomOutputs.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
  assert.ok(testHarness.providerKeyInputs.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
  assert.ok(testHarness.providerPlaintextInputs.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
}

test('encrypted spool matches the frozen one-record KAT and stays proposed-disabled', async () => {
  const kat = JSON.parse(await readFile(
    'docs/schema/corpus/v3/m2/local-spool-contexts.kat.json', 'utf8',
  ));
  const fixed = Uint8Array.from(Buffer.concat([
    Buffer.from(kat.publicInputs.spoolKeyHex, 'hex'),
    Buffer.from(kat.publicInputs.noncePrefixHex, 'hex'),
  ]));
  const testHarness = harness({ randomMaterial: fixed });
  const plaintext = Uint8Array.from(Buffer.from(kat.publicInputs.plaintextHex, 'hex'));
  const sourceBinding = Uint8Array.from(Buffer.from(
    kat.publicInputs.sourceBindingSha3_512Hex, 'hex',
  ));
  const spool = await createSpool(testHarness, plaintext, {
    sourceBindingSha3_512: sourceBinding,
  });
  const header = new Uint8Array(8);
  new DataView(header.buffer).setUint32(4, plaintext.byteLength, false);
  const expectedStored = concatenate([
    header,
    Uint8Array.from(Buffer.from(kat.aes256Gcm.ciphertextHex, 'hex')),
    Uint8Array.from(Buffer.from(kat.aes256Gcm.tagHex, 'hex')),
  ]);
  assert.deepEqual(testHarness.stores[0].data, expectedStored);
  assert.equal(Buffer.from(expectedStored).includes(Buffer.from(plaintext)), false);
  assert.equal(spool.status, 'exploratory-disabled');
  assert.equal(spool.conformingBytesEnabled, false);
  assert.equal(spool.operationallyEnabled, false);
  assert.equal(spool.plaintextReleaseEnabled, false);
  assert.equal(spool.productionEligible, false);
  assert.equal(spool.releaseEligible, false);

  const chunks = [];
  await withExploratoryV3ReconstructedQvplSpoolRecords({
    consume: (bytes) => chunks.push(Uint8Array.from(bytes)),
    expectedSourceBindingSha3_512: sourceBinding,
    expectedSpoolPurpose: PURPOSE,
    spool,
  });
  assert.deepEqual(concatenate(chunks), plaintext);
  assert.equal(testHarness.counters.decrypt, 1);
  assert.ok(testHarness.randomOutputs[0].every((byte) => byte === 0));
  assert.ok(testHarness.providerKeyInputs.every((bytes) => bytes.every((byte) => byte === 0)));
  assert.ok(testHarness.providerPlaintextInputs
    .every((bytes) => bytes.every((byte) => byte === 0)));
  await rollbackExploratoryV3EncryptedTransactionalSpool({ spool });
});

test('arbitrary input chunks produce ordered one-MiB records and one decrypt per read', async () => {
  const testHarness = harness({ maxReadChunk: 7 });
  const plaintext = new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 17);
  plaintext.forEach((_, index) => { plaintext[index] = index & 0xff; });
  const source = [
    plaintext.slice(0, 400_000),
    plaintext.slice(400_000, 1_000_000),
    plaintext.slice(1_000_000),
  ];
  const spool = await createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations: testHarness.operations,
    source,
    sourceBindingSha3_512: SOURCE_BINDING,
    spoolPurpose: PURPOSE,
    totalPlaintextLength: plaintext.byteLength,
  });
  assert.equal(spool.recordCount, 2);
  const stored = testHarness.stores[0].data;
  const first = new DataView(stored.buffer, stored.byteOffset, 8);
  assert.equal(first.getUint32(0, false), 0);
  assert.equal(first.getUint32(4, false), V3_TRANSACTIONAL_SPOOL_RECORD_BYTES);
  const secondOffset = 8 + V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 16;
  const second = new DataView(stored.buffer, stored.byteOffset + secondOffset, 8);
  assert.equal(second.getUint32(0, false), 1);
  assert.equal(second.getUint32(4, false), 17);

  const firstRead = await readSpool(spool);
  const secondRead = await readSpool(spool);
  assert.deepEqual(firstRead.plaintext, plaintext);
  assert.deepEqual(secondRead.plaintext, plaintext);
  assert.equal(firstRead.result.sourceIdentityRevalidated, true);
  assert.equal(testHarness.counters.decrypt, 4);
  assert.ok(testHarness.counters.read > 20, 'partial store reads must be completed exactly');
  await rollbackExploratoryV3EncryptedTransactionalSpool({ spool });
});

test('monotonic spool source supports exactly three complete partial-read passes', async () => {
  const testHarness = harness({ maxReadChunk: 31 });
  const plaintext = new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 17);
  plaintext.forEach((_, index) => { plaintext[index] = (index * 17) & 0xff; });
  const spool = await createSpool(testHarness, plaintext);
  const result = await withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source) => {
      assert.equal(source.immutable, true);
      assert.equal(source.monotonic, true);
      assert.equal(source.seekable, false);
      assert.equal(source.byteLength, BigInt(plaintext.byteLength));
      for (let pass = 0; pass < 3; pass += 1) {
        const recovered = await readMonotonicPass(source, [
          13,
          V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
          4,
        ]);
        try { assert.deepEqual(recovered, plaintext); } finally { recovered.fill(0); }
        assert.equal(testHarness.counters.decrypt, (pass + 1) * 2);
      }
      return 'three-complete-passes';
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  });
  assert.equal(result, 'three-complete-passes');
  assertDestroyedAndWiped(testHarness);
  plaintext.fill(0);
});

test('cleanup-before-commit is one-shot and destroys the spool before it returns', async () => {
  const testHarness = harness();
  const plaintext = new Uint8Array(64).fill(0x4d);
  const spool = await createSpool(testHarness, plaintext);
  const result = await withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source, { cleanupBeforeCommit }) => {
      for (let pass = 0; pass < 3; pass += 1) {
        const recovered = await readMonotonicPass(source, [64]);
        recovered.fill(0);
      }
      assert.equal(testHarness.stores[0].removed, false);
      assert.equal(await cleanupBeforeCommit(), true);
      assert.equal(testHarness.stores[0].removed, true);
      await assert.rejects(cleanupBeforeCommit(), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
      return 'safe-to-commit';
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  });
  assert.equal(result, 'safe-to-commit');
  assertDestroyedAndWiped(testHarness);
  plaintext.fill(0);
});

test('cleanup-before-commit rejects incomplete work even if the consumer swallows the error', async () => {
  const testHarness = harness();
  const spool = await createSpool(testHarness, new Uint8Array(64).fill(0x74));
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source, { cleanupBeforeCommit }) => {
      const recovered = await readMonotonicPass(source, [64]);
      recovered.fill(0);
      await assert.rejects(cleanupBeforeCommit(), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
      return 'must-not-escape';
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assertDestroyedAndWiped(testHarness);
});

test('cleanup-before-commit preserves cancellation after three complete passes', async () => {
  const controller = new AbortController();
  const testHarness = harness();
  const spool = await createSpool(testHarness, new Uint8Array(64).fill(0x83));
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source, { cleanupBeforeCommit }) => {
      for (let pass = 0; pass < 3; pass += 1) {
        const recovered = await readMonotonicPass(source, [64]);
        recovered.fill(0);
      }
      controller.abort();
      await cleanupBeforeCommit();
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    signal: controller.signal,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assertDestroyedAndWiped(testHarness);
});

test('monotonic spool source rejects skips, overlaps, incomplete work, and a fourth pass', async () => {
  const cases = [
    {
      exercise: async (source) => {
        const first = await readExploratoryV3ByteSource({ length: 8, offset: 0n, source });
        first.fill(0);
        await readExploratoryV3ByteSource({ length: 1, offset: 9n, source });
      },
      name: 'skip',
    },
    {
      exercise: async (source) => {
        const first = await readExploratoryV3ByteSource({ length: 8, offset: 0n, source });
        first.fill(0);
        await readExploratoryV3ByteSource({ length: 1, offset: 7n, source });
      },
      name: 'overlap',
    },
    {
      exercise: async (source) => {
        const first = await readExploratoryV3ByteSource({ length: 8, offset: 0n, source });
        first.fill(0);
      },
      name: 'incomplete',
    },
    {
      exercise: async (source) => {
        for (let pass = 0; pass < 3; pass += 1) {
          const recovered = await readMonotonicPass(source, [64]);
          recovered.fill(0);
        }
        await readExploratoryV3ByteSource({ length: 1, offset: 0n, source });
      },
      name: 'extra-pass',
    },
  ];
  for (const vector of cases) {
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(64).fill(0x7a));
    await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
      consume: vector.exercise,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED), vector.name);
    assertDestroyedAndWiped(testHarness);
  }
});

test('monotonic spool source aborts its producer and preserves an early consumer failure', async () => {
  const testHarness = harness();
  const spool = await createSpool(
    testHarness,
    new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 1).fill(0x49),
  );
  const consumerFailure = new Error('injected consumer failure');
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source) => {
      const first = await readExploratoryV3ByteSource({ length: 1, offset: 0n, source });
      first.fill(0);
      throw consumerFailure;
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  }), (error) => error === consumerFailure);
  assert.equal(testHarness.counters.decrypt, 1);
  assertDestroyedAndWiped(testHarness);
});

test('monotonic source cleanup failure overrides an early consumer failure', async () => {
  const testHarness = harness({ quarantineFails: true, removeFails: true });
  const spool = await createSpool(testHarness, new Uint8Array(64).fill(0x51));
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source) => {
      const first = await readExploratoryV3ByteSource({ length: 1, offset: 0n, source });
      first.fill(0);
      throw new Error('must not override cleanup failure');
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(testHarness.counters.remove, 1);
  assert.equal(testHarness.counters.quarantine, 1);
  assert.ok(testHarness.providerKeyInputs.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
  assert.ok(testHarness.providerPlaintextInputs.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
});

test('monotonic spool source detects store substitution between complete passes', async () => {
  const testHarness = harness();
  const plaintext = new Uint8Array(96).fill(0x93);
  const spool = await createSpool(testHarness, plaintext);
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source) => {
      const first = await readMonotonicPass(source, [31, 65]);
      first.fill(0);
      testHarness.stores[0].data[8] ^= 1;
      await readExploratoryV3ByteSource({ length: 1, offset: 0n, source });
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(testHarness.counters.decrypt, 1);
  assertDestroyedAndWiped(testHarness);
  plaintext.fill(0);
});

test('monotonic source final read waits for authenticated producer EOF', async () => {
  const testHarness = harness({
    onRead: ({ call }) => (call === 8 ? Uint8Array.of(1) : undefined),
  });
  const spool = await createSpool(testHarness, new Uint8Array(64).fill(0x6d));
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source) => {
      await readMonotonicPass(source, [64]);
      assert.fail('the final read cannot succeed before producer EOF validation');
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(testHarness.counters.decrypt, 1);
  assertDestroyedAndWiped(testHarness);
});

test('monotonic source binds purpose and source identity before plaintext work', async () => {
  for (const vector of [
    {
      code: V3_M2_ERROR_CODES.FORMAT_INVALID,
      overrides: { expectedSpoolPurpose: 'validated-qvrp-before-stage12-release' },
    },
    {
      code: V3_M2_ERROR_CODES.STAGING_FAILED,
      overrides: { expectedSourceBindingSha3_512: new Uint8Array(64).fill(0x77) },
    },
  ]) {
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(64).fill(0x17));
    await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
      consume: (source) => readExploratoryV3ByteSource({ length: 1, offset: 0n, source }),
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      spool,
      ...vector.overrides,
    }), m2Error(vector.code));
    assert.equal(testHarness.counters.decrypt, 0);
    assertDestroyedAndWiped(testHarness);
  }
});

test('monotonic spool source cancellation stops later records and destroys the spool', async () => {
  const controller = new AbortController();
  const testHarness = harness();
  const spool = await createSpool(
    testHarness,
    new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 1).fill(0x2c),
  );
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolSource({
    consume: async (source) => {
      const first = await readExploratoryV3ByteSource({
        length: 1,
        offset: 0n,
        signal: controller.signal,
        source,
      });
      first.fill(0);
      controller.abort();
      await readExploratoryV3ByteSource({
        length: 1,
        offset: 1n,
        signal: controller.signal,
        source,
      });
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    signal: controller.signal,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(testHarness.counters.decrypt, 1);
  assertDestroyedAndWiped(testHarness);
});

test('purpose, total, local ceiling, binding, and source fail before randomness or storage', async () => {
  for (const overrides of [
    { spoolPurpose: 'unknown-purpose' },
    { spoolPurpose: 'toString' },
    { totalPlaintextLength: 0 },
    { totalPlaintextLength: 17_181_311_001 },
    { maximumTotalPlaintextBytes: 31, totalPlaintextLength: 32 },
    { sourceBindingSha3_512: new Uint8Array(63) },
    { source: new Uint8Array([1]) },
  ]) {
    const testHarness = harness();
    const input = new Uint8Array(32);
    await assert.rejects(createExploratoryV3EncryptedTransactionalSpool({
      digestProvider,
      operations: testHarness.operations,
      source: [input],
      sourceBindingSha3_512: SOURCE_BINDING,
      spoolPurpose: PURPOSE,
      totalPlaintextLength: input.byteLength,
      ...overrides,
    }), m2Error(overrides.totalPlaintextLength > 17_181_311_000
      || overrides.maximumTotalPlaintextBytes !== undefined
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID));
    assert.equal(testHarness.counters.random, 0);
    assert.equal(testHarness.counters.create, 0);
  }
});

test('ordered framing, exact EOF, source binding, and tag faults release no plaintext', async () => {
  const cases = [
    {
      mutate: (store) => { store.data[3] ^= 1; },
      name: 'record index',
    },
    {
      mutate: (store) => { store.data = store.data.slice(0, -1); },
      name: 'truncation',
    },
    {
      mutate: (store) => { store.data = concatenate([store.data, Uint8Array.of(1)]); },
      name: 'trailing byte',
    },
  ];
  for (const vector of cases) {
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(48).fill(0xa5));
    vector.mutate(testHarness.stores[0]);
    let calls = 0;
    await assert.rejects(withExploratoryV3ReconstructedQvplSpoolRecords({
      consume: () => { calls += 1; },
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED), vector.name);
    assert.equal(calls, 0);
    assert.equal(testHarness.counters.decrypt, 0);
    assert.equal(testHarness.counters.remove, 1);
  }

  for (const mismatch of [
    {
      binding: new Uint8Array(64).fill(0xff),
      code: V3_M2_ERROR_CODES.STAGING_FAILED,
      purpose: PURPOSE,
    },
    {
      binding: SOURCE_BINDING,
      code: V3_M2_ERROR_CODES.FORMAT_INVALID,
      purpose: 'validated-qvrp-before-stage12-release',
    },
  ]) {
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(48).fill(0xa5));
    const reads = testHarness.counters.read;
    await assert.rejects(withExploratoryV3ReconstructedQvplSpoolRecords({
      consume: () => assert.fail('plaintext callback'),
      expectedSourceBindingSha3_512: mismatch.binding,
      expectedSpoolPurpose: mismatch.purpose,
      spool,
    }), m2Error(mismatch.code));
    assert.equal(testHarness.counters.read, reads);
    assert.equal(testHarness.counters.decrypt, 0);
  }
});

test('QVRP spools have no exported raw-record or generic-publication release seam', async () => {
  const testHarness = harness();
  const plaintext = new Uint8Array(48).fill(0x5e);
  const spool = await createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations: testHarness.operations,
    source: [plaintext],
    sourceBindingSha3_512: SOURCE_BINDING,
    spoolPurpose: 'validated-qvrp-before-stage12-release',
    totalPlaintextLength: plaintext.byteLength,
  });
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolRecords({
    consume: () => assert.fail('QVRP plaintext must remain capability-private'),
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: 'validated-qvrp-before-stage12-release',
    spool,
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
    authorizePublication: async () => true,
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: 'validated-qvrp-before-stage12-release',
    operations: outputSinkHarness().operations,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
  assert.equal(testHarness.counters.decrypt, 0);
  assert.equal((await rollbackExploratoryV3EncryptedTransactionalSpool({ spool })).rolledBack,
    true);
  plaintext.fill(0);
});

test('a between-pass tag substitution attempts one decrypt and rolls back', async () => {
  let original;
  const testHarness = harness({
    onRead: ({ call, length, offset, store }) => {
      const start = Number(offset);
      const output = store.data.slice(start, Math.min(store.data.byteLength, start + length));
      if (call === 7 && output.byteLength > 0) output[output.byteLength - 1] ^= 1;
      return output;
    },
  });
  const spool = await createSpool(testHarness, new Uint8Array(48).fill(0x91));
  original = Uint8Array.from(testHarness.stores[0].data);
  let callbacks = 0;
  await assert.rejects(withExploratoryV3ReconstructedQvplSpoolRecords({
    consume: () => { callbacks += 1; },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    spool,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(callbacks, 0);
  assert.equal(testHarness.counters.decrypt, 1);
  assert.ok(original.some((byte) => byte !== 0));
  assert.equal(testHarness.stores[0].removed, true);
});

test('provider mutation and ciphertext-store input mutation fail closed with cleanup', async () => {
  const providerMutation = harness({
    encryptMutation: (input) => { input.key.fill(0); },
  });
  await assert.rejects(createSpool(providerMutation, new Uint8Array(32).fill(0x44)),
    m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(providerMutation.stores[0].removed, true);

  const storeMutation = harness({
    onWrite: ({ bytes }) => { bytes[0] ^= 1; },
  });
  await assert.rejects(createSpool(storeMutation, new Uint8Array(32).fill(0x44)),
    m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(storeMutation.stores[0].removed, true);
  assert.ok(storeMutation.providerKeyInputs.every((bytes) => bytes.every((byte) => byte === 0)));
  assert.ok(storeMutation.providerPlaintextInputs
    .every((bytes) => bytes.every((byte) => byte === 0)));
});

test('cancellation stops new work and cleanup ignores the cancelled work signal', async () => {
  const controller = new AbortController();
  const testHarness = harness();
  const source = {
    async *[Symbol.asyncIterator]() {
      yield new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES).fill(0x31);
      controller.abort();
      yield Uint8Array.of(1);
    },
  };
  await assert.rejects(createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations: testHarness.operations,
    signal: controller.signal,
    source,
    sourceBindingSha3_512: SOURCE_BINDING,
    spoolPurpose: PURPOSE,
    totalPlaintextLength: V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 1,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(testHarness.counters.encrypt, 1);
  assert.equal(testHarness.counters.remove, 1);
  assert.equal(testHarness.stores[0].removed, true);
});

test('cancellation after resource acquisition preserves cleanup ownership', async () => {
  {
    const controller = new AbortController();
    const testHarness = harness({ onRandom: () => controller.abort() });
    await assert.rejects(createSpool(testHarness, new Uint8Array(32).fill(0x61), {
      signal: controller.signal,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(testHarness.counters.create, 0);
    assert.equal(testHarness.randomOutputs.length, 1);
    assert.ok(testHarness.randomOutputs[0].every((byte) => byte === 0));
  }
  {
    const controller = new AbortController();
    const testHarness = harness({ onCreate: () => controller.abort() });
    await assert.rejects(createSpool(testHarness, new Uint8Array(32).fill(0x62), {
      signal: controller.signal,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(testHarness.counters.create, 1);
    assert.equal(testHarness.counters.remove, 1);
    assert.equal(testHarness.stores[0].removed, true);
    assert.ok(testHarness.randomOutputs[0].every((byte) => byte === 0));
  }
  {
    const controller = new AbortController();
    const testHarness = harness({ onDecrypt: () => controller.abort() });
    const spool = await createSpool(testHarness, new Uint8Array(32).fill(0x63));
    await assert.rejects(readSpool(spool, { signal: controller.signal }),
      m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(testHarness.counters.decrypt, 1);
    assert.equal(testHarness.counters.remove, 1);
    assert.equal(testHarness.stores[0].removed, true);
    assert.ok(testHarness.providerPlaintextInputs.every(
      (bytes) => bytes.every((byte) => byte === 0),
    ));
  }
});

test('maximum geometry remains one-record bounded when cancellation follows record zero', async () => {
  const controller = new AbortController();
  const testHarness = harness();
  let sourcePulls = 0;
  let largestYield = 0;
  const source = {
    async *[Symbol.asyncIterator]() {
      sourcePulls += 1;
      const first = new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES).fill(0x5e);
      largestYield = Math.max(largestYield, first.byteLength);
      yield first;
      sourcePulls += 1;
      controller.abort();
      yield assert.fail('cancelled maximum-geometry source consumed another chunk');
    },
  };
  await assert.rejects(createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations: testHarness.operations,
    signal: controller.signal,
    source,
    sourceBindingSha3_512: SOURCE_BINDING,
    spoolPurpose: PURPOSE,
    totalPlaintextLength: 17_181_311_000,
  }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(sourcePulls, 2);
  assert.equal(largestYield, V3_TRANSACTIONAL_SPOOL_RECORD_BYTES);
  assert.equal(testHarness.counters.encrypt, 1);
  assert.equal(testHarness.counters.write, 3);
  assert.equal(testHarness.counters.finish, 0);
  assert.equal(testHarness.counters.remove, 1);
  assert.equal(testHarness.stores[0].removed, true);
});

test('removal falls back to encrypted quarantine and dual cleanup failure stays fatal', async () => {
  const quarantined = harness({ removeFails: true });
  const first = await createSpool(quarantined, new Uint8Array(32).fill(0x21));
  const result = await rollbackExploratoryV3EncryptedTransactionalSpool({ spool: first });
  assert.equal(result.rolledBack, true);
  assert.equal(quarantined.stores[0].quarantined, true);
  assert.equal(quarantined.counters.quarantine, 1);

  const failed = harness({ quarantineFails: true, removeFails: true });
  const second = await createSpool(failed, new Uint8Array(32).fill(0x22));
  await assert.rejects(rollbackExploratoryV3EncryptedTransactionalSpool({ spool: second }),
    m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  await assert.rejects(rollbackExploratoryV3EncryptedTransactionalSpool({ spool: second }),
    m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  await assert.rejects(readSpool(second), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
});

function outputSinkHarness({
  commitFails = false,
  onBegin,
  onCommit,
  onWrite,
  rollbackFails = false,
} = {}) {
  const events = [];
  const sinks = [];
  const operations = defineExploratoryV3StagedPublicationFromOutputSink({
    createSink: async ({ expectedByteLength }) => {
      events.push('sink-begin');
      const sink = { chunks: [], committed: false, expectedByteLength, rolledBack: false };
      sinks.push(sink);
      onBegin?.({ sink });
      return {
        commit: async (context) => {
          events.push('sink-commit');
          sink.commitContext = context;
          onCommit?.({ context, sink });
          if (commitFails) return false;
          sink.committed = true;
          return true;
        },
        rollback: async () => {
          events.push('sink-rollback');
          if (rollbackFails) return false;
          sink.rolledBack = true;
          sink.chunks = [];
          return true;
        },
        write: async ({ bytes, offset }) => {
          events.push(`sink-write-${offset}`);
          onWrite?.({ bytes, offset, sink });
          sink.chunks.push(Uint8Array.from(bytes));
          return true;
        },
      };
    },
  });
  return { events, operations, sinks };
}

test('staged publication writes by offset, cleans the spool, then commits', async () => {
  const testHarness = harness();
  const plaintext = new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 3).fill(0x7d);
  const spool = await createSpool(testHarness, plaintext);
  const output = outputSinkHarness({
    onCommit: () => assert.equal(testHarness.stores[0].removed, true),
  });
  const result = await publishExploratoryV3ReconstructedQvplSpool({
    authorizePublication: async () => {
      testHarness.events.push('authorize');
      return true;
    },
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    operations: output.operations,
    spool,
  });
  assert.equal(result.committed, true);
  assert.equal(result.cleanupCompletedBeforeCommit, true);
  assert.equal(result.plaintextReleaseEnabled, false);
  assert.deepEqual(concatenate(output.sinks[0].chunks), plaintext);
  assert.deepEqual(output.events, [
    'sink-begin', 'sink-write-0', `sink-write-${V3_TRANSACTIONAL_SPOOL_RECORD_BYTES}`,
    'sink-commit',
  ]);
  assert.ok(testHarness.events.indexOf('store-remove')
    > testHarness.events.indexOf('authorize'));
  assert.equal(output.sinks[0].committed, true);
  assert.equal(output.sinks[0].commitContext.expectedByteLength, plaintext.byteLength);
  await assert.rejects(readSpool(spool), m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
});

test('publication denial, write/cancellation, cleanup, and commit failures never commit', async () => {
  {
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(32));
    const output = outputSinkHarness();
    await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
      authorizePublication: async () => false,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      operations: output.operations,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.POLICY_INELIGIBLE));
    assert.equal(output.sinks.length, 0);
    assert.equal(testHarness.stores[0].removed, true);
  }
  {
    const controller = new AbortController();
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(32));
    const output = outputSinkHarness({ onBegin: () => controller.abort() });
    await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
      authorizePublication: async () => true,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      operations: output.operations,
      signal: controller.signal,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(output.sinks[0].committed, false);
    assert.equal(output.sinks[0].rolledBack, true);
    assert.equal(testHarness.stores[0].removed, true);
  }
  {
    const controller = new AbortController();
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(32));
    const output = outputSinkHarness({ onWrite: () => controller.abort() });
    await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
      authorizePublication: async () => true,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      operations: output.operations,
      signal: controller.signal,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(output.sinks[0].committed, false);
    assert.equal(output.sinks[0].rolledBack, true);
    assert.equal(testHarness.stores[0].removed, true);
  }
  {
    const testHarness = harness({ quarantineFails: true, removeFails: true });
    const spool = await createSpool(testHarness, new Uint8Array(32));
    const output = outputSinkHarness();
    await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
      authorizePublication: async () => true,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      operations: output.operations,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
    assert.equal(output.sinks[0].committed, false);
    assert.equal(output.sinks[0].rolledBack, true);
  }
  {
    const testHarness = harness();
    const spool = await createSpool(testHarness, new Uint8Array(32));
    const output = outputSinkHarness({ commitFails: true });
    await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
      authorizePublication: async () => true,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      operations: output.operations,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
    assert.equal(output.sinks[0].committed, false);
    assert.equal(output.sinks[0].rolledBack, true);
  }
});

test('early and final spool tag faults roll back staged publication', async () => {
  for (const vector of [
    { decryptCalls: 1, readCall: 10, writes: 0 },
    { decryptCalls: 2, readCall: 13, writes: 1 },
  ]) {
    const testHarness = harness({
      onRead: ({ call, length, offset, store }) => {
        const start = Number(offset);
        const output = store.data.slice(start, Math.min(store.data.byteLength, start + length));
        if (call === vector.readCall && output.byteLength > 0) {
          output[output.byteLength - 1] ^= 1;
        }
        return output;
      },
    });
    const plaintext = new Uint8Array(V3_TRANSACTIONAL_SPOOL_RECORD_BYTES + 1).fill(0x9c);
    const spool = await createSpool(testHarness, plaintext);
    const output = outputSinkHarness();
    await assert.rejects(publishExploratoryV3ReconstructedQvplSpool({
      authorizePublication: async () => true,
      expectedSourceBindingSha3_512: SOURCE_BINDING,
      expectedSpoolPurpose: PURPOSE,
      operations: output.operations,
      spool,
    }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
    assert.equal(testHarness.counters.decrypt, vector.decryptCalls);
    assert.equal(output.events.filter((event) => event.startsWith('sink-write-')).length,
      vector.writes);
    assert.equal(output.sinks[0].committed, false);
    assert.equal(output.sinks[0].rolledBack, true);
    assert.equal(testHarness.stores[0].removed, true);
  }
});

test('successful atomic commit wins over cancellation raised inside the commit boundary', async () => {
  const controller = new AbortController();
  const testHarness = harness();
  const spool = await createSpool(testHarness, new Uint8Array(32).fill(0x4a));
  const output = outputSinkHarness({ onCommit: () => controller.abort() });
  const result = await publishExploratoryV3ReconstructedQvplSpool({
    authorizePublication: async () => true,
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    operations: output.operations,
    signal: controller.signal,
    spool,
  });
  assert.equal(controller.signal.aborted, true);
  assert.equal(result.committed, true);
  assert.equal(output.sinks[0].committed, true);
  assert.equal(output.sinks[0].rolledBack, false);
});

test('streamed QVFR recovery stages only an encrypted transactional QVPL spool', async () => {
  const mathematics = JSON.parse(await readFile(
    'docs/schema/corpus/v3/m2/mathematics.kat.json', 'utf8',
  ));
  const vector = mathematics.erasure.qvfrCases.find(({ caseId }) => (
    caseId === 'k3-n5-mod-one'
  ));
  const testHarness = harness();
  const qvfrOperations = defineExploratoryV3QvfrTentativeOutputOperations({
    rollback: async ({ output }) => (
      await rollbackExploratoryV3EncryptedTransactionalSpool({ spool: output })
    ).rolledBack,
    stage: ({ expectedByteLength, signal, source }) => (
      createExploratoryV3EncryptedTransactionalSpool({
        digestProvider,
        operations: testHarness.operations,
        signal,
        source,
        sourceBindingSha3_512: SOURCE_BINDING,
        spoolPurpose: PURPOSE,
        totalPlaintextLength: expectedByteLength,
      })
    ),
  });
  let recovered;
  await withExploratoryV3StreamedReconstructedQvpl({
    authenticatedFragments: vector.fragments.map(({ frameHex }) => (
      Uint8Array.from(Buffer.from(frameHex, 'hex'))
    )),
    consume: async (spool) => {
      const chunks = [];
      await withExploratoryV3ReconstructedQvplSpoolRecords({
        consume: (bytes) => { chunks.push(Uint8Array.from(bytes)); },
        expectedSourceBindingSha3_512: SOURCE_BINDING,
        expectedSpoolPurpose: PURPOSE,
        spool,
      });
      recovered = concatenate(chunks);
    },
    operations: qvfrOperations,
  });
  assert.equal(Buffer.from(recovered).toString('hex'), vector.originalHex);
  assert.equal(testHarness.counters.encrypt, 1);
  assert.equal(testHarness.counters.decrypt, 1);
  assert.equal(testHarness.stores[0].removed, true);
  assert.equal(Buffer.from(testHarness.stores[0].data ?? []).includes(recovered), false);
  recovered.fill(0);
});
