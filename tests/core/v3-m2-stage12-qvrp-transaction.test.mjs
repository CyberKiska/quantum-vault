import assert from 'node:assert/strict';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  webcrypto,
} from 'node:crypto';
import { before, test } from 'node:test';

import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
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
  V3_QVRP_LOCAL_MAXIMUM_BYTES,
} from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
  createExploratoryV3EncryptedTransactionalSpool,
  defineExploratoryV3Stage12QvrpPublicationOperations,
  defineExploratoryV3TransactionalSpoolOperations,
  publishExploratoryV3ValidatedQvrpSpool,
  rollbackExploratoryV3EncryptedTransactionalSpool,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const PURPOSE = 'validated-qvrp-before-stage12-release';
const SOURCE_BINDING = Uint8Array.from(createHash('sha3-512')
  .update('Stage-12 exact pass-one QVPL source', 'ascii').digest());
let digestProvider;
let fixture;

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

function entryReference(bytes) {
  return createExploratoryV3TypedReference({
    digest: digestExploratoryV3HashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
        Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
        Object.freeze({ id: 3, type: 'OCTETS', value: bytes }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationEntryId,
    }),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

function buildLargeQvrp() {
  const entries = [new Uint8Array(), new Uint8Array(V3_QVRP_LOCAL_MAXIMUM_BYTES)];
  entries[1].forEach((_, index) => { entries[1][index] = (index * 29 + 7) & 0xff; });
  const manifest = {
    entries: [
      {
        digest: entryReference(entries[0]),
        length: 0,
        logicalName: 'a.empty',
        mediaType: null,
      },
      {
        digest: entryReference(entries[1]),
        length: entries[1].byteLength,
        logicalName: 'nested/z.bin',
        mediaType: 'application/octet-stream',
      },
    ],
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: '5a'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
  const manifestBytes = canonicalizeJsonToBytes(manifest);
  const bytes = new Uint8Array(24 + manifestBytes.byteLength + 16 + entries[1].byteLength);
  const view = new DataView(bytes.buffer);
  bytes.set([0x51, 0x56, 0x52, 0x50]);
  view.setUint16(4, 1, false);
  view.setUint16(6, 0, false);
  view.setUint32(8, manifestBytes.byteLength, false);
  view.setUint32(12, entries.length, false);
  view.setBigUint64(16, BigInt(entries[1].byteLength), false);
  bytes.set(manifestBytes, 24);
  let offset = 24 + manifestBytes.byteLength;
  view.setBigUint64(offset, 0n, false);
  offset += 8;
  view.setBigUint64(offset, BigInt(entries[1].byteLength), false);
  offset += 8;
  bytes.set(entries[1], offset);
  const representationReference = createExploratoryV3TypedReference({
    digest: digestExploratoryV3HashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: manifest.profile }),
        Object.freeze({
          id: 2,
          type: 'OCTETS',
          value: Uint8Array.from(Buffer.from(manifest.salt, 'hex')),
        }),
        Object.freeze({ id: 3, type: 'CANONICAL_JCS', value: manifestBytes }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationManifestRef,
    }),
    purpose: V3_DIGEST_PURPOSES.representationManifestRef,
  });
  assert.ok(bytes.byteLength > V3_QVRP_LOCAL_MAXIMUM_BYTES);
  return { bytes, entries, manifestBytes, representationReference };
}

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  fixture = buildLargeQvrp();
});

function spoolHarness({ cleanupFailure = false, decryptMutation, events = [] } = {}) {
  const keyInputs = [];
  const plaintextInputs = [];
  const stores = [];
  let decryptions = 0;
  let reads = 0;
  const operations = defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      const store = { chunks: [], data: undefined, removed: false };
      stores.push(store);
      return store;
    },
    decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
      events.push('decrypt');
      decryptions += 1;
      keyInputs.push(key);
      const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const plaintext = Uint8Array.from(Buffer.concat([
        decipher.update(ciphertext), decipher.final(),
      ]));
      plaintextInputs.push(plaintext);
      decryptMutation?.({ aad, ciphertext, key, nonce, tag });
      return plaintext;
    },
    encryptRecord: async ({ aad, key, nonce, plaintext }) => {
      keyInputs.push(key);
      plaintextInputs.push(plaintext);
      const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
      cipher.setAAD(aad);
      const ciphertext = Uint8Array.from(Buffer.concat([
        cipher.update(plaintext), cipher.final(),
      ]));
      return { ciphertext, tag: Uint8Array.from(cipher.getAuthTag()) };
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
      return BigInt(length) === expectedByteLength;
    },
    quarantineStore: async () => {
      events.push('quarantine');
      return !cleanupFailure;
    },
    randomBytes: async ({ bytes }) => new Uint8Array(bytes).fill(0x35),
    readStore: async ({ length, offset, store }) => {
      reads += 1;
      const start = Number(offset);
      return store.data.slice(start, Math.min(store.data.byteLength, start + length));
    },
    removeStore: async ({ store }) => {
      events.push('remove');
      if (cleanupFailure) throw new Error('injected source cleanup fault');
      store.removed = true;
      store.data.fill(0);
      return true;
    },
    writeStore: async ({ bytes, store }) => {
      store.chunks.push(Uint8Array.from(bytes));
      return true;
    },
  });
  return {
    events,
    get decryptions() { return decryptions; },
    keyInputs,
    operations,
    plaintextInputs,
    get reads() { return reads; },
    stores,
  };
}

async function createSpool(harness, bytes = fixture.bytes, spoolPurpose = PURPOSE) {
  async function* source() {
    for (let offset = 0; offset < bytes.byteLength;
      offset += V3_TRANSACTIONAL_SPOOL_RECORD_BYTES) {
      yield bytes.subarray(offset, Math.min(
        bytes.byteLength,
        offset + V3_TRANSACTIONAL_SPOOL_RECORD_BYTES,
      ));
    }
  }
  return createExploratoryV3EncryptedTransactionalSpool({
    digestProvider,
    operations: harness.operations,
    source: source(),
    sourceBindingSha3_512: SOURCE_BINDING,
    spoolPurpose,
    totalPlaintextLength: bytes.byteLength,
  });
}

function publicationHarness({
  abortOnBegin,
  abortOnBeginEntry,
  abortOnWrite,
  events = [],
  failAt,
  rollbackFails = false,
} = {}) {
  const published = new Map();
  const retainedWriteInputs = [];
  let maximumWriteBytes = 0;
  let rolledBack = false;
  const operations = defineExploratoryV3Stage12QvrpPublicationOperations({
    begin: async ({ aggregateEntryBytes, entryCount }) => {
      events.push('begin');
      if (failAt === 'begin') throw new Error('injected begin fault');
      if (failAt === 'begin-false') return false;
      const transaction = { aggregateEntryBytes, entries: [], entryCount, finished: false };
      abortOnBegin?.();
      return transaction;
    },
    beginEntry: async ({ expectedByteLength, index, logicalName, transaction }) => {
      events.push(`entry-begin:${index}`);
      if (failAt === `begin-entry:${index}`) throw new Error('injected begin-entry fault');
      if (index !== transaction.entries.length) return null;
      const entry = { chunks: [], closed: false, expectedByteLength, logicalName, offset: 0n };
      transaction.entries.push(entry);
      abortOnBeginEntry?.({ index });
      return entry;
    },
    writeEntry: async ({ bytes, entryTransaction, offset }) => {
      events.push(`entry-write:${entryTransaction.logicalName}`);
      if (failAt === 'write') throw new Error('injected write fault');
      assert.equal(published.size, 0, 'no output is visible while QVRP is being reparsed');
      assert.equal(offset, entryTransaction.offset);
      maximumWriteBytes = Math.max(maximumWriteBytes, bytes.byteLength);
      retainedWriteInputs.push(bytes);
      if (failAt === 'write-mutation') bytes[0] ^= 1;
      entryTransaction.chunks.push(Uint8Array.from(bytes));
      entryTransaction.offset += BigInt(bytes.byteLength);
      abortOnWrite?.();
      return true;
    },
    finishEntry: async ({ entryTransaction, index }) => {
      events.push(`entry-finish:${index}`);
      if (failAt === `finish-entry:${index}`) throw new Error('injected finish-entry fault');
      if (entryTransaction.offset !== entryTransaction.expectedByteLength) return false;
      entryTransaction.closed = true;
      return true;
    },
    finish: async ({ aggregateEntryBytes, entryCount, transaction }) => {
      events.push('finish');
      if (failAt === 'finish') throw new Error('injected finish fault');
      if (published.size !== 0
        || entryCount !== transaction.entryCount
        || aggregateEntryBytes !== transaction.aggregateEntryBytes
        || transaction.entries.some((entry) => !entry.closed)) return false;
      transaction.finished = true;
      return true;
    },
    commit: async ({ transaction }) => {
      events.push('commit');
      if (failAt === 'commit') throw new Error('injected commit fault');
      if (!transaction.finished) return false;
      for (const entry of transaction.entries) {
        const byteLength = entry.chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
        const bytes = new Uint8Array(byteLength);
        let offset = 0;
        for (const chunk of entry.chunks) {
          bytes.set(chunk, offset);
          offset += chunk.byteLength;
        }
        published.set(entry.logicalName, bytes);
      }
      return true;
    },
    rollback: async ({ transaction }) => {
      events.push('rollback');
      rolledBack = true;
      for (const entry of transaction.entries) {
        for (const chunk of entry.chunks) chunk.fill(0);
      }
      published.clear();
      return !rollbackFails;
    },
  });
  return {
    events,
    get maximumWriteBytes() { return maximumWriteBytes; },
    operations,
    published,
    retainedWriteInputs,
    get rolledBack() { return rolledBack; },
  };
}

function stage12Input(spool, publication, overrides = {}) {
  return {
    authorizePublication: async () => true,
    digestProvider,
    expectedManifestBytes: fixture.manifestBytes,
    expectedRepresentationReference: fixture.representationReference,
    expectedSourceBindingSha3_512: SOURCE_BINDING,
    expectedSpoolPurpose: PURPOSE,
    operations: publication.operations,
    spool,
    ...overrides,
  };
}

test('Stage 12 reparses one large QVRP pass and commits all entries only after cleanup', async () => {
  const events = [];
  const spoolIo = spoolHarness({ events });
  const spool = await createSpool(spoolIo);
  events.length = 0;
  const publication = publicationHarness({ events });
  const result = await publishExploratoryV3ValidatedQvrpSpool(stage12Input(
    spool,
    publication,
    {
      authorizePublication: async (context) => {
        events.push('authorize');
        assert.equal(context.entryCount, 2);
        assert.equal(context.aggregateEntryBytes, V3_QVRP_LOCAL_MAXIMUM_BYTES);
        assert.deepEqual(context.representationReference, fixture.representationReference);
        assert.equal(publication.published.size, 0);
        return true;
      },
    },
  ));
  assert.equal(result.committed, true);
  assert.equal(result.cleanupCompletedBeforeCommit, true);
  assert.equal(result.entryCount, 2);
  assert.deepEqual(publication.published.get('a.empty'), fixture.entries[0]);
  assert.deepEqual(publication.published.get('nested/z.bin'), fixture.entries[1]);
  assert.equal(spoolIo.decryptions, spool.recordCount);
  assert.ok(publication.maximumWriteBytes <= V3_TRANSACTIONAL_SPOOL_RECORD_BYTES);
  assert.ok(publication.retainedWriteInputs.every(
    (bytes) => bytes.every((byte) => byte === 0),
  ));
  assert.ok(spoolIo.keyInputs.every((bytes) => bytes.every((byte) => byte === 0)));
  assert.ok(spoolIo.plaintextInputs.every((bytes) => bytes.every((byte) => byte === 0)));
  assert.ok(events.indexOf('authorize') < events.indexOf('begin'));
  assert.ok(events.indexOf('begin') < events.indexOf('decrypt'));
  assert.ok(events.indexOf('entry-finish:0') < events.indexOf('entry-begin:1'));
  assert.ok(events.indexOf('finish') < events.indexOf('remove'));
  assert.ok(events.indexOf('remove') < events.indexOf('commit'));
  assert.equal(spoolIo.stores[0].removed, true);
});

test('authorization denial performs no decrypt, starts no output, and destroys the spool', async () => {
  const spoolIo = spoolHarness();
  const spool = await createSpool(spoolIo);
  const publication = publicationHarness();
  await assert.rejects(publishExploratoryV3ValidatedQvrpSpool(stage12Input(
    spool,
    publication,
    { authorizePublication: async () => false },
  )), m2Error(V3_M2_ERROR_CODES.POLICY_INELIGIBLE));
  assert.equal(spoolIo.decryptions, 0);
  assert.deepEqual(publication.events, []);
  assert.equal(spoolIo.stores[0].removed, true);
});

test('wrong manifest identity and oversized manifest fail before authorization or decrypt', async () => {
  for (const overrides of [
    {
      expectedRepresentationReference: {
        ...fixture.representationReference,
        digestValue: '00'.repeat(64),
      },
      code: V3_M2_ERROR_CODES.FIXITY_FAILED,
    },
    {
      expectedManifestBytes: new Uint8Array(1_048_553),
      code: V3_M2_ERROR_CODES.RESOURCE_LIMIT,
    },
  ]) {
    const spoolIo = spoolHarness();
    const spool = await createSpool(spoolIo);
    const publication = publicationHarness();
    let authorizationCalls = 0;
    await assert.rejects(publishExploratoryV3ValidatedQvrpSpool(stage12Input(
      spool,
      publication,
      {
        authorizePublication: async () => { authorizationCalls += 1; return true; },
        ...overrides,
      },
    )), m2Error(overrides.code));
    assert.equal(authorizationCalls, 0);
    assert.equal(spoolIo.decryptions, 0);
    assert.deepEqual(publication.events, []);
    assert.equal(spoolIo.stores[0].removed, true);
  }
});

test('entry tamper and exact-control substitution have distinct fixed failure order', async () => {
  for (const vector of [
    {
      code: V3_M2_ERROR_CODES.FIXITY_FAILED,
      mutate: (bytes) => { bytes[bytes.byteLength - 1] ^= 1; },
      name: 'entry tamper',
    },
    {
      code: V3_M2_ERROR_CODES.STAGING_FAILED,
      mutate: (bytes) => { bytes[0] ^= 1; },
      name: 'control substitution',
    },
  ]) {
    const changed = Uint8Array.from(fixture.bytes);
    vector.mutate(changed);
    const events = [];
    const spoolIo = spoolHarness({ events });
    const spool = await createSpool(spoolIo, changed);
    events.length = 0;
    const publication = publicationHarness({ events });
    await assert.rejects(
      publishExploratoryV3ValidatedQvrpSpool(stage12Input(spool, publication)),
      m2Error(vector.code),
      vector.name,
    );
    assert.equal(publication.rolledBack, true);
    assert.equal(publication.published.size, 0);
    assert.equal(spoolIo.stores[0].removed, true);
    assert.ok(events.indexOf('begin') < events.indexOf('decrypt'), vector.name);
    assert.ok(events.indexOf('rollback') < events.indexOf('remove'), vector.name);
    assert.equal(events.includes('finish'), false, vector.name);
    assert.equal(events.includes('commit'), false, vector.name);
    if (vector.code === V3_M2_ERROR_CODES.FIXITY_FAILED) {
      assert.equal(spoolIo.decryptions, spool.recordCount, vector.name);
      assert.ok(events.indexOf('entry-finish:1') < events.indexOf('rollback'), vector.name);
    } else {
      assert.equal(spoolIo.decryptions, 1, vector.name);
      assert.equal(events.some((event) => event.startsWith('entry-begin:')), false,
        vector.name);
    }
    changed.fill(0);
  }
});

test('purpose and source-binding mismatches perform no scan, authorization, or staging', async () => {
  for (const vector of [
    {
      createPurpose: PURPOSE,
      code: V3_M2_ERROR_CODES.STAGING_FAILED,
      overrides: { expectedSourceBindingSha3_512: new Uint8Array(64).fill(0x8c) },
      consumesSpool: true,
      name: 'source binding',
    },
    {
      createPurpose: 'reconstructed-qvpl-before-payload-authentication',
      code: V3_M2_ERROR_CODES.STAGING_FAILED,
      overrides: {},
      consumesSpool: true,
      name: 'stored purpose',
    },
    {
      createPurpose: PURPOSE,
      code: V3_M2_ERROR_CODES.FORMAT_INVALID,
      overrides: { expectedSpoolPurpose: 'reconstructed-qvpl-before-payload-authentication' },
      consumesSpool: false,
      name: 'requested purpose',
    },
  ]) {
    const spoolIo = spoolHarness();
    const spool = await createSpool(spoolIo, fixture.bytes, vector.createPurpose);
    const publication = publicationHarness();
    let authorizationCalls = 0;
    await assert.rejects(publishExploratoryV3ValidatedQvrpSpool(stage12Input(
      spool,
      publication,
      {
        authorizePublication: async () => { authorizationCalls += 1; return true; },
        ...vector.overrides,
      },
    )), m2Error(vector.code), vector.name);
    assert.equal(spoolIo.reads, 0, vector.name);
    assert.equal(spoolIo.decryptions, 0, vector.name);
    assert.equal(authorizationCalls, 0, vector.name);
    assert.deepEqual(publication.events, [], vector.name);
    assert.equal(spoolIo.stores[0].removed, vector.consumesSpool, vector.name);
    if (!vector.consumesSpool) {
      assert.equal((await rollbackExploratoryV3EncryptedTransactionalSpool({ spool })).rolledBack,
        true);
    }
  }
});

test('ciphertext-store EOF extension fails before authorization or plaintext work', async () => {
  const events = [];
  const spoolIo = spoolHarness({ events });
  const spool = await createSpool(spoolIo);
  const original = spoolIo.stores[0].data;
  const extended = new Uint8Array(original.byteLength + 1);
  extended.set(original);
  extended[extended.byteLength - 1] = 0xa7;
  original.fill(0);
  spoolIo.stores[0].data = extended;
  events.length = 0;
  const publication = publicationHarness({ events });
  let authorizationCalls = 0;
  await assert.rejects(publishExploratoryV3ValidatedQvrpSpool(stage12Input(
    spool,
    publication,
    { authorizePublication: async () => { authorizationCalls += 1; return true; } },
  )), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.ok(spoolIo.reads > 0);
  assert.equal(spoolIo.decryptions, 0);
  assert.equal(authorizationCalls, 0);
  assert.equal(publication.events.includes('begin'), false);
  assert.equal(publication.events.includes('rollback'), false);
  assert.deepEqual(events, ['remove']);
  assert.equal(spoolIo.stores[0].removed, true);
});

test('Stage-12 begin false and throw fail before decrypt without invalid rollback', async () => {
  for (const failAt of ['begin-false', 'begin']) {
    const events = [];
    const spoolIo = spoolHarness({ events });
    const spool = await createSpool(spoolIo);
    events.length = 0;
    const publication = publicationHarness({ events, failAt });
    await assert.rejects(
      publishExploratoryV3ValidatedQvrpSpool(stage12Input(spool, publication)),
      m2Error(V3_M2_ERROR_CODES.STAGING_FAILED),
      failAt,
    );
    assert.equal(spoolIo.decryptions, 0, failAt);
    assert.equal(publication.rolledBack, false, failAt);
    assert.deepEqual(events, ['begin', 'remove'], failAt);
    assert.equal(publication.published.size, 0, failAt);
    assert.equal(spoolIo.stores[0].removed, true, failAt);
  }
});

test('decrypt-provider and entry-writer input mutation fail closed at their boundary', async () => {
  for (const vector of [
    {
      name: 'decrypt provider',
      publicationFailAt: undefined,
      spoolOptions: { decryptMutation: ({ aad }) => { aad[0] ^= 1; } },
    },
    {
      name: 'entry writer',
      publicationFailAt: 'write-mutation',
      spoolOptions: {},
    },
  ]) {
    const events = [];
    const spoolIo = spoolHarness({ events, ...vector.spoolOptions });
    const spool = await createSpool(spoolIo);
    events.length = 0;
    const publication = publicationHarness({ events, failAt: vector.publicationFailAt });
    await assert.rejects(
      publishExploratoryV3ValidatedQvrpSpool(stage12Input(spool, publication)),
      m2Error(V3_M2_ERROR_CODES.STAGING_FAILED),
      vector.name,
    );
    assert.equal(spoolIo.decryptions, 1, vector.name);
    assert.equal(publication.rolledBack, true, vector.name);
    assert.equal(publication.events.includes('commit'), false, vector.name);
    assert.equal(publication.published.size, 0, vector.name);
    assert.equal(spoolIo.stores[0].removed, true, vector.name);
    assert.ok(spoolIo.keyInputs.every((bytes) => bytes.every((byte) => byte === 0)),
      vector.name);
    assert.ok(spoolIo.plaintextInputs.every((bytes) => bytes.every((byte) => byte === 0)),
      vector.name);
    assert.ok(publication.retainedWriteInputs.every(
      (bytes) => bytes.every((byte) => byte === 0),
    ), vector.name);
    if (vector.name === 'decrypt provider') {
      assert.equal(events.some((event) => event.startsWith('entry-begin:')), false);
    } else {
      assert.equal(events.includes('entry-write:nested/z.bin'), true);
    }
  }
});

test('cancellation during entry staging rolls back, closes the capability, and never commits', async () => {
  const controller = new AbortController();
  const spoolIo = spoolHarness();
  const spool = await createSpool(spoolIo);
  let writes = 0;
  const publication = publicationHarness({
    abortOnWrite: () => {
      writes += 1;
      if (writes === 1) controller.abort();
    },
  });
  await assert.rejects(publishExploratoryV3ValidatedQvrpSpool(stage12Input(
    spool,
    publication,
    { signal: controller.signal },
  )), m2Error(V3_M2_ERROR_CODES.CANCELLED));
  assert.equal(spoolIo.decryptions, 1);
  assert.equal(publication.rolledBack, true);
  assert.equal(publication.events.includes('commit'), false);
  assert.equal(publication.published.size, 0);
  assert.equal(spoolIo.stores[0].removed, true);
});

test('cancellation after Stage-12 transaction acquisition still rolls back ownership', async () => {
  for (const point of ['begin', 'begin-entry']) {
    const controller = new AbortController();
    const spoolIo = spoolHarness();
    const spool = await createSpool(spoolIo);
    const publication = publicationHarness({
      ...(point === 'begin' ? { abortOnBegin: () => controller.abort() } : {}),
      ...(point === 'begin-entry'
        ? { abortOnBeginEntry: ({ index }) => { if (index === 0) controller.abort(); } }
        : {}),
    });
    await assert.rejects(publishExploratoryV3ValidatedQvrpSpool(stage12Input(
      spool,
      publication,
      { signal: controller.signal },
    )), m2Error(V3_M2_ERROR_CODES.CANCELLED));
    assert.equal(publication.rolledBack, true, point);
    assert.equal(publication.events.includes('commit'), false, point);
    assert.equal(publication.published.size, 0, point);
    assert.equal(spoolIo.stores[0].removed, true, point);
  }
});

test('output, source-cleanup, commit, and rollback faults fail closed', async () => {
  for (const vector of [
    { failAt: 'begin-entry:1' },
    { failAt: 'write' },
    { failAt: 'finish-entry:1' },
    { failAt: 'finish' },
    { cleanupFailure: true },
    { failAt: 'commit' },
    { failAt: 'rollback', primary: 'write' },
  ]) {
    const spoolIo = spoolHarness({ cleanupFailure: vector.cleanupFailure });
    const spool = await createSpool(spoolIo);
    const publication = publicationHarness({
      failAt: vector.primary ?? vector.failAt,
      rollbackFails: vector.failAt === 'rollback',
    });
    await assert.rejects(
      publishExploratoryV3ValidatedQvrpSpool(stage12Input(spool, publication)),
      m2Error(V3_M2_ERROR_CODES.STAGING_FAILED),
      JSON.stringify(vector),
    );
    assert.equal(publication.events.includes('commit'), vector.failAt === 'commit');
    assert.equal(publication.published.size, 0);
  }
});

test('the Stage-12 spool path rejects bounded-memory QVRP and retains no generic release seam', async () => {
  const smallBytes = fixture.bytes.slice(0, 64);
  const spoolIo = spoolHarness();
  const spool = await createSpool(spoolIo, smallBytes);
  const publication = publicationHarness();
  await assert.rejects(
    publishExploratoryV3ValidatedQvrpSpool(stage12Input(spool, publication)),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
  assert.equal(spoolIo.decryptions, 0);
  assert.deepEqual(publication.events, []);
  assert.equal((await rollbackExploratoryV3EncryptedTransactionalSpool({ spool })).rolledBack,
    true);
});
