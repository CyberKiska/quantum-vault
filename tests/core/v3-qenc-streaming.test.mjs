import assert from 'node:assert/strict';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  webcrypto,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { concatBytes, fromHex, toHex } from '../../src/core/crypto/bytes.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrameStreaming,
} from '../../src/core/crypto/v3/digest-profile.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../../src/core/crypto/v3/m2/common.js';
import {
  createExploratoryV3MemoryByteSource,
  defineExploratoryV3ImmutableByteSource,
} from '../../src/core/crypto/v3/m2/byte-source.js';
import { readExploratoryV3RepresentationManifest } from '../../src/core/crypto/v3/m2/qvrp.js';
import {
  defineExploratoryV3TransactionalSpoolOperations,
} from '../../src/core/crypto/v3/m2/transactional-spool.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from '../../src/core/crypto/v3/providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  V3_QENC_CONTEXTS,
  encodeExploratoryV3QencContext,
} from '../../src/core/crypto/v3/qenc/contexts.js';
import {
  V3_PAYLOAD_WIRE_MAXIMUM_BYTES,
  V3_QENC_ERROR_CODES,
  V3QencError,
  readExploratoryV3PayloadFrameSource,
} from '../../src/core/crypto/v3/qenc/framing.js';
import {
  V3_PAYLOAD_ERROR_CODES,
  V3_PAYLOAD_RECORD_MAXIMUM_BYTES,
  V3PayloadError,
  defineExploratoryV3PayloadOperations,
  withExploratoryV3TwoPassAuthenticatedPayloadSpool,
} from '../../src/core/crypto/v3/qenc/payload.js';

const text = new TextEncoder();
const LARGE_ENTRY_BYTES = 8 * 1024 * 1024;
let digestProvider;
let kat;
let katPayloadBytes;
let largeFixture;
let payloadOperations;

function integer(width, value) {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 2) view.setUint16(0, Number(value), false);
  else if (width === 4) view.setUint32(0, Number(value), false);
  else view.setBigUint64(0, BigInt(value), false);
  return bytes;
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

function kmac({ customization, input, key, outputBytes }) {
  return Uint8Array.from(kmac256(key, input, {
    dkLen: outputBytes,
    personalization: text.encode(customization),
  }));
}

async function entryReference(bytes) {
  async function* chunks() {
    for (let offset = 0; offset < bytes.byteLength; offset += 1024 * 1024) {
      yield bytes.subarray(offset, Math.min(bytes.byteLength, offset + (1024 * 1024)));
    }
  }
  const digest = await digestExploratoryV3HashFrameStreaming({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
      Object.freeze({
        byteLength: BigInt(bytes.byteLength),
        chunks: chunks(),
        id: 3,
        type: 'OCTETS',
      }),
    ]),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

async function buildLargeQvrp() {
  const entry = new Uint8Array(LARGE_ENTRY_BYTES).fill(0x5a);
  const manifest = {
    entries: [{
      digest: await entryReference(entry),
      length: entry.byteLength,
      logicalName: 'large/archive.bin',
      mediaType: 'application/octet-stream',
    }],
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: 'a5'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
  const manifestBytes = canonicalizeJsonToBytes(manifest);
  const representation = readExploratoryV3RepresentationManifest({
    bytes: manifestBytes,
    digestProvider,
  });
  const qvrp = concatBytes([
    text.encode('QVRP'),
    integer(2, 1),
    integer(2, 0),
    integer(4, manifestBytes.byteLength),
    integer(4, 1),
    integer(8, entry.byteLength),
    manifestBytes,
    integer(8, entry.byteLength),
    entry,
  ]);
  entry.fill(0);
  return { qvrp, representationReference: representation.reference };
}

function deriveFixturePayloadKeys(dek, header) {
  const context = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadKey, [
    header.cryptoSuiteId,
    header.payloadSuiteId,
    fromHex(header.archiveId),
    fromHex(header.payloadDomain),
    header,
  ]);
  const encryptionKey = kmac({
    customization: 'QV-v3 payload encryption key',
    input: context,
    key: dek,
    outputBytes: 32,
  });
  const ivKey = kmac({
    customization: 'QV-v3 payload IV key',
    input: context,
    key: dek,
    outputBytes: 32,
  });
  const noncePrefix = kmac({
    customization: 'QV-v3 payload nonce prefix',
    input: fromHex(header.payloadDomain),
    key: ivKey,
    outputBytes: 8,
  });
  return { encryptionKey, ivKey, noncePrefix };
}

function recordNonce(prefix, index) {
  const nonce = new Uint8Array(12);
  nonce.set(prefix);
  new DataView(nonce.buffer).setUint32(8, index, false);
  return nonce;
}

function buildLargeQvpl(qvrp, representationReference) {
  const chunkCount = Math.ceil(qvrp.byteLength / V3_PAYLOAD_RECORD_MAXIMUM_BYTES);
  const header = {
    archiveId: '11'.repeat(32),
    chunkCount,
    chunkPlaintextMaximumBytes: V3_PAYLOAD_RECORD_MAXIMUM_BYTES,
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    payloadDomain: '44'.repeat(32),
    payloadHeaderProfileId: 'QV-PAYLOAD-HEADER-v1',
    payloadSuiteId: 'QV-PAYLOAD-AES-256-GCM-CHUNKED-v1',
    plaintextLength: qvrp.byteLength,
    representationRootRef: representationReference,
    schema: 'quantum-vault-immutable-payload-header/v3',
    version: 3,
  };
  const dek = new Uint8Array(32).fill(0xd3);
  const keys = deriveFixturePayloadKeys(dek, header);
  const headerBytes = canonicalizeJsonToBytes(header);
  const records = [];
  for (let index = 0; index < chunkCount; index += 1) {
    const start = index * V3_PAYLOAD_RECORD_MAXIMUM_BYTES;
    const end = Math.min(qvrp.byteLength, start + V3_PAYLOAD_RECORD_MAXIMUM_BYTES);
    const plaintext = qvrp.subarray(start, end);
    const aad = encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadChunkAad, [
      header,
      index,
      plaintext.byteLength,
      plaintext.byteLength,
      chunkCount,
    ]);
    const encrypted = aesEncrypt({
      aad,
      key: keys.encryptionKey,
      nonce: recordNonce(keys.noncePrefix, index),
      plaintext,
    });
    records.push(concatBytes([
      integer(4, index),
      integer(4, encrypted.ciphertext.byteLength),
      encrypted.ciphertext,
      encrypted.tag,
    ]));
  }
  const qvpl = concatBytes([
    text.encode('QVPL'),
    integer(2, 1),
    integer(2, 0),
    integer(4, headerBytes.byteLength),
    integer(4, chunkCount),
    integer(8, qvrp.byteLength),
    headerBytes,
    ...records,
  ]);
  keys.encryptionKey.fill(0);
  keys.ivKey.fill(0);
  keys.noncePrefix.fill(0);
  return { dek, headerBytes, qvpl, recordCount: chunkCount };
}

function spoolHarness({ failEncryptAt } = {}) {
  const counters = { create: 0, encrypt: 0, random: 0, remove: 0 };
  const retained = [];
  const stores = [];
  const operations = defineExploratoryV3TransactionalSpoolOperations({
    createStore: async () => {
      counters.create += 1;
      const store = { chunks: [], data: undefined, removed: false };
      stores.push(store);
      return store;
    },
    decryptRecord: async (input) => aesDecrypt(input),
    encryptRecord: async (input) => {
      counters.encrypt += 1;
      retained.push(input.key, input.plaintext);
      if (counters.encrypt === failEncryptAt) throw new Error('injected spool failure');
      return aesEncrypt(input);
    },
    finishStore: async ({ expectedByteLength, store }) => {
      store.data = concatBytes(store.chunks);
      return BigInt(store.data.byteLength) === expectedByteLength;
    },
    quarantineStore: async ({ store }) => {
      store.removed = true;
      store.data?.fill(0);
      for (const chunk of store.chunks) chunk.fill(0);
      return true;
    },
    randomBytes: async ({ bytes }) => {
      counters.random += 1;
      const output = Uint8Array.from({ length: bytes }, (_, index) => index + 1);
      retained.push(output);
      return output;
    },
    readStore: async ({ length, offset, store }) => {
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
  return { counters, operations, retained, stores };
}

function qencError(code) {
  return (error) => error instanceof V3QencError && error.code === code;
}

function payloadError(code) {
  return (error) => error instanceof V3PayloadError && error.code === code;
}

function m2Error(code) {
  return (error) => error instanceof V3M2Error && error.code === code;
}

async function parseLarge(bytes = largeFixture.qvpl) {
  return readExploratoryV3PayloadFrameSource({
    digestProvider,
    source: createExploratoryV3MemoryByteSource(bytes),
  });
}

function assertSpoolCleaned(harness) {
  assert.equal(harness.counters.remove, 1);
  assert.ok(harness.stores.every((store) => store.removed));
  assert.ok(harness.stores.every(
    (store) => store.data === undefined || store.data.every((byte) => byte === 0),
  ));
  assert.ok(harness.stores.every(
    (store) => store.chunks.every((chunk) => chunk.every((byte) => byte === 0)),
  ));
  assert.ok(harness.retained.every((bytes) => bytes.every((byte) => byte === 0)));
}

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  kat = JSON.parse(await readFile(
    'docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8',
  ));
  katPayloadBytes = Uint8Array.from(Buffer.from(kat.expected.payloadFrameHex, 'hex'));
  payloadOperations = defineExploratoryV3PayloadOperations({
    decryptRecord: async (input) => aesDecrypt(input),
    encryptRecord: async (input) => aesEncrypt(input),
    kmac256: kmac,
  });
  const qvrp = await buildLargeQvrp();
  largeFixture = { ...qvrp, ...buildLargeQvpl(qvrp.qvrp, qvrp.representationReference) };
});

test('single-pass immutable QVPL parsing reproduces exact QVHF and raw SHA3-512 identities', async () => {
  const ranges = [];
  let maximumRead = 0;
  const parsed = await readExploratoryV3PayloadFrameSource({
    digestProvider,
    source: defineExploratoryV3ImmutableByteSource({
      byteLength: katPayloadBytes.byteLength,
      read: ({ length, offset }) => {
        const start = Number(offset);
        ranges.push([start, start + length]);
        maximumRead = Math.max(maximumRead, length);
        return katPayloadBytes.slice(start, start + length);
      },
    }),
  });
  assert.deepEqual(ranges, [...ranges].sort((left, right) => left[0] - right[0]));
  assert.equal(ranges[0][0], 0);
  assert.equal(ranges.at(-1)[1], katPayloadBytes.byteLength);
  for (let index = 1; index < ranges.length; index += 1) {
    assert.equal(ranges[index - 1][1], ranges[index][0]);
  }
  assert.ok(maximumRead <= 1_048_576);
  assert.equal(parsed.reference.digestValue, kat.expected.payloadId);
  assert.equal(toHex(parsed.sourceSha3_512), createHash('sha3-512')
    .update(katPayloadBytes).digest('hex'));
  assert.equal(parsed.header.plaintextLength, 42);
  assert.equal(parsed.records.length, 1);
  assert.equal(parsed.records[0].ciphertextLength, 42);
  assert.equal(parsed.source.byteLength, BigInt(katPayloadBytes.byteLength));
  assert.equal(parsed.status, 'exploratory-disabled');
  assert.equal(parsed.releaseEligible, false);
});

test('QVPL source parsing rejects raw or QVHF digest-provider input mutation', async () => {
  for (const mutatedStream of [1, 2]) {
    let streamCount = 0;
    const mutatingDigestProvider = Object.freeze({
      ...digestProvider,
      createStream: (options) => {
        streamCount += 1;
        const mutate = streamCount === mutatedStream;
        const delegate = digestProvider.createStream(options);
        let wrapper;
        wrapper = Object.freeze({
          finalize: () => delegate.finalize(),
          update: (bytes) => {
            delegate.update(bytes);
            if (mutate && bytes.byteLength > 0) bytes[0] ^= 1;
            return wrapper;
          },
        });
        return wrapper;
      },
    });
    await assert.rejects(readExploratoryV3PayloadFrameSource({
      digestProvider: mutatingDigestProvider,
      source: createExploratoryV3MemoryByteSource(katPayloadBytes),
    }), qencError(V3_QENC_ERROR_CODES.FORMAT_INVALID));
  }
});

test('QVPL source parsing distinguishes storage failure from malformed wire bytes', async () => {
  let reads = 0;
  await assert.rejects(readExploratoryV3PayloadFrameSource({
    digestProvider,
    source: defineExploratoryV3ImmutableByteSource({
      byteLength: BigInt(katPayloadBytes.byteLength),
      read: ({ length, offset }) => {
        reads += 1;
        if (offset > 0n) throw new Error('injected source failure');
        return katPayloadBytes.slice(0, length);
      },
    }),
  }), qencError(V3_QENC_ERROR_CODES.SOURCE_FAILED));
  assert.equal(reads, 2);
});

test('QVPL source parser bounds exact maximum geometry and rejects cap plus one before reads', async () => {
  let reads = 0;
  const over = defineExploratoryV3ImmutableByteSource({
    byteLength: V3_PAYLOAD_WIRE_MAXIMUM_BYTES + 1n,
    read: () => { reads += 1; return new Uint8Array(1); },
  });
  await assert.rejects(readExploratoryV3PayloadFrameSource({
    digestProvider,
    source: over,
  }), qencError(V3_QENC_ERROR_CODES.RESOURCE_LIMIT));
  assert.equal(reads, 0);

  const plaintextLength = 16n * 1024n * 1024n * 1024n;
  const recordCount = 16_384;
  const header = {
    archiveId: '11'.repeat(32),
    chunkCount: recordCount,
    chunkPlaintextMaximumBytes: 1_048_576,
    cryptoSuiteId: 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1',
    payloadDomain: '44'.repeat(32),
    payloadHeaderProfileId: 'QV-PAYLOAD-HEADER-v1',
    payloadSuiteId: 'QV-PAYLOAD-AES-256-GCM-CHUNKED-v1',
    plaintextLength: Number(plaintextLength),
    representationRootRef: largeFixture.representationReference,
    schema: 'quantum-vault-immutable-payload-header/v3',
    version: 3,
  };
  const headerBytes = canonicalizeJsonToBytes(header);
  const prefix = concatBytes([
    text.encode('QVPL'), integer(2, 1), integer(2, 0),
    integer(4, headerBytes.byteLength), integer(4, recordCount),
    integer(8, plaintextLength),
  ]);
  const headerEnd = BigInt(prefix.byteLength + headerBytes.byteLength);
  const stride = BigInt(8 + 1_048_576 + 16);
  const total = headerEnd + (BigInt(recordCount) * stride);
  const controller = new AbortController();
  let bodyReads = 0;
  let maximumRead = 0;
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength: total,
    read: ({ length, offset }) => {
      maximumRead = Math.max(maximumRead, length);
      if (offset === 0n) return Uint8Array.from(prefix);
      if (offset === BigInt(prefix.byteLength)) return Uint8Array.from(headerBytes);
      const relative = offset - headerEnd;
      if (relative >= 0n && relative % stride === 0n && length === 8) {
        const index = Number(relative / stride);
        return concatBytes([integer(4, index), integer(4, 1_048_576)]);
      }
      bodyReads += 1;
      controller.abort();
      return new Uint8Array(length);
    },
  });
  await assert.rejects(readExploratoryV3PayloadFrameSource({
    digestProvider,
    signal: controller.signal,
    source,
  }), qencError(V3_QENC_ERROR_CODES.CANCELLED));
  assert.equal(total <= V3_PAYLOAD_WIRE_MAXIMUM_BYTES, true);
  assert.equal(bodyReads, 1);
  assert.ok(maximumRead <= 1_048_576);
});

test('two-pass payload authentication validates QVRP into a rollback-only encrypted spool', async () => {
  const parsedPayload = await parseLarge();
  const expectedSourceBinding = parsedPayload.sourceSha3_512;
  const harness = spoolHarness();
  const workValues = {};
  let consumeStarted = false;
  let workWrites = 0;
  const work = new Proxy(workValues, {
    set(target, property, value) {
      assert.equal(consumeStarted, false, 'test-only diagnostics must precede release');
      workWrites += 1;
      target[property] = value;
      return true;
    },
  });
  let consumeCalls = 0;
  let retainedContext;
  const result = await withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: (spool, context) => {
      consumeStarted = true;
      consumeCalls += 1;
      retainedContext = context;
      assert.equal(spool.releaseEligible, false);
      assert.equal(context.payloadAuthenticated, true);
      assert.equal(context.qvrpValidated, true);
      assert.equal(context.sourceIdentityRevalidated, true);
      assert.equal(context.representationReference.digestValue,
        largeFixture.representationReference.digestValue);
      const firstBinding = context.validatedQvrpSpoolSourceBindingSha3_512;
      assert.deepEqual(firstBinding, expectedSourceBinding);
      firstBinding.fill(0);
      assert.deepEqual(context.validatedQvrpSpoolSourceBindingSha3_512,
        expectedSourceBinding);
      assert.equal(workValues.passOnePayloadDecryptions, largeFixture.recordCount);
      assert.equal(workValues.passTwoPayloadDecryptions, largeFixture.recordCount);
      assert.equal(workValues.qvrpSpoolCreated, 1);
      assert.equal(workValues.qvrpValidationCompleted, 1);
      return 'validated-and-staged';
    },
    dek: largeFixture.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: payloadOperations,
    parsedPayload,
    testOnlyWorkCounter: work,
    transactionalSpoolOperations: harness.operations,
  });
  assert.equal(result, 'validated-and-staged');
  assert.equal(consumeCalls, 1);
  assert.equal(work.passOnePayloadDecryptions, largeFixture.recordCount);
  assert.equal(work.passTwoPayloadDecryptions, largeFixture.recordCount);
  assert.equal(work.qvrpValidationCompleted, 1);
  assert.equal(workWrites, 4);
  assert.equal(harness.counters.encrypt, largeFixture.recordCount);
  assertSpoolCleaned(harness);
  assert.ok(retainedContext.validatedQvrpSpoolSourceBindingSha3_512.every(
    (byte) => byte === 0,
  ));
  expectedSourceBinding.fill(0);
});

test('payload provider input mutation fails in pass one before spool or plaintext capability', async () => {
  const parsedPayload = await parseLarge();
  const harness = spoolHarness();
  const work = {};
  const retained = [];
  const mutating = defineExploratoryV3PayloadOperations({
    decryptRecord: async (input) => {
      const output = await payloadOperations.decryptRecord(input);
      retained.push(input.ciphertext);
      input.ciphertext[0] ^= 1;
      return output;
    },
    encryptRecord: payloadOperations.encryptRecord,
    kmac256: payloadOperations.kmac256,
  });
  let consumeCalls = 0;
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => { consumeCalls += 1; },
    dek: largeFixture.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: mutating,
    parsedPayload,
    testOnlyWorkCounter: work,
    transactionalSpoolOperations: harness.operations,
  }), payloadError(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED));
  assert.equal(consumeCalls, 0);
  assert.equal(work.passOnePayloadDecryptions, 1);
  assert.equal(work.passTwoPayloadDecryptions, 0);
  assert.equal(harness.counters.random, 0);
  assert.ok(retained.every((bytes) => bytes.every((byte) => byte === 0)));

  const kmacHarness = spoolHarness();
  const retainedKmac = [];
  const mutatingKmac = defineExploratoryV3PayloadOperations({
    decryptRecord: payloadOperations.decryptRecord,
    encryptRecord: payloadOperations.encryptRecord,
    kmac256: (input) => {
      const output = payloadOperations.kmac256(input);
      retainedKmac.push(input.key);
      input.key[0] ^= 1;
      return output;
    },
  });
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => assert.fail('mutated KMAC input cannot reach a spool capability'),
    dek: largeFixture.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: mutatingKmac,
    parsedPayload,
    transactionalSpoolOperations: kmacHarness.operations,
  }), payloadError(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED));
  assert.equal(kmacHarness.counters.random, 0);
  assert.ok(retainedKmac.every((bytes) => bytes.every((byte) => byte === 0)));

  const digestHarness = spoolHarness();
  const mutatingDigestProvider = Object.freeze({
    ...digestProvider,
    createStream: (options) => {
      const delegate = digestProvider.createStream(options);
      let wrapper;
      wrapper = Object.freeze({
        finalize: () => delegate.finalize(),
        update: (bytes) => {
          delegate.update(bytes);
          if (bytes.byteLength > 0) bytes[0] ^= 1;
          return wrapper;
        },
      });
      return wrapper;
    },
  });
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => assert.fail('mutated digest input cannot reach a spool capability'),
    dek: largeFixture.dek,
    digestProvider: mutatingDigestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: payloadOperations,
    parsedPayload,
    transactionalSpoolOperations: digestHarness.operations,
  }), payloadError(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED));
  assert.equal(digestHarness.counters.random, 0);
});

test('late QVPL tag tamper completes prior records but creates no QVRP spool', async () => {
  const tampered = Uint8Array.from(largeFixture.qvpl);
  tampered[tampered.byteLength - 1] ^= 1;
  const parsedPayload = await parseLarge(tampered);
  const harness = spoolHarness();
  const work = {};
  let consumeCalls = 0;
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => { consumeCalls += 1; },
    dek: largeFixture.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: payloadOperations,
    parsedPayload,
    testOnlyWorkCounter: work,
    transactionalSpoolOperations: harness.operations,
  }), payloadError(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED));
  assert.equal(consumeCalls, 0);
  assert.equal(work.passOnePayloadDecryptions, largeFixture.recordCount);
  assert.equal(work.passTwoPayloadDecryptions, 0);
  assert.equal(harness.counters.random, 0);
  tampered.fill(0);
});

test('early QVRP spool failure is latent until all pass-two authentication and validation work', async () => {
  const parsedPayload = await parseLarge();
  const harness = spoolHarness({ failEncryptAt: 1 });
  const work = {};
  let consumeCalls = 0;
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => { consumeCalls += 1; },
    dek: largeFixture.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: payloadOperations,
    parsedPayload,
    testOnlyWorkCounter: work,
    transactionalSpoolOperations: harness.operations,
  }), m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
  assert.equal(consumeCalls, 0);
  assert.equal(harness.counters.encrypt, 1);
  assert.equal(work.passOnePayloadDecryptions, largeFixture.recordCount);
  assert.equal(work.passTwoPayloadDecryptions, largeFixture.recordCount);
  assert.equal(work.qvrpValidationCompleted, 1);
  assertSpoolCleaned(harness);
});

test('QVRP fixity failure is deferred until complete pass-two authentication and spool rollback', async () => {
  const tamperedQvrp = Uint8Array.from(largeFixture.qvrp);
  tamperedQvrp[tamperedQvrp.byteLength - 1] ^= 1;
  const tampered = buildLargeQvpl(tamperedQvrp, largeFixture.representationReference);
  const parsedPayload = await parseLarge(tampered.qvpl);
  const harness = spoolHarness();
  const work = {};
  let consumeCalls = 0;
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => { consumeCalls += 1; },
    dek: tampered.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: payloadOperations,
    parsedPayload,
    testOnlyWorkCounter: work,
    transactionalSpoolOperations: harness.operations,
  }), m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED));
  assert.equal(consumeCalls, 0);
  assert.equal(work.passOnePayloadDecryptions, tampered.recordCount);
  assert.equal(work.passTwoPayloadDecryptions, tampered.recordCount);
  assert.equal(harness.counters.encrypt, tampered.recordCount);
  assertSpoolCleaned(harness);
  tamperedQvrp.fill(0);
  tampered.qvpl.fill(0);
  tampered.dek.fill(0);
});

test('cancellation in pass two schedules no later decrypt and rolls back staged ciphertext', async () => {
  const parsedPayload = await parseLarge();
  const harness = spoolHarness();
  const work = {};
  const controller = new AbortController();
  let decryptions = 0;
  const cancelling = defineExploratoryV3PayloadOperations({
    decryptRecord: async (input) => {
      decryptions += 1;
      const output = await payloadOperations.decryptRecord(input);
      if (decryptions === largeFixture.recordCount + 1) controller.abort();
      return output;
    },
    encryptRecord: payloadOperations.encryptRecord,
    kmac256: payloadOperations.kmac256,
  });
  let consumeCalls = 0;
  await assert.rejects(withExploratoryV3TwoPassAuthenticatedPayloadSpool({
    consume: () => { consumeCalls += 1; },
    dek: largeFixture.dek,
    digestProvider,
    expectedPayloadRef: parsedPayload.reference,
    operations: cancelling,
    parsedPayload,
    signal: controller.signal,
    testOnlyWorkCounter: work,
    transactionalSpoolOperations: harness.operations,
  }), payloadError(V3_PAYLOAD_ERROR_CODES.CANCELLED));
  assert.equal(consumeCalls, 0);
  assert.equal(work.passOnePayloadDecryptions, largeFixture.recordCount);
  assert.equal(work.passTwoPayloadDecryptions, 1);
  assert.equal(harness.counters.encrypt, 0);
  assertSpoolCleaned(harness);
});
