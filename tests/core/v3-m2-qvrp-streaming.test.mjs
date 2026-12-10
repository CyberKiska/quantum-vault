import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { before, test } from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
} from '../../src/core/crypto/v3/digest-profile.js';
import {
  createExploratoryV3MemoryByteSource,
  defineExploratoryV3ImmutableByteSource,
  readExploratoryV3ByteSource,
} from '../../src/core/crypto/v3/m2/byte-source.js';
import { V3_M2_ERROR_CODES, V3M2Error } from '../../src/core/crypto/v3/m2/common.js';
import {
  V3_QVRP_HEADER_BYTES,
  V3_QVRP_WIRE_MAXIMUM_BYTES,
  createExploratoryV3QvrpValidationSink,
  readExploratoryV3QvrpSource,
  withExploratoryV3ValidatedQvrpEntrySources,
  withExploratoryV3SingleEntryQvrpSource,
  writeExploratoryV3Qvrp,
} from '../../src/core/crypto/v3/m2/qvrp.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

let digestProvider;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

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

function manifestFor(entries) {
  return {
    entries: entries.map((bytes, index) => ({
      digest: entryReference(bytes),
      length: bytes.byteLength,
      logicalName: `${index}.bin`,
      mediaType: null,
    })),
    profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt: 'a5'.repeat(32),
    schema: 'quantum-vault-private-representation-manifest/v3',
    version: 3,
  };
}

async function sourceBytes(source) {
  if (source.byteLength === 0n) return new Uint8Array();
  return readExploratoryV3ByteSource({
    length: Number(source.byteLength),
    offset: 0n,
    source,
  });
}

test('streaming creator matches the existing single-entry wire format and expires borrowed views', async () => {
  for (const bytes of [new Uint8Array(), Uint8Array.from({ length: 65_537 }, (_, i) => i & 255)]) {
    const manifest = manifestFor([bytes]);
    const buffered = writeExploratoryV3Qvrp({ entries: [bytes], manifest, digestProvider });
    let escaped, hash;
    try {
      await withExploratoryV3SingleEntryQvrpSource({ source: createExploratoryV3MemoryByteSource(bytes),
        privateMetadata: { logicalName: '0.bin', mediaType: null }, salt: manifest.salt, digestProvider }, async representation => {
        escaped = representation.source;
        hash = representation.expectedPlaintextSha3_512;
        assert.deepEqual(representation.representationRootRef, buffered.representationReference);
        const actual = await sourceBytes(escaped);
        assert.deepEqual(actual, buffered.bytes);
        assert.equal(Buffer.from(hash).toString('hex'), nodeCrypto.createHash('sha3-512').update(actual).digest('hex'));
        const prefixLength = actual.length - bytes.length;
        for (const [start, length] of [[0, 10], [prefixLength - 4, Math.min(8, bytes.length + 4)],
          ...(bytes.length ? [[prefixLength + 17, 32]] : [])]) {
          assert.deepEqual(await readExploratoryV3ByteSource({ source: escaped, offset: BigInt(start), length }),
            actual.slice(start, start + length));
        }
      });
      assert.ok(hash.every(b => b === 0));
      await assert.rejects(readExploratoryV3ByteSource({ source: escaped, offset: 0n, length: 1 }),
        m2Error(V3_M2_ERROR_CODES.STAGING_FAILED));
    } finally { buffered.dispose(); }
  }
  const unverified = defineExploratoryV3ImmutableByteSource({ byteLength: 1, read() { assert.fail(); } });
  await assert.rejects(withExploratoryV3SingleEntryQvrpSource({ source: unverified,
    privateMetadata: { logicalName: '0.bin', mediaType: null }, salt: 'a5'.repeat(32), digestProvider }, assert.fail),
  m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID));
});

test('streamed QVRP validation matches whole-buffer identities and exposes entries only afterward', async () => {
  const entries = [new Uint8Array(), new Uint8Array([0x00, 0x80, 0xff])];
  const written = writeExploratoryV3Qvrp({
    digestProvider,
    entries,
    manifest: manifestFor(entries),
  });
  const streamed = await readExploratoryV3QvrpSource({
    digestProvider,
    source: createExploratoryV3MemoryByteSource(written.bytes),
  });
  assert.deepEqual(streamed.representationReference, written.representationReference);
  assert.deepEqual(streamed.manifestBytes, written.manifestBytes);
  assert.deepEqual(streamed.metrics, written.metrics);

  let calls = 0;
  const recovered = await withExploratoryV3ValidatedQvrpEntrySources({
    consume: async (descriptors) => {
      calls += 1;
      return Promise.all(descriptors.map(({ source }) => sourceBytes(source)));
    },
    qvrp: streamed,
  });
  assert.equal(calls, 1);
  assert.deepEqual(recovered, entries);
});

test('incremental QVRP sink accepts arbitrary bounded partitions and returns metadata only at EOF', async () => {
  const entries = [new Uint8Array(), new Uint8Array([0x00, 0x80, 0xff])];
  const written = writeExploratoryV3Qvrp({
    digestProvider,
    entries,
    manifest: manifestFor(entries),
  });
  const bytes = written.bytes;
  const sink = createExploratoryV3QvrpValidationSink({
    digestProvider,
    totalByteLength: bytes.byteLength,
  });
  let offset = 0;
  for (const length of [1, 2, 7, 31, bytes.byteLength]) {
    if (offset === bytes.byteLength) break;
    const chunk = bytes.slice(offset, Math.min(bytes.byteLength, offset + length));
    assert.equal(await sink.write({ bytes: chunk, offset }), true);
    offset += chunk.byteLength;
  }
  if (offset < bytes.byteLength) {
    const chunk = bytes.slice(offset);
    assert.equal(await sink.write({ bytes: chunk, offset }), true);
    offset += chunk.byteLength;
  }
  assert.equal(offset, bytes.byteLength);
  const result = await sink.finish();
  assert.deepEqual(result.representationReference, written.representationReference);
  assert.deepEqual(result.manifestBytes, written.manifestBytes);
  assert.deepEqual(result.metrics, written.metrics);
  assert.equal(result.plaintextReleaseEnabled, false);
});

test('incremental QVRP sink latches wire failures until complete input consumption', async () => {
  const entries = [new Uint8Array([1, 2, 3]), new Uint8Array(2 * 1024 * 1024).fill(7)];
  const valid = writeExploratoryV3Qvrp({
    digestProvider,
    entries,
    manifest: manifestFor(entries),
  }).bytes;
  const malformed = Uint8Array.from(valid);
  malformed[0] ^= 1;
  const malformedSink = createExploratoryV3QvrpValidationSink({
    digestProvider,
    totalByteLength: malformed.byteLength,
  });
  let malformedWrites = 0;
  for (let offset = 0; offset < malformed.byteLength; offset += 1_048_576) {
    const chunk = malformed.slice(offset, Math.min(malformed.byteLength, offset + 1_048_576));
    assert.equal(await malformedSink.write({ bytes: chunk, offset }), true);
    malformedWrites += 1;
  }
  assert.ok(malformedWrites >= 3);
  await assert.rejects(
    malformedSink.finish(),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );

  const firstEntryOffset = V3_QVRP_HEADER_BYTES
    + new DataView(valid.buffer, valid.byteOffset, valid.byteLength).getUint32(8, false) + 8;
  const changed = Uint8Array.from(valid);
  changed[firstEntryOffset] ^= 1;
  let entryDigestStreams = 0;
  const countingProvider = {
    createStream: (options) => {
      entryDigestStreams += 1;
      return digestProvider.createStream(options);
    },
    oneShot: (...input) => digestProvider.oneShot(...input),
  };
  const changedSink = createExploratoryV3QvrpValidationSink({
    digestProvider: countingProvider,
    totalByteLength: changed.byteLength,
  });
  let changedWrites = 0;
  for (let offset = 0; offset < changed.byteLength; offset += 1_048_576) {
    const chunk = changed.slice(offset, Math.min(changed.byteLength, offset + 1_048_576));
    assert.equal(await changedSink.write({ bytes: chunk, offset }), true);
    changedWrites += 1;
  }
  assert.ok(changedWrites >= 3);
  assert.equal(entryDigestStreams, 1);
  await assert.rejects(
    changedSink.finish(),
    m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED),
  );
  assert.equal(entryDigestStreams, 1);
});

test('streamed QVRP rejects changed entry bytes and exact-EOF extension before entry access', async () => {
  const entries = [new Uint8Array([1, 2, 3, 4])];
  const valid = writeExploratoryV3Qvrp({
    digestProvider,
    entries,
    manifest: manifestFor(entries),
  }).bytes;
  const changed = Uint8Array.from(valid);
  changed[changed.byteLength - 1] ^= 1;
  await assert.rejects(
    readExploratoryV3QvrpSource({
      digestProvider,
      source: createExploratoryV3MemoryByteSource(changed),
    }),
    m2Error(V3_M2_ERROR_CODES.FIXITY_FAILED),
  );
  await assert.rejects(
    readExploratoryV3QvrpSource({
      digestProvider,
      source: createExploratoryV3MemoryByteSource(Uint8Array.from([...valid, 0])),
    }),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
  assert.throws(
    () => withExploratoryV3ValidatedQvrpEntrySources({
      consume: () => assert.fail('unvalidated entry source was exposed'),
      qvrp: {},
    }),
    m2Error(V3_M2_ERROR_CODES.FORMAT_INVALID),
  );
});

function maximumGeometry() {
  const digest = {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: '00'.repeat(64),
    objectType: 'representation-entry',
  };
  let entryLength = Number(V3_QVRP_WIRE_MAXIMUM_BYTES - 512n);
  let manifest;
  let manifestBytes;
  for (;;) {
    manifest = {
      entries: [{ digest, length: entryLength, logicalName: 'maximum.bin', mediaType: null }],
      profile: 'QV-PRIVATE-REPRESENTATION-v1',
      salt: 'a5'.repeat(32),
      schema: 'quantum-vault-private-representation-manifest/v3',
      version: 3,
    };
    manifestBytes = canonicalizeJsonToBytes(manifest);
    const next = Number(
      V3_QVRP_WIRE_MAXIMUM_BYTES
        - BigInt(V3_QVRP_HEADER_BYTES + manifestBytes.byteLength + 8),
    );
    if (next === entryLength) break;
    entryLength = next;
  }
  const header = new Uint8Array(V3_QVRP_HEADER_BYTES);
  const view = new DataView(header.buffer);
  header.set(new TextEncoder().encode('QVRP'));
  view.setUint16(4, 1, false);
  view.setUint32(8, manifestBytes.byteLength, false);
  view.setUint32(12, 1, false);
  view.setBigUint64(16, BigInt(entryLength), false);
  const prefix = new Uint8Array(8);
  new DataView(prefix.buffer).setBigUint64(0, BigInt(entryLength), false);
  return { entryLength, header, manifestBytes, prefix };
}

test('exact maximum QVRP geometry remains bounded and cancellation stops after one entry chunk', async () => {
  const { header, manifestBytes, prefix } = maximumGeometry();
  const controller = new AbortController();
  const entryOffset = BigInt(header.byteLength + manifestBytes.byteLength + prefix.byteLength);
  const reads = [];
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength: V3_QVRP_WIRE_MAXIMUM_BYTES,
    read: ({ length, offset }) => {
      reads.push({ length, offset });
      if (offset === 0n) return header;
      if (offset === BigInt(header.byteLength)) return manifestBytes;
      if (offset === BigInt(header.byteLength + manifestBytes.byteLength)) return prefix;
      assert.equal(offset, entryOffset);
      assert.equal(length, 1_048_576);
      controller.abort();
      return new Uint8Array(length);
    },
  });
  await assert.rejects(
    readExploratoryV3QvrpSource({
      digestProvider,
      signal: controller.signal,
      source,
    }),
    m2Error(V3_M2_ERROR_CODES.CANCELLED),
  );
  assert.equal(reads.length, 4);
  assert.equal(reads.filter(({ offset }) => offset >= entryOffset).length, 1);
  assert.ok(reads.every(({ length }) => length <= 1_048_576));

  let overMaximumReads = 0;
  await assert.rejects(
    readExploratoryV3QvrpSource({
      digestProvider,
      source: defineExploratoryV3ImmutableByteSource({
        byteLength: V3_QVRP_WIRE_MAXIMUM_BYTES + 1n,
        read: () => { overMaximumReads += 1; return new Uint8Array(1); },
      }),
    }),
    m2Error(V3_M2_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(overMaximumReads, 0);
});
