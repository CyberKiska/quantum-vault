import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  KEY_COMMITMENT_SIZE,
  KEY_COMMITMENT_SIZE_V2,
  V3_CORE_DIGEST_BYTES,
} from '../../src/core/crypto/constants.js';
import { LEGACY_KEY_COMMITMENT_ALGORITHM } from '../../src/core/crypto/kdf.js';
import {
  CRYPTO_PROFILE_ID_V2,
  PROFILE_REGISTRY,
  V3_EXPLORATORY_DIGEST_PROFILE,
} from '../../src/core/crypto/policy.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PROFILE_SELF_TEST_PURPOSE,
  V3_DIGEST_PURPOSES,
  compareV3DigestBytes,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  digestExploratoryV3HashFrameStreaming,
  encodeExploratoryV3HashFrame,
  validateV3TypedReference,
} from '../../src/core/crypto/v3/digest-profile.js';
import {
  V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES,
  V3_SHA3_512_STREAM_MAXIMUM_BYTES,
  V3_SHA3_512_UPDATE_MAXIMUM_BYTES,
} from '../../src/core/crypto/v3/providers/digest-operation.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { buildNodeV3ApiPublicTestPlan } from '../../src/core/crypto/v3/providers/node-v3-plan.js';

let provider;
let resolved;

before(async () => {
  resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

function bytes(value) {
  return new TextEncoder().encode(value);
}

function assertDigestError(code) {
  return (error) => error?.code === code && !error.message.includes('secret');
}

function selfTestFields({ optional = 'absent', uint64 = 0n } = {}) {
  const fields = [
    { id: 1, type: 'OCTETS', value: new Uint8Array([0, 1, 2]) },
    { id: 2, type: 'ASCII_ID', value: 'example/id-v1' },
    { id: 3, type: 'UINT64', value: uint64 },
    { id: 4, type: 'BOOLEAN', value: true },
    { id: 5, type: 'NULL', value: null },
  ];
  if (optional === 'empty') fields.push({ id: 6, type: 'OCTETS', value: new Uint8Array() });
  return fields;
}

function payloadFields(payload) {
  return [
    { id: 1, type: 'ASCII_ID', value: 'QV-PAYLOAD-FRAME-v1' },
    { id: 2, type: 'OCTETS', value: payload },
  ];
}

function payloadStreamingFields(payloadChunks, byteLength) {
  return [
    { id: 1, type: 'ASCII_ID', value: 'QV-PAYLOAD-FRAME-v1' },
    { byteLength, chunks: payloadChunks, id: 2, type: 'OCTETS' },
  ];
}

function partition(bytesValue, widths) {
  const chunks = [new Uint8Array()];
  let offset = 0;
  let widthIndex = 0;
  while (offset < bytesValue.byteLength) {
    const width = widths[widthIndex % widths.length];
    chunks.push(bytesValue.subarray(offset, Math.min(bytesValue.byteLength, offset + width)));
    offset += width;
    widthIndex += 1;
  }
  chunks.push(new Uint8Array());
  return chunks;
}

function decodeKatField(entry) {
  const encoded = Uint8Array.from(Buffer.from(entry.encodedValueHex, 'hex'));
  let value;
  switch (entry.type) {
    case 'OCTETS':
    case 'CANONICAL_JCS':
      value = encoded;
      break;
    case 'ASCII_ID':
      value = Buffer.from(encoded).toString('ascii');
      break;
    case 'UINT64':
      value = Buffer.from(encoded).readBigUInt64BE();
      break;
    case 'BOOLEAN':
      value = encoded[0] === 1;
      break;
    case 'NULL':
      value = null;
      break;
    default:
      throw new Error(`unsupported KAT type ${entry.type}`);
  }
  return { id: entry.id, type: entry.type, value };
}

test('plan-bound SHA3 provider stays exploratory-disabled and passes FIPS 202 KATs', () => {
  assert.deepEqual({
    conformingBytesEnabled: provider.conformingBytesEnabled,
    operationallyEnabled: provider.operationallyEnabled,
    productionEligible: provider.productionEligible,
    releaseEligible: provider.releaseEligible,
    status: provider.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
  assert.equal(
    toHex(provider.oneShot(new Uint8Array())),
    'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  );
  assert.equal(
    toHex(provider.oneShot(bytes('abc'))),
    'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
  );
  assert.equal(
    toHex(provider.oneShot(new Uint8Array(200).fill(0xa3))),
    'e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00',
  );
});

test('V3 digest policy stays separate from the legacy default/KDF commitment profile', () => {
  assert.equal(KEY_COMMITMENT_SIZE, KEY_COMMITMENT_SIZE_V2);
  assert.equal(KEY_COMMITMENT_SIZE_V2, 32);
  assert.equal(LEGACY_KEY_COMMITMENT_ALGORITHM, 'SHA3-256');
  assert.ok(PROFILE_REGISTRY[CRYPTO_PROFILE_ID_V2]);
  assert.equal(Object.values(PROFILE_REGISTRY).includes(V3_EXPLORATORY_DIGEST_PROFILE), false);
  assert.deepEqual(V3_EXPLORATORY_DIGEST_PROFILE, {
    conformingBytesEnabled: false,
    digestAlgorithmId: 'QV-DIGEST-SHA3-512-v1',
    formatGeneration: 'qv-v3',
    outputBytes: V3_CORE_DIGEST_BYTES,
    preimageProfileId: 'qv-hash-frame-v1',
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('closed implementation purpose registry exactly mirrors the machine preimage registry', async () => {
  const registry = JSON.parse(await readFile('docs/schema/v3/registry/preimages.json', 'utf8'));
  assert.equal(registry.digestAlgorithm, 'QV-DIGEST-SHA3-512-v1');
  assert.equal(registry.preimageProfile, 'qv-hash-frame-v1');
  assert.equal(registry.entries.length, Object.keys(V3_DIGEST_PURPOSES).length);
  for (const entry of registry.entries) {
    const implementation = V3_DIGEST_PURPOSES[entry.id];
    assert.ok(implementation, entry.id);
    assert.equal(implementation.purposeId, entry.purpose, entry.id);
    assert.equal(implementation.objectType, entry.objectType, entry.id);
    assert.equal(implementation.eligibility, entry.eligibility, entry.id);
    assert.deepEqual(
      implementation.fields?.map(({ id, type }) => ({ id, type })) ?? null,
      entry.fields?.map(({ id, type }) => ({ id, type })) ?? null,
      entry.id,
    );
  }
});

test('central kernel reproduces every active source-derived frame and digest KAT', async () => {
  const registry = JSON.parse(await readFile('docs/schema/v3/registry/preimages.json', 'utf8'));
  let verified = 0;
  for (const entry of registry.entries) {
    if (!entry.conformanceVector) continue;
    const vector = JSON.parse(await readFile(entry.conformanceVector.bundlePath, 'utf8'));
    const purpose = V3_DIGEST_PURPOSES[entry.id];
    const fields = vector.fields.map(decodeKatField);
    const frame = encodeExploratoryV3HashFrame({ fields, purpose });
    assert.equal(toHex(frame), vector.expectedFrameHex, `${entry.id} frame`);
    const digest = digestExploratoryV3HashFrame({ digestProvider: provider, fields, purpose });
    assert.equal(toHex(digest), vector.expectedDigestValue, `${entry.id} digest`);
    verified += 1;
  }
  assert.equal(verified, 21);
});

test('exact Node 24.20 native provider reproduces every active digest KAT', {
  skip: process.version !== 'v24.20.0',
}, async () => {
  const nodeResolved = await buildNodeV3ApiPublicTestPlan({
    cryptoModule: nodeCrypto,
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  const nodeProvider = createNodeNativeExploratoryDigestProvider({
    cryptoModule: nodeCrypto,
    resolved: nodeResolved,
    runtimeVersion: process.version,
  });
  assert.equal(nodeProvider.providerId, 'node-native-24.20.0');
  assert.equal(nodeProvider.status, 'exploratory-disabled');
  const registry = JSON.parse(await readFile('docs/schema/v3/registry/preimages.json', 'utf8'));
  let verified = 0;
  for (const entry of registry.entries) {
    if (!entry.conformanceVector) continue;
    const vector = JSON.parse(await readFile(entry.conformanceVector.bundlePath, 'utf8'));
    const fields = vector.fields.map(decodeKatField);
    const digest = digestExploratoryV3HashFrame({
      digestProvider: nodeProvider,
      fields,
      purpose: V3_DIGEST_PURPOSES[entry.id],
    });
    assert.equal(toHex(digest), vector.expectedDigestValue, `${entry.id} digest`);
    verified += 1;
  }
  assert.equal(verified, 21);
});

test('public-key reference frame and SHA3-512 digest reproduce the recorded source KAT', async () => {
  const vector = JSON.parse(await readFile(
    'docs/schema/corpus/v3/preimages/publicKeyRef.kat.json',
    'utf8',
  ));
  const fields = vector.fields.map(decodeKatField);
  const frame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  assert.equal(toHex(frame), vector.expectedFrameHex);
  const digest = digestExploratoryV3HashFrame({
    digestProvider: provider,
    fields,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  assert.equal(toHex(digest), vector.expectedDigestValue);
  assert.deepEqual(createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  }), {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: vector.expectedDigestValue,
    objectType: 'public-key',
  });
});

test('all six framing types distinguish optional absence, explicit null, and empty octets', () => {
  const absent = encodeExploratoryV3HashFrame({
    fields: selfTestFields({ optional: 'absent', uint64: 0xffff_ffff_ffff_ffffn }),
    purpose: V3_DIGEST_PROFILE_SELF_TEST_PURPOSE,
  });
  const empty = encodeExploratoryV3HashFrame({
    fields: selfTestFields({ optional: 'empty', uint64: 0xffff_ffff_ffff_ffffn }),
    purpose: V3_DIGEST_PROFILE_SELF_TEST_PURPOSE,
  });
  assert.notEqual(toHex(absent), toHex(empty));
  assert.equal(absent[absent.byteLength - 1], 0);
  assert.equal(empty.byteLength, absent.byteLength + 12);
  assert.throws(
    () => createExploratoryV3TypedReference({
      digest: provider.oneShot(absent),
      purpose: V3_DIGEST_PROFILE_SELF_TEST_PURPOSE,
    }),
    assertDigestError(V3_DIGEST_ERROR_CODES.UNSUPPORTED_PURPOSE),
  );
});

test('purpose separation changes frames and digests for identical canonical input', () => {
  const fields = [{ id: 1, type: 'CANONICAL_JCS', value: bytes('{"a":1}') }];
  const stateFrame = encodeExploratoryV3HashFrame({ fields, purpose: V3_DIGEST_PURPOSES.stateId });
  const cohortFrame = encodeExploratoryV3HashFrame({ fields, purpose: V3_DIGEST_PURPOSES.cohortId });
  assert.notEqual(toHex(stateFrame), toHex(cohortFrame));
  assert.equal(compareV3DigestBytes(provider.oneShot(stateFrame), provider.oneShot(cohortFrame)), false);
});

test('one-shot and streaming frame digests agree for rate and partition boundaries', async () => {
  for (const length of [0, 1, 63, 64, 65, 71, 72, 73]) {
    const input = Uint8Array.from({ length }, (_, index) => (index * 131 + length) & 0xff);
    const expected = digestExploratoryV3HashFrame({
      digestProvider: provider,
      fields: payloadFields(input),
      purpose: V3_DIGEST_PURPOSES.payloadId,
    });
    for (const widths of [[1], [2, 3, 5, 7], [71, 1, 72, 73]]) {
      const actual = await digestExploratoryV3HashFrameStreaming({
        digestProvider: provider,
        fields: payloadStreamingFields(partition(input, widths), input.byteLength),
        purpose: V3_DIGEST_PURPOSES.payloadId,
      });
      assert.equal(compareV3DigestBytes(actual, expected), true, `${length}:${widths}`);
    }
  }
});

test('randomized deterministic stream partitions preserve the exact frame digest', async () => {
  const input = Uint8Array.from({ length: 32_777 }, (_, index) => (index * 17 + 91) & 0xff);
  const expected = digestExploratoryV3HashFrame({
    digestProvider: provider,
    fields: payloadFields(input),
    purpose: V3_DIGEST_PURPOSES.payloadId,
  });
  let seed = 0x12345678;
  for (let run = 0; run < 16; run += 1) {
    const widths = [];
    for (let index = 0; index < 11; index += 1) {
      seed ^= seed << 13;
      seed ^= seed >>> 17;
      seed ^= seed << 5;
      widths.push((seed >>> 0) % 1024 + 1);
    }
    const actual = await digestExploratoryV3HashFrameStreaming({
      digestProvider: provider,
      fields: payloadStreamingFields(partition(input, widths), input.byteLength),
      purpose: V3_DIGEST_PURPOSES.payloadId,
    });
    assert.equal(compareV3DigestBytes(actual, expected), true, `partition run ${run}`);
  }
});

test('frame construction rejects type confusion, ordering, field-set, JCS, and integer errors', () => {
  const valid = selfTestFields();
  const invalidCases = [
    [valid[1], valid[0], ...valid.slice(2)],
    [...valid, { ...valid[4] }],
    valid.filter(({ id }) => id !== 3),
    [...valid, { id: 7, type: 'OCTETS', value: new Uint8Array() }],
    valid.map((entry) => (entry.id === 2 ? { ...entry, type: 'OCTETS', value: bytes('example/id-v1') } : entry)),
    valid.map((entry) => (entry.id === 3 ? { ...entry, value: -1 } : entry)),
    valid.map((entry) => (entry.id === 3 ? { ...entry, value: 0x1_0000_0000_0000_0000n } : entry)),
    valid.map((entry) => (entry.id === 4 ? { ...entry, value: 1 } : entry)),
    valid.map((entry) => (entry.id === 5 ? { ...entry, value: new Uint8Array() } : entry)),
  ];
  for (const fields of invalidCases) {
    assert.throws(
      () => encodeExploratoryV3HashFrame({ fields, purpose: V3_DIGEST_PROFILE_SELF_TEST_PURPOSE }),
      assertDigestError(V3_DIGEST_ERROR_CODES.INVALID_FRAME),
    );
  }
  for (const noncanonical of ['{"a":1 }', '{"a":1,"a":1}', '{"b":2,"a":1}', '\ufeff{"a":1}']) {
    assert.throws(
      () => encodeExploratoryV3HashFrame({
        fields: [{ id: 1, type: 'CANONICAL_JCS', value: bytes(noncanonical) }],
        purpose: V3_DIGEST_PURPOSES.stateId,
      }),
      assertDigestError(V3_DIGEST_ERROR_CODES.INVALID_FRAME),
    );
  }
});

test('tuple segmentation, prefix, and extension changes never collapse', () => {
  const first = [
    { id: 1, type: 'ASCII_ID', value: 'gen-a' },
    { id: 2, type: 'ASCII_ID', value: 'suite-bc' },
    { id: 3, type: 'ASCII_ID', value: 'encoding-v1' },
    { id: 4, type: 'OCTETS', value: new Uint8Array([1, 2]) },
  ];
  const segmented = structuredClone(first);
  segmented[0].value = 'gen-ab';
  segmented[1].value = 'suite-c';
  const extended = structuredClone(first);
  extended[3].value = new Uint8Array([1, 2, 0]);
  const frames = [first, segmented, extended].map((fields) => encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  }));
  assert.equal(new Set(frames.map(toHex)).size, frames.length);
  assert.equal(new Set(frames.map((frame) => toHex(provider.oneShot(frame)))).size, frames.length);
});

test('streaming rejects early EOF, trailing extension, oversized chunks, and hostile lengths', async () => {
  const cases = [
    payloadStreamingFields([new Uint8Array([1])], 2),
    payloadStreamingFields([new Uint8Array([1, 2])], 1),
    payloadStreamingFields([new Uint8Array(V3_SHA3_512_UPDATE_MAXIMUM_BYTES + 1)], V3_SHA3_512_UPDATE_MAXIMUM_BYTES + 1),
    payloadStreamingFields([], V3_SHA3_512_STREAM_MAXIMUM_BYTES),
    payloadStreamingFields([], 0x1_0000_0000_0000_0000n),
  ];
  for (const fields of cases) {
    await assert.rejects(
      () => digestExploratoryV3HashFrameStreaming({
        digestProvider: provider,
        fields,
        purpose: V3_DIGEST_PURPOSES.payloadId,
      }),
      (error) => [
        V3_DIGEST_ERROR_CODES.INVALID_FRAME,
        V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT,
      ].includes(error?.code),
    );
  }
});

test('stream cancellation is terminal before the next provider update and emits no digest', async () => {
  const controller = new AbortController();
  let updates = 0;
  let updatesAtAbort = -1;
  let finalizations = 0;
  let sourceClosed = false;
  const instrumented = Object.freeze({
    ...provider,
    createStream(options) {
      const stream = provider.createStream(options);
      return Object.freeze({
        finalize() {
          finalizations += 1;
          return stream.finalize();
        },
        update(value) {
          updates += 1;
          return stream.update(value);
        },
      });
    },
  });
  async function* source() {
    try {
      yield new Uint8Array([1]);
      updatesAtAbort = updates;
      controller.abort();
      yield new Uint8Array([2]);
    } finally {
      sourceClosed = true;
    }
  }
  await assert.rejects(
    () => digestExploratoryV3HashFrameStreaming({
      digestProvider: instrumented,
      fields: payloadStreamingFields(source(), 2),
      purpose: V3_DIGEST_PURPOSES.payloadId,
      signal: controller.signal,
    }),
    assertDigestError(V3_DIGEST_ERROR_CODES.CANCELLED),
  );
  assert.equal(updates, updatesAtAbort);
  assert.equal(finalizations, 0);
  assert.equal(sourceClosed, true);
});

test('provider binding rejects an altered whole-suite assignment and non-pinned Node before crypto access', () => {
  const altered = {
    ...resolved,
    plan: {
      ...resolved.plan,
      assignments: resolved.plan.assignments.map((assignment) => (
        assignment.operationId === 'sha3-512-one-shot'
          ? { ...assignment, providerId: 'substituted-provider' }
          : assignment
      )),
    },
  };
  assert.throws(
    () => createBrowserBundledExploratoryDigestProvider({ resolved: altered }),
    (error) => error?.code === 'provider-contract-invalid',
  );
  const poisoned = new Proxy({}, { get() { throw new Error('crypto must not be read'); } });
  assert.throws(
    () => createNodeNativeExploratoryDigestProvider({
      cryptoModule: poisoned,
      resolved,
      runtimeVersion: 'v26.8.0',
    }),
    (error) => error?.code === 'provider-unsupported',
  );
});

test('typed references require exact metadata, lowercase 64-byte digest, and constant-time digest comparison', () => {
  const digest = provider.oneShot(bytes('reference-test'));
  const reference = createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.stateId,
  });
  assert.deepEqual(validateV3TypedReference(reference), reference);
  assert.equal(compareV3TypedReferences(reference, structuredClone(reference)), true);
  const changed = { ...reference, digestValue: `${reference.digestValue.slice(0, -2)}00` };
  assert.equal(compareV3TypedReferences(reference, changed), false);
  const invalid = [
    { ...reference, digestAlgorithm: 'QV-DIGEST-SHA3-256-v1' },
    { ...reference, digestValue: reference.digestValue.slice(2) },
    { ...reference, digestValue: `${reference.digestValue}00` },
    { ...reference, digestValue: reference.digestValue.toUpperCase() },
    { ...reference, digestValue: `0x${reference.digestValue}` },
    { ...reference, digestValue: ` ${reference.digestValue}` },
    { ...reference, extra: true },
  ];
  for (const value of invalid) {
    assert.throws(
      () => validateV3TypedReference(value),
      assertDigestError(V3_DIGEST_ERROR_CODES.INVALID_REFERENCE),
    );
  }
  assert.throws(
    () => createExploratoryV3TypedReference({
      digest: new Uint8Array(63),
      purpose: V3_DIGEST_PURPOSES.stateId,
    }),
    assertDigestError(V3_DIGEST_ERROR_CODES.INVALID_REFERENCE),
  );
  assert.throws(
    () => createExploratoryV3TypedReference({
      digest: new Uint8Array(65),
      purpose: V3_DIGEST_PURPOSES.stateId,
    }),
    assertDigestError(V3_DIGEST_ERROR_CODES.INVALID_REFERENCE),
  );
});

test('one-shot provider rejects one-over-limit before hashing', () => {
  assert.throws(
    () => provider.oneShot(new Uint8Array(V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES + 1)),
    (error) => error?.code === 'provider-input-invalid',
  );
});
