import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { createExploratoryV3MemoryByteSource, defineExploratoryV3ImmutableByteSource, readExploratoryV3ByteSource } from '../../src/core/crypto/v3/m2/byte-source.js';
import { withExploratoryV3EncodedQvfrSet, writeExploratoryV3QvfrSet, disposeExploratoryV3Qvfr } from '../../src/core/crypto/v3/m2/qvfr.js';
import { readExploratoryV3PayloadFrame } from '../../src/core/crypto/v3/qenc/framing.js';
import { V3_QENC_CONTEXTS, encodeExploratoryV3QencContext } from '../../src/core/crypto/v3/qenc/contexts.js';
import {
  V3_PAYLOAD_ERROR_CODES,
  V3_PAYLOAD_RECORD_MAXIMUM_BYTES,
  V3PayloadError,
  defineExploratoryV3PayloadOperations,
  encryptExploratoryV3Payload,
  stageExploratoryV3PayloadSource,
  withExploratoryV3AuthenticatedPayload,
} from '../../src/core/crypto/v3/qenc/payload.js';

const te = new TextEncoder();
let digestProvider;
let kat;
let operations;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  kat = JSON.parse(await readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8'));
  operations = defineExploratoryV3PayloadOperations({
    decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
      const cryptoKey = await nodeCrypto.webcrypto.subtle.importKey(
        'raw', key, 'AES-GCM', false, ['decrypt'],
      );
      return new Uint8Array(await nodeCrypto.webcrypto.subtle.decrypt({
        additionalData: aad,
        iv: nonce,
        name: 'AES-GCM',
        tagLength: 128,
      }, cryptoKey, Uint8Array.from([...ciphertext, ...tag])));
    },
    encryptRecord: async ({ aad, key, nonce, plaintext }) => {
      const cryptoKey = await nodeCrypto.webcrypto.subtle.importKey(
        'raw', key, 'AES-GCM', false, ['encrypt'],
      );
      const encrypted = new Uint8Array(await nodeCrypto.webcrypto.subtle.encrypt({
        additionalData: aad,
        iv: nonce,
        name: 'AES-GCM',
        tagLength: 128,
      }, cryptoKey, plaintext));
      return {
        ciphertext: encrypted.slice(0, -16),
        tag: encrypted.slice(-16),
      };
    },
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(kmac256(key, input, {
      dkLen: outputBytes,
      personalization: te.encode(customization),
    })),
  });
});

function representationRef() {
  return kat.source.header.representationRootRef;
}

function payloadRef() {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expected.payloadId,
    objectType: 'immutable-payload',
  };
}

function payloadError(code) {
  return (error) => error instanceof V3PayloadError
    && error.code === code
    && !error.message.includes(kat.inputs.dek)
    && !error.message.includes(kat.inputs.plaintextHex);
}

async function encrypt(overrides = {}) {
  return encryptExploratoryV3Payload({
    archiveId: kat.inputs.archiveId,
    dek: fromHex(kat.inputs.dek),
    digestProvider,
    operations,
    payloadDomain: fromHex(kat.inputs.payloadDomain),
    plaintext: fromHex(kat.inputs.plaintextHex),
    representationRootRef: representationRef(),
    ...overrides,
  });
}

test('invalid creation inputs avoid a DEK copy and allocation failures wipe an owned copy', async t => {
  const dek = fromHex(kat.inputs.dek), plaintext = fromHex(kat.inputs.plaintextHex);
  const original = Uint8Array.from;
  let copy;
  t.mock.method(Uint8Array, 'from', function (value, ...rest) {
    if (value === plaintext) throw new Error('input allocation failed');
    const bytes = Reflect.apply(original, this, [value, ...rest]);
    if (value === dek) copy = bytes;
    return bytes;
  });
  await assert.rejects(encrypt({ dek, plaintext, operations: {} }));
  await assert.rejects(encrypt({ dek, plaintext, archiveId: '?' }));
  assert.equal(copy, undefined);
  await assert.rejects(encrypt({ dek, plaintext }), /input allocation failed/u);
  assert.deepEqual(copy, new Uint8Array(32));
  assert.equal(toHex(dek), kat.inputs.dek);
});

test('payload encryption reproduces exact KMAC, nonce, GCM, frame, and SHA3-512 KAT output', async () => {
  const result = await encrypt();
  assert.equal(toHex(result.frameBytes), kat.expected.payloadFrameHex);
  assert.equal(result.reference.digestValue, kat.expected.payloadId);
  assert.equal(result.header.payloadDomain, kat.inputs.payloadDomain);
  assert.deepEqual({
    conformingBytesEnabled: result.conformingBytesEnabled,
    operationallyEnabled: result.operationallyEnabled,
    productionEligible: result.productionEligible,
    releaseEligible: result.releaseEligible,
    status: result.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('multi-record payload AAD binds each record exact plaintext and ciphertext length', async () => {
  const plaintext = new Uint8Array(V3_PAYLOAD_RECORD_MAXIMUM_BYTES + 1).fill(0x5a);
  const encryptAad = [];
  const decryptAad = [];
  const observed = defineExploratoryV3PayloadOperations({
    decryptRecord: (input) => {
      decryptAad.push(Uint8Array.from(input.aad));
      return operations.decryptRecord(input);
    },
    encryptRecord: (input) => {
      encryptAad.push(Uint8Array.from(input.aad));
      return operations.encryptRecord(input);
    },
    kmac256: operations.kmac256,
  });
  const encrypted = await encrypt({ operations: observed, plaintext });
  const expectedAad = [V3_PAYLOAD_RECORD_MAXIMUM_BYTES, 1].map((recordLength, index) => (
    encodeExploratoryV3QencContext(V3_QENC_CONTEXTS.payloadChunkAad, [
      encrypted.header,
      index,
      recordLength,
      recordLength,
      2,
    ])
  ));
  assert.deepEqual(encryptAad, expectedAad);

  const result = await withExploratoryV3AuthenticatedPayload({
    authorizePlaintextRelease: () => true,
    consume: (opened) => {
      assert.equal(opened.byteLength, plaintext.byteLength);
      assert.equal(opened[0], 0x5a);
      assert.equal(opened[opened.byteLength - 1], 0x5a);
      return 'opened';
    },
    dek: fromHex(kat.inputs.dek),
    digestProvider,
    expectedPayloadRef: encrypted.reference,
    operations: observed,
    payloadFrame: encrypted.frameBytes,
    validateRepresentation: () => ({ valid: true }),
  });
  assert.equal(result, 'opened');
  assert.deepEqual(decryptAad, expectedAad);
});

test('plaintext reaches one callback only after payload authentication, representation validation, and policy', async () => {
  const encrypted = await encrypt();
  let retained;
  let validationCalls = 0;
  let policyCalls = 0;
  const result = await withExploratoryV3AuthenticatedPayload({
    authorizePlaintextRelease: ({ payloadReference, representation }) => {
      policyCalls += 1;
      assert.equal(payloadReference.digestValue, kat.expected.payloadId);
      assert.equal(representation, 'kat-representation');
      return true;
    },
    consume: (plaintext, context) => {
      retained = plaintext;
      assert.equal(toHex(plaintext), kat.inputs.plaintextHex);
      assert.equal(context.payloadAuthenticated, true);
      assert.equal(context.representationValidated, true);
      return 'released';
    },
    dek: fromHex(kat.inputs.dek),
    digestProvider,
    expectedPayloadRef: payloadRef(),
    operations,
    payloadFrame: encrypted.frameBytes,
    validateRepresentation: (plaintext) => {
      validationCalls += 1;
      assert.equal(toHex(plaintext), kat.inputs.plaintextHex);
      return { result: 'kat-representation', valid: true };
    },
  });
  assert.equal(result, 'released');
  assert.equal(validationCalls, 1);
  assert.equal(policyCalls, 1);
  assert.ok(retained.every((value) => value === 0), 'released staging view must be wiped after callback');
});

test('wrong DEK and ciphertext tamper release no representation or plaintext', async () => {
  const encrypted = await encrypt();
  let validationCalls = 0;
  let releaseCalls = 0;
  const wrongDek = fromHex(kat.inputs.dek);
  wrongDek[0] ^= 1;
  await assert.rejects(
    withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => { releaseCalls += 1; return true; },
      consume: () => { releaseCalls += 1; },
      dek: wrongDek,
      digestProvider,
      expectedPayloadRef: payloadRef(),
      operations,
      payloadFrame: encrypted.frameBytes,
      validateRepresentation: () => { validationCalls += 1; return { valid: true }; },
    }),
    payloadError(V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED),
  );

  const tampered = encrypted.frameBytes;
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(
    withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => { releaseCalls += 1; return true; },
      consume: () => { releaseCalls += 1; },
      dek: fromHex(kat.inputs.dek),
      digestProvider,
      expectedPayloadRef: payloadRef(),
      operations,
      payloadFrame: tampered,
      validateRepresentation: () => { validationCalls += 1; return { valid: true }; },
    }),
    payloadError(V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED),
  );
  assert.equal(validationCalls, 0);
  assert.equal(releaseCalls, 0);
});

test('representation and policy failures wipe staging and never call the release consumer', async () => {
  const encrypted = await encrypt();
  let releaseCalls = 0;
  await assert.rejects(
    withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => true,
      consume: () => { releaseCalls += 1; },
      dek: fromHex(kat.inputs.dek),
      digestProvider,
      expectedPayloadRef: payloadRef(),
      operations,
      payloadFrame: encrypted.frameBytes,
      validateRepresentation: () => ({ valid: false }),
    }),
    payloadError(V3_PAYLOAD_ERROR_CODES.REPRESENTATION_INVALID),
  );
  await assert.rejects(
    withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => false,
      consume: () => { releaseCalls += 1; },
      dek: fromHex(kat.inputs.dek),
      digestProvider,
      expectedPayloadRef: payloadRef(),
      operations,
      payloadFrame: encrypted.frameBytes,
      validateRepresentation: () => ({ valid: true }),
    }),
    payloadError(V3_PAYLOAD_ERROR_CODES.POLICY_INELIGIBLE),
  );
  assert.equal(releaseCalls, 0);
});

test('cancellation after one record schedules no second decrypt or plaintext validation', async () => {
  const plaintext = new Uint8Array((1024 * 1024) + 1).fill(0x5a);
  const encrypted = await encrypt({ plaintext });
  const controller = new AbortController();
  let decryptCalls = 0;
  let validationCalls = 0;
  const cancelling = defineExploratoryV3PayloadOperations({
    decryptRecord: async (input) => {
      decryptCalls += 1;
      const output = await operations.decryptRecord(input);
      controller.abort();
      return output;
    },
    encryptRecord: operations.encryptRecord,
    kmac256: operations.kmac256,
  });
  await assert.rejects(
    withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => true,
      consume: () => assert.fail('cancelled plaintext release'),
      dek: fromHex(kat.inputs.dek),
      digestProvider,
      expectedPayloadRef: encrypted.reference,
      operations: cancelling,
      payloadFrame: encrypted.frameBytes,
      signal: controller.signal,
      validateRepresentation: () => { validationCalls += 1; return { valid: true }; },
    }),
    payloadError(V3_PAYLOAD_ERROR_CODES.CANCELLED),
  );
  assert.equal(decryptCalls, 1);
  assert.equal(validationCalls, 0);
});

test('in-memory development cap fails before KMAC or GCM provider work', async () => {
  let providerCalls = 0;
  const guarded = defineExploratoryV3PayloadOperations({
    decryptRecord: operations.decryptRecord,
    encryptRecord: (...args) => { providerCalls += 1; return operations.encryptRecord(...args); },
    kmac256: (...args) => { providerCalls += 1; return operations.kmac256(...args); },
  });
  await assert.rejects(
    encrypt({
      operations: guarded,
      plaintext: new Uint8Array(8 * 1024 * 1024),
    }),
    payloadError(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(providerCalls, 0);
});


function sourceArguments(bytes) {
  return { archiveId: kat.inputs.archiveId, dek: fromHex(kat.inputs.dek), digestProvider,
    expectedPlaintextSha3_512: nodeCrypto.createHash('sha3-512').update(bytes).digest(),
    operations, payloadDomain: fromHex(kat.inputs.payloadDomain), representationRootRef: representationRef(),
    source: createExploratoryV3MemoryByteSource(bytes) };
}

test('the incremental writer agrees byte-for-byte with the KAT, empty frame and partial final record', async () => {
  for (const bytes of [fromHex(kat.inputs.plaintextHex), new Uint8Array(), new Uint8Array(1048577).fill(9)]) {
    const parts = [];
    let borrowed;
    const result = await stageExploratoryV3PayloadSource({ ...sourceArguments(bytes), write(chunk) {
      assert.ok(chunk.length <= 1048576);
      if (borrowed) assert.ok(borrowed.every(byte => byte === 0));
      borrowed = chunk;
      parts.push(Buffer.from(chunk));
      return true;
    } });
    const staged = Buffer.concat(parts);
    const old = await encrypt({ plaintext: bytes });
    assert.deepEqual(staged, Buffer.from(old.frameBytes));
    assert.deepEqual(result.reference, old.reference);
    assert.equal(result.frameBytes, staged.length);
    assert.deepEqual(readExploratoryV3PayloadFrame({ bytes: staged, digestProvider }).reference, result.reference);
    assert.ok(borrowed.every(byte => byte === 0));
  }
});

test('streamed payload refuses changed input, excess length, failed writes, providers and cancellation', async () => {
  const args = sourceArguments(new Uint8Array(32));
  const write = () => true;
  await assert.rejects(stageExploratoryV3PayloadSource({ ...args, write, expectedPlaintextSha3_512: new Uint8Array(64) }),
    payloadError(V3_PAYLOAD_ERROR_CODES.FIXITY_FAILED));
  await assert.rejects(stageExploratoryV3PayloadSource({ ...args,
    source: defineExploratoryV3ImmutableByteSource({ byteLength: 2n ** 30n + 1n, read: assert.fail }),
    write: assert.fail }), payloadError(V3_PAYLOAD_ERROR_CODES.RESOURCE_LIMIT));
  for (const sink of [() => false, () => { throw new Error('synthetic I/O failure'); }, b => { b.fill(0); return true; }]) {
    await assert.rejects(stageExploratoryV3PayloadSource({ ...args, write: sink }), payloadError(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED));
  }
  let attempts = 0;
  const broken = defineExploratoryV3PayloadOperations({ ...operations, encryptRecord() { attempts++; throw new Error('provider failed'); } });
  await assert.rejects(stageExploratoryV3PayloadSource({ ...args, write, operations: broken }), payloadError(V3_PAYLOAD_ERROR_CODES.OPERATION_FAILED));
  assert.equal(attempts, 1);
  const controller = new AbortController();
  await assert.rejects(stageExploratoryV3PayloadSource({ ...args, signal: controller.signal,
    write() { controller.abort(); return true; } }), payloadError(V3_PAYLOAD_ERROR_CODES.CANCELLED));
});


function rsFixture(bytes, hook = () => {}) {
  const stored = [], removed = [];
  const reader = buffer => defineExploratoryV3ImmutableByteSource({ byteLength: buffer.length,
    read: ({ offset, length }) => Uint8Array.from(buffer.subarray(Number(offset), Number(offset) + length)) });
  return { stored, removed, source: reader(bytes), openTemporaryFragment({ index, byteLength }) {
    const buffer = new Uint8Array(byteLength);
    let offset = 0;
    stored.push(buffer); hook('open', index, buffer);
    return { write(chunk) { buffer.set(chunk, offset); offset += chunk.length; hook('write', index, buffer); return true; },
      finish() { hook('finish', index, buffer); return reader(buffer); },
      remove() { removed.push(index); buffer.fill(0); return hook('remove', index) !== false; } };
  } };
}

test('striped creator agrees with existing QVFR bytes and commitments for systematic, parity and final padding', async () => {
  const encrypted = await encrypt({ plaintext: Uint8Array.from({ length: 560777 }, (_, i) => i * 59 + (i >>> 9)) });
  for (const [k, n] of [[2,3], [3,5]]) {
    const args = rsFixture(encrypted.frameBytes);
    const legacy = await writeExploratoryV3QvfrSet({ recoveryCount: k, fragmentCount: n, digestProvider, source: encrypted.frameBytes });
    let escaped;
    try {
      await withExploratoryV3EncodedQvfrSet({ ...args, expectedPayloadRef: encrypted.reference,
        recoveryCount: k, fragmentCount: n, digestProvider, consume: async (fragments, retire) => {
          assert.equal(fragments.length, n);
          escaped = fragments[0].source;
          for (const [i, fragment] of fragments.entries()) {
            assert.deepEqual(fragment.fragmentReference, legacy[i].fragmentReference);
            assert.deepEqual(Buffer.from(args.stored[i]), Buffer.concat(legacy[i].frameChunks));
          }
          await retire(n - 1);
          assert.equal(args.removed.length, 1);
          await assert.rejects(readExploratoryV3ByteSource({ source: fragments[n - 1].source, length: 1, offset: 0n }));
          args.stored[0][39] ^= 1;
          await assert.rejects(readExploratoryV3ByteSource({ source: escaped, length: 5, offset: 37n }));
        } });
      assert.equal(args.removed.length, n);
      await assert.rejects(readExploratoryV3ByteSource({ source: escaped, length: 1, offset: 0n }));
    } finally { for (const fragment of legacy) disposeExploratoryV3Qvfr({ fragment }); }
  }
});

test('changed QVPL, damaged readback, wrong pin, cancellation, store cleanup and unmeasured work fail closed', async () => {
  const record = await encrypt({ plaintext: new Uint8Array(17000) });
  for (const scenario of ['source','stored','pin','cancel','remove','work']) {
    const bytes = record.frameBytes, controller = new AbortController();
    let visits = 0;
    const args = rsFixture(bytes, (when, index, buffer) => {
      if (scenario === 'source' && when === 'open') bytes[bytes.length-1] ^= 1;
      if (scenario === 'stored' && when === 'finish') buffer[38] ^= 1;
      if (scenario === 'cancel' && when === 'write') controller.abort();
      if (scenario === 'remove' && when === 'remove' && index === 2) return false;
    });
    await assert.rejects(withExploratoryV3EncodedQvfrSet({ ...args,
      expectedPayloadRef: scenario === 'pin' ? { ...record.reference, digestValue: 'a'.repeat(128) } : record.reference,
      recoveryCount: 2, fragmentCount: scenario === 'work' ? 7 : 3, signal: controller.signal, digestProvider,
      consume: () => { visits++; } }));
    assert.equal(visits, scenario === 'remove' ? 1 : 0);
    assert.equal(args.removed.length, args.stored.length);
    if (['work', 'pin'].includes(scenario)) assert.equal(args.stored.length, 0);
    assert.ok(args.stored.every(b => b.every(value => value === 0)));
  }
});


test('striped preflight refuses source, output and work excess before its first read or store', async () => {
  for (const [length, k, n] of [[1025n * 1024n ** 2n + 1n,2,3], [1024n ** 3n,2,6], [1024n ** 3n,5,6]]) {
    let read = 0, opened = 0;
    const source = defineExploratoryV3ImmutableByteSource({ byteLength: length, read() { read++; } });
    await assert.rejects(withExploratoryV3EncodedQvfrSet({ source, expectedPayloadRef: payloadRef(),
      recoveryCount: k, fragmentCount: n, digestProvider, consume: assert.fail, openTemporaryFragment() { opened++; } }),
      error => error?.code === 'resource-limit');
    assert.deepEqual([read,opened], [0,0]);
  }
});
