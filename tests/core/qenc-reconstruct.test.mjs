import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { fromHex } from '../../src/core/crypto/bytes.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';
import { definePayloadOperations } from '../../src/core/crypto/qenc/payload.js';
import { defineSlotOperations, unwrapDekWithWebCrypto } from '../../src/core/crypto/qenc/slots.js';
import {
  RECONSTRUCTION_ERROR_CODES,
  ReconstructionError,
  withReconstructedPlaintext,
} from '../../src/core/crypto/qcont/reconstruct.js';

const textEncoder = new TextEncoder();
let digestProvider;
let kat;
let payloadOperations;
let slotOperations;

before(async () => {
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
  kat = JSON.parse(await readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8'));
  payloadOperations = definePayloadOperations({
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
    encryptRecord: async () => { throw new Error('unused'); },
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(kmac256(key, input, {
      dkLen: outputBytes,
      personalization: textEncoder.encode(customization),
    })),
  });
  slotOperations = defineSlotOperations({
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(kmac256(key, input, {
      dkLen: outputBytes,
      personalization: textEncoder.encode(customization),
    })),
    unwrapDek: ({ kek, wrappedDek }) => unwrapDekWithWebCrypto({ subtle: nodeCrypto.webcrypto.subtle, kek, wrappedDek }),
    wrapDek: async () => { throw new Error('unused'); },
  });
});

function reference(objectType, digestValue) {
  return { digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue, objectType };
}

function request(overrides = {}) {
  return {
    authorizePlaintextRelease: () => true,
    authorizeSecretWork: true,
    candidates: [{
      slotId: kat.inputs.slotId,
      slotSecret: fromHex(kat.inputs.recoverySecret),
    }],
    consume: (plaintext) => Uint8Array.from(plaintext),
    digestProvider,
    envelopeFrame: fromHex(kat.expected.envelopeFrameHex),
    expectedEnvelopeRef: reference('envelope', kat.expected.envelopeId),
    expectedPayloadRef: reference('immutable-payload', kat.expected.payloadId),
    payloadFrame: fromHex(kat.expected.payloadFrameHex),
    payloadOperations,
    slotOperations,
    validateRepresentation: () => ({ valid: true }),
    ...overrides,
  };
}

function reconstructionError(code) {
  return (error) => error instanceof ReconstructionError
    && error.code === code
    && !error.message.includes(kat.inputs.dek)
    && !error.message.includes(kat.inputs.recoverySecret)
    && !error.message.includes(kat.inputs.plaintextHex);
}

function absentCandidate(index) {
  return {
    slotId: (0x2_0000 + index).toString(16).padStart(64, '0'),
    slotSecret: new Uint8Array(32),
  };
}

test('strict QENC reconstruction releases the shared KAT plaintext only through the final consumer', async () => {
  const calls = [];
  const output = await withReconstructedPlaintext(request({
    authorizePlaintextRelease: () => { calls.push('policy'); return true; },
    consume: (plaintext, context) => {
      calls.push('consume');
      assert.equal(context.payloadAuthenticated, true);
      assert.equal(context.representationValidated, true);
      return Uint8Array.from(plaintext);
    },
    validateRepresentation: (plaintext, header) => {
      calls.push('representation');
      assert.equal(header.archiveId, kat.inputs.archiveId);
      assert.equal(Buffer.from(plaintext).toString('hex'), kat.inputs.plaintextHex);
      return { result: null, valid: true };
    },
  }));
  assert.equal(Buffer.from(output).toString('hex'), kat.inputs.plaintextHex);
  assert.deepEqual(calls, ['representation', 'policy', 'consume']);
});

test('externally selected envelope and payload identities fail before secret work', async () => {
  let secretOperations = 0;
  const guardedSlots = defineSlotOperations({
    kmac256: async () => { secretOperations += 1; throw new Error('must not run'); },
    unwrapDek: async () => { secretOperations += 1; throw new Error('must not run'); },
    wrapDek: async () => { secretOperations += 1; throw new Error('must not run'); },
  });
  await assert.rejects(
    withReconstructedPlaintext(request({
      expectedEnvelopeRef: reference('envelope', '00'.repeat(64)),
      slotOperations: guardedSlots,
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED),
  );
  await assert.rejects(
    withReconstructedPlaintext(request({
      expectedPayloadRef: reference('immutable-payload', '00'.repeat(64)),
      slotOperations: guardedSlots,
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.FIXITY_FAILED),
  );
  assert.equal(secretOperations, 0);
});

test('wrong slot secret, rejected representation, denied release, and cancellation consume nothing', async () => {
  let consumed = 0;
  await assert.rejects(
    withReconstructedPlaintext(request({
      candidates: [{ slotId: kat.inputs.slotId, slotSecret: new Uint8Array(32) }],
      consume: () => { consumed += 1; },
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.RECONSTRUCTION_FAILED),
  );
  await assert.rejects(
    withReconstructedPlaintext(request({
      consume: () => { consumed += 1; },
      validateRepresentation: () => ({ valid: false }),
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.REPRESENTATION_INVALID),
  );
  await assert.rejects(
    withReconstructedPlaintext(request({
      authorizePlaintextRelease: () => false,
      consume: () => { consumed += 1; },
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.POLICY_INELIGIBLE),
  );
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    withReconstructedPlaintext(request({
      consume: () => { consumed += 1; },
      signal: controller.signal,
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.CANCELLED),
  );
  assert.equal(consumed, 0);
});

test('slot candidate resource exhaustion remains resource-limit and releases no plaintext', async () => {
  let consumed = 0;
  await assert.rejects(
    withReconstructedPlaintext(request({
      candidates: Array.from({ length: 65 }, (_, index) => absentCandidate(index)),
      consume: () => { consumed += 1; },
    })),
    reconstructionError(RECONSTRUCTION_ERROR_CODES.RESOURCE_LIMIT),
  );
  assert.equal(consumed, 0);
});
