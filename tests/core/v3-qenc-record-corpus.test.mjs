import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { fromHex, toHex } from '../../src/core/crypto/bytes.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { readExploratoryV3PayloadFrame } from '../../src/core/crypto/v3/qenc/framing.js';
import {
  V3_PAYLOAD_ERROR_CODES,
  V3PayloadError,
  defineExploratoryV3PayloadOperations,
  withExploratoryV3AuthenticatedPayload,
} from '../../src/core/crypto/v3/qenc/payload.js';

const CORPUS_DIRECTORY = 'docs/schema/corpus/v3/m2/qenc-records';
const te = new TextEncoder();
let corpus;
let digestProvider;

before(async () => {
  corpus = JSON.parse(await readFile(`${CORPUS_DIRECTORY}/index.json`, 'utf8'));
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

function expectedPlaintext(length) {
  return Uint8Array.from({ length }, (_, index) => (
    (197 * index + 29 * Math.floor(index / 256) + 0x53) & 0xff
  ));
}

function operations(observedAad, decryptCalls) {
  return defineExploratoryV3PayloadOperations({
    decryptRecord: async ({ aad, ciphertext, key, nonce, tag }) => {
      decryptCalls.count += 1;
      observedAad.push(toHex(aad));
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
    encryptRecord: async () => { throw new Error('corpus reader never encrypts'); },
    kmac256: ({ customization, input, key, outputBytes }) => Uint8Array.from(kmac256(key, input, {
      dkLen: outputBytes,
      personalization: te.encode(customization),
    })),
  });
}

function payloadRef(digestValue) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue,
    objectType: 'immutable-payload',
  };
}

test('immutable zero-length and two-record QENC bytes use identical per-record AAD', async () => {
  for (const vector of corpus.cases) {
    const frame = new Uint8Array(await readFile(`${CORPUS_DIRECTORY}/${vector.file}`));
    const observedAad = [];
    const decryptCalls = { count: 0 };
    let callbackCount = 0;
    const opened = await withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => true,
      consume: (plaintext) => {
        callbackCount += 1;
        assert.deepEqual(plaintext, expectedPlaintext(vector.plaintextLength));
        return vector.id;
      },
      dek: fromHex(corpus.inputs.dekHex),
      digestProvider,
      expectedPayloadRef: payloadRef(vector.payloadId),
      operations: operations(observedAad, decryptCalls),
      payloadFrame: frame,
      validateRepresentation: () => ({ valid: true }),
    });
    assert.equal(opened, vector.id);
    assert.equal(callbackCount, 1);
    assert.equal(decryptCalls.count, vector.recordLengths.length);
    assert.deepEqual(observedAad, vector.aadHex);
  }
});

test('immutable QENC tag negatives pin failure metadata and release no plaintext', async () => {
  for (const vector of corpus.negatives) {
    for (const field of [
      'allocationCeilingBytes',
      'expectedGcmDecryptCalls',
      'expectedPlaintextCallbackCount',
      'expectedProviderCallCount',
      'family',
      'firstFailingStage',
      'firstFailingSuborder',
      'internalErrorClass',
      'publicErrorClass',
      'treatment',
    ]) assert.ok(Object.hasOwn(vector, field), `${vector.id} missing ${field}`);
    assert.equal(vector.plaintextCallbackForbidden, true);
    assert.equal(vector.expectedPlaintextCallbackCount, 0);

    const frame = new Uint8Array(await readFile(`${CORPUS_DIRECTORY}/${vector.file}`));
    const parsed = readExploratoryV3PayloadFrame({ bytes: frame, digestProvider });
    const observedAad = [];
    const decryptCalls = { count: 0 };
    let callbackCount = 0;
    await assert.rejects(withExploratoryV3AuthenticatedPayload({
      authorizePlaintextRelease: () => { callbackCount += 1; return true; },
      consume: () => { callbackCount += 1; },
      dek: fromHex(corpus.inputs.dekHex),
      digestProvider,
      expectedPayloadRef: parsed.reference,
      operations: operations(observedAad, decryptCalls),
      payloadFrame: frame,
      validateRepresentation: () => { callbackCount += 1; return { valid: true }; },
    }), (error) => error instanceof V3PayloadError
      && error.code === V3_PAYLOAD_ERROR_CODES.PAYLOAD_AUTHENTICATION_FAILED);
    assert.equal(decryptCalls.count, vector.expectedGcmDecryptCalls);
    assert.equal(callbackCount, 0);
  }
});
