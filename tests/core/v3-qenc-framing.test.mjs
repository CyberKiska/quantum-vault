import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import {
  V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES,
  V3_QENC_ERROR_CODES,
  V3QencError,
  encodeExploratoryV3EnvelopeFrame,
  encodeExploratoryV3PayloadFrame,
  readExploratoryV3EnvelopeFrame,
  readExploratoryV3PayloadFrame,
} from '../../src/core/crypto/v3/qenc/framing.js';

let digestProvider;
let kat;
let payloadBytes;
let envelopeBytes;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  kat = JSON.parse(await readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8'));
  payloadBytes = Uint8Array.from(Buffer.from(kat.expected.payloadFrameHex, 'hex'));
  envelopeBytes = Uint8Array.from(Buffer.from(kat.expected.envelopeFrameHex, 'hex'));
});

function qencError(code) {
  return (error) => error instanceof V3QencError
    && error.code === code
    && !error.message.includes(kat.inputs.dek)
    && !error.message.includes('plaintextHex');
}

function mutate(bytes, index, mask = 1) {
  const output = Uint8Array.from(bytes);
  output[index] ^= mask;
  return output;
}

test('bounded payload and envelope readers reproduce the exact ADR 009 KAT identities', () => {
  const payload = readExploratoryV3PayloadFrame({ bytes: payloadBytes, digestProvider });
  const envelope = readExploratoryV3EnvelopeFrame({ bytes: envelopeBytes, digestProvider });
  assert.equal(payload.reference.digestValue, kat.expected.payloadId);
  assert.equal(envelope.reference.digestValue, kat.expected.envelopeId);
  assert.equal(payload.header.plaintextLength, 42);
  assert.equal(payload.records.length, 1);
  assert.equal(toHex(payload.records[0].ciphertext), kat.expected.ciphertextHex);
  assert.equal(toHex(payload.records[0].tag), kat.expected.gcmTagHex);
  assert.deepEqual({
    conformingBytesEnabled: payload.conformingBytesEnabled,
    operationallyEnabled: payload.operationallyEnabled,
    productionEligible: payload.productionEligible,
    releaseEligible: payload.releaseEligible,
    status: payload.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
  assert.equal(envelope.document.slotSetTagVerified, false);
  assert.equal(envelope.document.unwrapEnabled, false);
});

test('frame encoders reproduce the exact KAT bytes without enabling a construction', () => {
  const parsedPayload = readExploratoryV3PayloadFrame({ bytes: payloadBytes, digestProvider });
  const encodedPayload = encodeExploratoryV3PayloadFrame({
    header: parsedPayload.header,
    records: parsedPayload.records,
  });
  assert.equal(toHex(encodedPayload), kat.expected.payloadFrameHex);

  const encodedEnvelope = encodeExploratoryV3EnvelopeFrame({
    envelopeBytes: envelopeBytes.subarray(12),
  });
  assert.equal(toHex(encodedEnvelope), kat.expected.envelopeFrameHex);
});

test('payload framing rejects magic, generation, reserved, count, length, truncation, and trailing tamper', () => {
  const mutations = [
    [mutate(payloadBytes, 0), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 5), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 7), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 11), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 15), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 23), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [payloadBytes.subarray(0, payloadBytes.length - 1), V3_QENC_ERROR_CODES.FORMAT_INVALID],
    [Uint8Array.from([...payloadBytes, 0]), V3_QENC_ERROR_CODES.FORMAT_INVALID],
  ];
  for (const [candidate, code] of mutations) {
    assert.throws(
      () => readExploratoryV3PayloadFrame({ bytes: candidate, digestProvider }),
      qencError(code),
    );
  }
});

test('envelope framing rejects outer and authenticated-document substitutions', () => {
  const mutations = [
    mutate(envelopeBytes, 0),
    mutate(envelopeBytes, 5),
    mutate(envelopeBytes, 7),
    mutate(envelopeBytes, 11),
    mutate(envelopeBytes, envelopeBytes.length - 1),
    envelopeBytes.subarray(0, envelopeBytes.length - 1),
    Uint8Array.from([...envelopeBytes, 0]),
  ];
  for (const candidate of mutations) {
    assert.throws(
      () => readExploratoryV3EnvelopeFrame({ bytes: candidate, digestProvider }),
      qencError(V3_QENC_ERROR_CODES.FORMAT_INVALID),
    );
  }
});

test('resource and cancellation checks happen before proportional parsing or identity work', () => {
  const oversized = new Uint8Array(V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES + 1);
  assert.throws(
    () => readExploratoryV3PayloadFrame({ bytes: oversized, digestProvider }),
    qencError(V3_QENC_ERROR_CODES.RESOURCE_LIMIT),
  );
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => readExploratoryV3PayloadFrame({
      bytes: payloadBytes,
      digestProvider,
      signal: controller.signal,
    }),
    qencError(V3_QENC_ERROR_CODES.CANCELLED),
  );
  assert.throws(
    () => readExploratoryV3EnvelopeFrame({
      bytes: envelopeBytes,
      digestProvider,
      signal: controller.signal,
    }),
    qencError(V3_QENC_ERROR_CODES.CANCELLED),
  );
});

test('payload outputs are defensive snapshots', () => {
  const input = Uint8Array.from(payloadBytes);
  const result = readExploratoryV3PayloadFrame({ bytes: input, digestProvider });
  input.fill(0);
  const first = result.bytes;
  first.fill(0);
  assert.equal(toHex(result.bytes), kat.expected.payloadFrameHex);
  result.records[0].ciphertext.fill(0);
  assert.notEqual(toHex(result.records[0].ciphertext), kat.expected.ciphertextHex,
    'record bytes are intentionally caller-owned ciphertext snapshots');
  assert.equal(toHex(result.bytes), kat.expected.payloadFrameHex,
    'mutating an exposed record cannot mutate the retained exact frame');
});
