import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';
import {
  PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES,
  QENC_ERROR_CODES,
  QencError,
  encodeEnvelopeFrame,
  encodePayloadFrame,
  readEnvelopeFrame,
  readPayloadFrame,
} from '../../src/core/crypto/qenc/framing.js';

let digestProvider;
let kat;
let payloadBytes;
let envelopeBytes;

before(async () => {
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledDigestProvider({ resolved });
  kat = JSON.parse(await readFile('docs/schema/corpus/v3/crypto-suite/composition.kat.json', 'utf8'));
  payloadBytes = Uint8Array.from(Buffer.from(kat.expected.payloadFrameHex, 'hex'));
  envelopeBytes = Uint8Array.from(Buffer.from(kat.expected.envelopeFrameHex, 'hex'));
});

function qencError(code) {
  return (error) => error instanceof QencError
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
  const payload = readPayloadFrame({ bytes: payloadBytes, digestProvider });
  const envelope = readEnvelopeFrame({ bytes: envelopeBytes, digestProvider });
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
  const parsedPayload = readPayloadFrame({ bytes: payloadBytes, digestProvider });
  const encodedPayload = encodePayloadFrame({
    header: parsedPayload.header,
    records: parsedPayload.records,
  });
  assert.equal(toHex(encodedPayload), kat.expected.payloadFrameHex);

  const encodedEnvelope = encodeEnvelopeFrame({
    envelopeBytes: envelopeBytes.subarray(12),
  });
  assert.equal(toHex(encodedEnvelope), kat.expected.envelopeFrameHex);
});

test('payload framing rejects magic, generation, reserved, count, length, truncation, and trailing tamper', () => {
  const mutations = [
    [mutate(payloadBytes, 0), QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 5), QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 7), QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 11), QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 15), QENC_ERROR_CODES.FORMAT_INVALID],
    [mutate(payloadBytes, 23), QENC_ERROR_CODES.FORMAT_INVALID],
    [payloadBytes.subarray(0, payloadBytes.length - 1), QENC_ERROR_CODES.FORMAT_INVALID],
    [Uint8Array.from([...payloadBytes, 0]), QENC_ERROR_CODES.FORMAT_INVALID],
  ];
  for (const [candidate, code] of mutations) {
    assert.throws(
      () => readPayloadFrame({ bytes: candidate, digestProvider }),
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
      () => readEnvelopeFrame({ bytes: candidate, digestProvider }),
      qencError(QENC_ERROR_CODES.FORMAT_INVALID),
    );
  }
});

test('resource and cancellation checks happen before proportional parsing or identity work', () => {
  const oversized = new Uint8Array(PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES + 1);
  assert.throws(
    () => readPayloadFrame({ bytes: oversized, digestProvider }),
    qencError(QENC_ERROR_CODES.RESOURCE_LIMIT),
  );
  const controller = new AbortController();
  controller.abort();
  assert.throws(
    () => readPayloadFrame({
      bytes: payloadBytes,
      digestProvider,
      signal: controller.signal,
    }),
    qencError(QENC_ERROR_CODES.CANCELLED),
  );
  assert.throws(
    () => readEnvelopeFrame({
      bytes: envelopeBytes,
      digestProvider,
      signal: controller.signal,
    }),
    qencError(QENC_ERROR_CODES.CANCELLED),
  );
});

test('payload outputs are defensive snapshots', () => {
  const input = Uint8Array.from(payloadBytes);
  const result = readPayloadFrame({ bytes: input, digestProvider });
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
