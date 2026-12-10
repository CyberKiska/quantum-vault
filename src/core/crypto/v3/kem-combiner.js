// Nonconforming candidate. No product dispatch calls this module.
import { concatBytes } from '../bytes.js';
import { canonicalizeJsonToBytes } from '../manifest/jcs.js';
import {
  compareV3TypedReferences, createExploratoryV3TypedReference, digestExploratoryV3HashFrame,
  encodeExploratoryCompositeKemFrame, V3_DIGEST_PURPOSES, validateV3TypedReference,
} from './digest-profile.js';
import { deriveExploratoryV3RecipientPublicKeyReference } from './m2/qvcs.js';

export const COMPOSITE_KEM_SUITE = 'QV-CAPSULE-ML-KEM-1024-HQC-5-KMAC256-AES-256-GCM-RECORDS-v1';
const sets = ['mlCiphertext', 'hqcCiphertext', 'mlKey', 'hqcKey', 'mlSecret', 'hqcSecret', 'context'];
const ctxFields = ['formatGeneration', 'suiteCode', 'carrierSalt', 'recipientKeyRef'];

function refuse() { throw new TypeError('invalid composite KEM input'); }

function record(value, fields) {
  if (!value || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) refuse();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== fields.length) refuse();
  return Object.fromEntries(fields.map(field => {
    if (!Object.hasOwn(descriptors, field) || !Object.hasOwn(descriptors[field], 'value')) refuse();
    return [field, descriptors[field].value];
  }));
}

function bytes(value, length) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length
    || !(value.buffer instanceof ArrayBuffer) || value.buffer.resizable) refuse();
  return value;
}

function keyRef(digestProvider, algorithm, encoding, material) {
  const purpose = V3_DIGEST_PURPOSES.publicKeyRef;
  const fields = ['QV-KEY-OBJECT-GENERATION-1', algorithm, encoding, material]
    .map((value, index) => ({ id: index + 1, type: index === 3 ? 'OCTETS' : 'ASCII_ID', value }));
  return createExploratoryV3TypedReference({ purpose, digest: digestExploratoryV3HashFrame({ digestProvider, fields, purpose }) });
}

function keyReferences(mlKey, hqcKey, digestProvider) {
  bytes(mlKey, 1568);
  bytes(hqcKey, 7237);
  if (hqcKey[7236] & 0xe0) refuse();
  const ml = deriveExploratoryV3RecipientPublicKeyReference({ publicKey: mlKey, digestProvider });
  const hqc = keyRef(digestProvider, 'HQC-5-SPEC-5.1-v1', 'HQC-5-SPEC-5.1-RAW-EK-v1', hqcKey);
  const recipient = keyRef(digestProvider, 'ML-KEM-1024-HQC-5-SPEC-5.1-v1', 'ML-KEM-1024-HQC-5-SPEC-5.1-RAW-EK-v1',
    concatBytes([mlKey, hqcKey]));
  return { ml, hqc, recipient };
}

export function compositeRecipientRef(mlKey, hqcKey, digestProvider) {
  return keyReferences(mlKey, hqcKey, digestProvider).recipient;
}

export async function combineCandidateKem(suiteId, fields, { digestProvider, kmac256 }) {
  if (suiteId !== COMPOSITE_KEM_SUITE) refuse();
  const { mlCiphertext, hqcCiphertext, mlKey, hqcKey, mlSecret, hqcSecret, context } = record(fields, sets);
  const { formatGeneration, suiteCode, carrierSalt, recipientKeyRef } = record(context, ctxFields);
  if (formatGeneration !== 3 || suiteCode !== 2 || typeof kmac256 !== 'function') refuse();
  bytes(carrierSalt, 32);
  bytes(mlCiphertext, 1568);
  bytes(hqcCiphertext, 14421);
  bytes(mlKey, 1568);
  bytes(hqcKey, 7237);
  bytes(mlSecret, 32);
  bytes(hqcSecret, 32);
  if ((hqcKey[7236] | hqcCiphertext[7204]) & 0xe0) refuse();
  const supplied = validateV3TypedReference(record(recipientKeyRef, ['digestAlgorithm', 'digestValue', 'objectType']));
  if (supplied.objectType !== 'public-key') refuse();
  const { recipient, ml, hqc } = keyReferences(mlKey, hqcKey, digestProvider);
  if (!compareV3TypedReferences(supplied, recipient)) refuse();
  const carrier = encodeExploratoryCompositeKemFrame('composite-kem-carrier-context/v1',
    [formatGeneration, suiteCode, carrierSalt, canonicalizeJsonToBytes(recipient)]);
  const fixedInfo = encodeExploratoryCompositeKemFrame('composite-kem-combiner/v1',
    [suiteId, mlCiphertext, hqcCiphertext, canonicalizeJsonToBytes(ml), canonicalizeJsonToBytes(hqc), carrier]);
  const input = concatBytes([Uint8Array.of(0, 0, 0, 1), mlSecret, hqcSecret, fixedInfo]);
  let output;
  try {
    output = await kmac256({ key: new Uint8Array(132), input,
      customization: new TextEncoder().encode('KDF'), outputBytes: 32 });
    return Uint8Array.from(bytes(output, 32));
  } finally {
    input.fill(0);
    if (output instanceof Uint8Array) output.fill(0);
  }
}
