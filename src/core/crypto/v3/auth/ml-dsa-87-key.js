import { concatBytes, timingSafeEqual } from '../../bytes.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';

export const V3_ML_DSA_87_KEY_OBJECT_GENERATION = 'QV-KEY-OBJECT-GENERATION-1';
export const V3_ML_DSA_87_SIGNATURE_SUITE_ID = 'ML-DSA-87-FIPS204-PURE-v1';
export const V3_ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID = 'ML-DSA-87-RAW-PK-v1';
export const V3_ML_DSA_87_SPKI_ENCODING_ID = 'ML-DSA-87-RFC9881-SPKI-DER-v1';
export const V3_ML_DSA_87_PUBLIC_KEY_BYTES = 2_592;
export const V3_ML_DSA_87_SPKI_BYTES = 2_614;

const SPKI_PREFIX = Uint8Array.of(
  0x30, 0x82, 0x0a, 0x32,
  0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
  0x03, 0x82, 0x0a, 0x21, 0x00,
);

function snapshotBytes(value, expectedLength, label) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)
    || value.byteLength !== expectedLength) {
    throw new TypeError(`${label} must be an unshared ${expectedLength}-byte Uint8Array`);
  }
  return Uint8Array.from(value);
}

export function validateExploratoryV3MlDsa87RawPublicKey(value) {
  return snapshotBytes(value, V3_ML_DSA_87_PUBLIC_KEY_BYTES, 'ML-DSA-87 public key');
}

export function encodeExploratoryV3MlDsa87Spki(value) {
  const publicKey = validateExploratoryV3MlDsa87RawPublicKey(value);
  return concatBytes([SPKI_PREFIX, publicKey]);
}

export function parseExploratoryV3MlDsa87Spki(value) {
  const spki = snapshotBytes(value, V3_ML_DSA_87_SPKI_BYTES, 'ML-DSA-87 SubjectPublicKeyInfo');
  if (!timingSafeEqual(spki.subarray(0, SPKI_PREFIX.byteLength), SPKI_PREFIX)) {
    throw new TypeError('ML-DSA-87 SubjectPublicKeyInfo is not the exact RFC 9881 DER profile');
  }
  return validateExploratoryV3MlDsa87RawPublicKey(spki.subarray(SPKI_PREFIX.byteLength));
}

export function normalizeExploratoryV3MlDsa87PublicKey({ bytes, encodingId }) {
  if (encodingId === V3_ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID) {
    return validateExploratoryV3MlDsa87RawPublicKey(bytes);
  }
  if (encodingId === V3_ML_DSA_87_SPKI_ENCODING_ID) {
    return parseExploratoryV3MlDsa87Spki(bytes);
  }
  throw new TypeError('ML-DSA-87 public-key encoding is unsupported');
}

export function deriveExploratoryV3MlDsa87PublicKeyReference({
  digestProvider,
  publicKeyBytes,
}) {
  const canonicalPublicKeyBytes = validateExploratoryV3MlDsa87RawPublicKey(publicKeyBytes);
  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'ASCII_ID', value: V3_ML_DSA_87_KEY_OBJECT_GENERATION }),
    Object.freeze({ id: 2, type: 'ASCII_ID', value: V3_ML_DSA_87_SIGNATURE_SUITE_ID }),
    Object.freeze({ id: 3, type: 'ASCII_ID', value: V3_ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID }),
    Object.freeze({ id: 4, type: 'OCTETS', value: canonicalPublicKeyBytes }),
  ]);
  const frameBytes = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  const digestBytes = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  const reference = createExploratoryV3TypedReference({
    digest: digestBytes,
    purpose: V3_DIGEST_PURPOSES.publicKeyRef,
  });
  const frameSnapshot = Uint8Array.from(frameBytes);
  const digestSnapshot = Uint8Array.from(digestBytes);
  return Object.freeze({
    get digestBytes() { return Uint8Array.from(digestSnapshot); },
    get frameBytes() { return Uint8Array.from(frameSnapshot); },
    reference,
    status: 'exploratory-disabled',
  });
}
