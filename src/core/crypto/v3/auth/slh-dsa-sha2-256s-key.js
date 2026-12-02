import { concatBytes, timingSafeEqual } from '../../bytes.js';
import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';

export const V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID = 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1';
export const V3_SLH_DSA_SHA2_256S_RAW_PUBLIC_KEY_ENCODING_ID = 'SLH-DSA-SHA2-256s-RAW-PK-v1';
export const V3_SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES = 64;
export const V3_SLH_DSA_SHA2_256S_SPKI_BYTES = 82;

const KEY_OBJECT_GENERATION = 'QV-KEY-OBJECT-GENERATION-1';
// id-slh-dsa-sha2-256s, absent parameters, and an exact 64-octet BIT STRING.
const SPKI_PREFIX = Uint8Array.of(
  0x30, 0x50, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
  0x65, 0x03, 0x04, 0x03, 0x18, 0x03, 0x41, 0x00,
);

export function validateExploratoryV3SlhDsaSha2_256sRawPublicKey(value) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)
    || value.byteLength !== V3_SLH_DSA_SHA2_256S_PUBLIC_KEY_BYTES) {
    throw new TypeError('SLH-DSA-SHA2-256s public key must be an unshared 64-byte Uint8Array');
  }
  return Uint8Array.from(value);
}

export function encodeExploratoryV3SlhDsaSha2_256sSpki(value) {
  return concatBytes([SPKI_PREFIX, validateExploratoryV3SlhDsaSha2_256sRawPublicKey(value)]);
}

export function parseExploratoryV3SlhDsaSha2_256sSpki(value) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)
    || value.byteLength !== V3_SLH_DSA_SHA2_256S_SPKI_BYTES
    || !timingSafeEqual(value.subarray(0, SPKI_PREFIX.byteLength), SPKI_PREFIX)) {
    throw new TypeError('SLH-DSA-SHA2-256s SubjectPublicKeyInfo is not the exact DER profile');
  }
  return validateExploratoryV3SlhDsaSha2_256sRawPublicKey(value.subarray(SPKI_PREFIX.byteLength));
}

export function deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference({ digestProvider, publicKeyBytes }) {
  const publicKey = validateExploratoryV3SlhDsaSha2_256sRawPublicKey(publicKeyBytes);
  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'ASCII_ID', value: KEY_OBJECT_GENERATION }),
    Object.freeze({ id: 2, type: 'ASCII_ID', value: V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID }),
    Object.freeze({ id: 3, type: 'ASCII_ID', value: V3_SLH_DSA_SHA2_256S_RAW_PUBLIC_KEY_ENCODING_ID }),
    Object.freeze({ id: 4, type: 'OCTETS', value: publicKey }),
  ]);
  const frame = encodeExploratoryV3HashFrame({ fields, purpose: V3_DIGEST_PURPOSES.publicKeyRef });
  const digest = digestExploratoryV3HashFrame({ digestProvider, fields, purpose: V3_DIGEST_PURPOSES.publicKeyRef });
  const reference = createExploratoryV3TypedReference({ digest, purpose: V3_DIGEST_PURPOSES.publicKeyRef });
  return Object.freeze({
    get digestBytes() { return Uint8Array.from(digest); },
    get frameBytes() { return Uint8Array.from(frame); },
    reference,
    status: 'exploratory-disabled',
  });
}
