import { fromHex, timingSafeEqual } from '../../bytes.js';
import { requireUnsharedBytes } from '../m2/common.js';

// The public import wrapper of the ML-KEM-1024 key profile (ML-KEM-1024-RFC9935-SPKI-DER-v1): the
// SubjectPublicKeyInfo that `openssl pkey -pubout` writes, complete and minimal, wrapping the raw FIPS 203
// encapsulation key that is the key's identity. The wrapper is discarded after the bounds check; the raw
// key's own validation and reference derivation stay in the sealed-carrier module.
export const V3_RECIPIENT_PUBLIC_KEY_RAW_BYTES = 1_568;
export const V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES = 1_590;
const PREFIX = fromHex('30820632300b06096086480165030404030382062100');

export function encodeExploratoryV3RecipientPublicKeySpki(rawPublicKey) {
  requireUnsharedBytes(rawPublicKey, V3_RECIPIENT_PUBLIC_KEY_RAW_BYTES);
  const spki = new Uint8Array(V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES);
  spki.set(PREFIX);
  spki.set(rawPublicKey, PREFIX.byteLength);
  return spki;
}

export function decodeExploratoryV3RecipientPublicKeySpki(spki) {
  requireUnsharedBytes(spki, V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES);
  if (!timingSafeEqual(spki.subarray(0, PREFIX.byteLength), PREFIX)) throw new Error('unsupported public key wrapper');
  return spki.slice(PREFIX.byteLength);
}
