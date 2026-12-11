import { validateTypedReference } from '../../crypto/digest-profile.js';

// A display aid for comparing a public key out of band, never an identifier or an authentication
// (contract 9.1): the first 128 bits of the key reference digest in eight groups of four hex digits.
export function fingerprintPublicKeyReference(reference) {
  const value = validateTypedReference(reference);
  if (value.objectType !== 'public-key') throw new TypeError('public key reference required');
  return value.digestValue.slice(0, 32).match(/.{4}/g).join('-');
}
