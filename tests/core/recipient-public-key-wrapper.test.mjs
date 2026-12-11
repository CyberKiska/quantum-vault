import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

import { parseMlKem1024Spki } from '../../scripts/lib/ml-kem-key-profile.mjs';
import { decodeRecipientPublicKeySpki, encodeRecipientPublicKeySpki,
  RECIPIENT_PUBLIC_KEY_RAW_BYTES, RECIPIENT_PUBLIC_KEY_SPKI_BYTES }
  from '../../src/core/crypto/recipient-keys/public-key-wrapper.js';

const kat = JSON.parse(await readFile('docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json', 'utf8'));
const seed = Uint8Array.from(Buffer.from(kat.inputs.seedHex, 'hex'));
const raw = Uint8Array.from(ml_kem1024.keygen(seed).publicKey);

test('the committed key vector encodes to its recorded SubjectPublicKeyInfo and decodes back', () => {
  assert.equal(raw.length, RECIPIENT_PUBLIC_KEY_RAW_BYTES);
  const spki = encodeRecipientPublicKeySpki(raw);
  assert.equal(spki.length, RECIPIENT_PUBLIC_KEY_SPKI_BYTES);
  assert.equal(createHash('sha3-512').update(spki).digest('hex'), kat.expected.spkiSha3_512);
  assert.deepEqual(decodeRecipientPublicKeySpki(spki), raw);
  // The decoded key is a copy: wiping it must not touch the wrapper.
  decodeRecipientPublicKeySpki(spki).fill(0);
  assert.deepEqual(decodeRecipientPublicKeySpki(spki), raw);
});

test('the product wrapper agrees with the profile checker on this input and on every refusal', () => {
  const spki = encodeRecipientPublicKeySpki(raw);
  assert.deepEqual(parseMlKem1024Spki(spki), Buffer.from(raw));
  const bad = [
    spki.subarray(0, spki.length - 1), Uint8Array.from([...spki, 0]), new Uint8Array(0), raw,
    ...Array.from({ length: 22 }, (_, offset) => { const copy = Uint8Array.from(spki); copy[offset] ^= 1; return copy; }),
  ];
  for (const candidate of bad) {
    assert.throws(() => decodeRecipientPublicKeySpki(Uint8Array.from(candidate)), /./u);
    assert.throws(() => parseMlKem1024Spki(Uint8Array.from(candidate)), /./u);
  }
});

test('only complete minimal DER of the exact length is admitted; the key body is not interpreted here', () => {
  assert.throws(() => encodeRecipientPublicKeySpki(raw.subarray(0, 1567)), /./u);
  assert.throws(() => encodeRecipientPublicKeySpki(Uint8Array.from([...raw, 0])), /./u);
  assert.throws(() => decodeRecipientPublicKeySpki('not bytes'), /./u);
  // A wrapper of the right length and prefix carries any 1568 bytes; the sealed-carrier module rejects a
  // non-canonical key when its reference is derived.
  const arbitrary = new Uint8Array(RECIPIENT_PUBLIC_KEY_RAW_BYTES).fill(0xff);
  assert.deepEqual(decodeRecipientPublicKeySpki(encodeRecipientPublicKeySpki(arbitrary)), arbitrary);
});
