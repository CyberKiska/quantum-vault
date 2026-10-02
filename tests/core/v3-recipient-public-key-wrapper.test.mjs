import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

import { parseV3MlKem1024Spki } from '../../scripts/lib/v3-ml-kem-key-profile.mjs';
import { decodeExploratoryV3RecipientPublicKeySpki, encodeExploratoryV3RecipientPublicKeySpki,
  V3_RECIPIENT_PUBLIC_KEY_RAW_BYTES, V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES }
  from '../../src/core/crypto/v3/recipient-keys/public-key-wrapper.js';

const kat = JSON.parse(await readFile('docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json', 'utf8'));
const seed = Uint8Array.from(Buffer.from(kat.inputs.seedHex, 'hex'));
const raw = Uint8Array.from(ml_kem1024.keygen(seed).publicKey);

test('the committed key vector encodes to its recorded SubjectPublicKeyInfo and decodes back', () => {
  assert.equal(raw.length, V3_RECIPIENT_PUBLIC_KEY_RAW_BYTES);
  const spki = encodeExploratoryV3RecipientPublicKeySpki(raw);
  assert.equal(spki.length, V3_RECIPIENT_PUBLIC_KEY_SPKI_BYTES);
  assert.equal(createHash('sha3-512').update(spki).digest('hex'), kat.expected.spkiSha3_512);
  assert.deepEqual(decodeExploratoryV3RecipientPublicKeySpki(spki), raw);
  // The decoded key is a copy: wiping it must not touch the wrapper.
  decodeExploratoryV3RecipientPublicKeySpki(spki).fill(0);
  assert.deepEqual(decodeExploratoryV3RecipientPublicKeySpki(spki), raw);
});

test('the product wrapper agrees with the profile checker on this input and on every refusal', () => {
  const spki = encodeExploratoryV3RecipientPublicKeySpki(raw);
  assert.deepEqual(parseV3MlKem1024Spki(spki), Buffer.from(raw));
  const bad = [
    spki.subarray(0, spki.length - 1), Uint8Array.from([...spki, 0]), new Uint8Array(0), raw,
    ...Array.from({ length: 22 }, (_, offset) => { const copy = Uint8Array.from(spki); copy[offset] ^= 1; return copy; }),
  ];
  for (const candidate of bad) {
    assert.throws(() => decodeExploratoryV3RecipientPublicKeySpki(Uint8Array.from(candidate)), /./u);
    assert.throws(() => parseV3MlKem1024Spki(Uint8Array.from(candidate)), /./u);
  }
});

test('only complete minimal DER of the exact length is admitted; the key body is not interpreted here', () => {
  assert.throws(() => encodeExploratoryV3RecipientPublicKeySpki(raw.subarray(0, 1567)), /./u);
  assert.throws(() => encodeExploratoryV3RecipientPublicKeySpki(Uint8Array.from([...raw, 0])), /./u);
  assert.throws(() => decodeExploratoryV3RecipientPublicKeySpki('not bytes'), /./u);
  // A wrapper of the right length and prefix carries any 1568 bytes; the sealed-carrier module rejects a
  // non-canonical key when its reference is derived.
  const arbitrary = new Uint8Array(V3_RECIPIENT_PUBLIC_KEY_RAW_BYTES).fill(0xff);
  assert.deepEqual(decodeExploratoryV3RecipientPublicKeySpki(encodeExploratoryV3RecipientPublicKeySpki(arbitrary)), arbitrary);
});
