import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { combineCandidateKem, compositeRecipientRef, COMPOSITE_KEM_SUITE } from '../../../src/core/crypto/v3/kem-combiner.js';
import {
  createNodeNativeExploratoryDigestProvider, decapsulateNodeNativeV3MlKemSeed,
  expandNodeNativeV3MlKemSeed,
} from '../../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../../src/core/crypto/v3/providers/node-v3-plan.js';

export const cases = ['base', 'ml-secret', 'hqc-secret', 'ml-ciphertext', 'hqc-ciphertext',
  'ml-key', 'hqc-key', 'carrier-salt', 'both-ciphertexts'];
const bytes = (length, offset) => Uint8Array.from({ length }, (_, i) => (offset + i) & 0xff);
const hex = value => Buffer.from(value).toString('hex');
const sha3 = value => crypto.createHash('sha3-512').update(value).digest('hex');

export async function fixture() {
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  const digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
  const seed = bytes(64, 0);
  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, bytes(32, 0xa0));
  assert.deepEqual(ml_kem1024.decapsulate(cipherText, secretKey), sharedSecret);
  secretKey.fill(0);
  assert.deepEqual(expandNodeNativeV3MlKemSeed({ seed, cryptoModule: crypto }).publicKey, publicKey);
  assert.deepEqual(decapsulateNodeNativeV3MlKemSeed({ seed, ciphertext: cipherText, cryptoModule: crypto }), sharedSecret);
  const hqcKey = bytes(7237, 0x23);
  hqcKey[7236] &= 0x1f;
  const hqcCiphertext = bytes(14421, 0x41);
  hqcCiphertext[7204] &= 0x1f;
  return { digestProvider, base: { mlKey: publicKey, mlSecret: sharedSecret, mlCiphertext: cipherText,
    hqcKey, hqcSecret: bytes(32, 0x51), hqcCiphertext, context: { formatGeneration: 3, suiteCode: 2,
      carrierSalt: bytes(32, 0x61), recipientKeyRef: compositeRecipientRef(publicKey, hqcKey, digestProvider) } } };
}

export const nativeKmac = async ({ key, input, customization, outputBytes }) => {
  const subtle = crypto.webcrypto.subtle;
  const handle = await subtle.importKey('raw-secret', key, 'KMAC256', false, ['sign']);
  return new Uint8Array(await subtle.sign({ name: 'KMAC256', outputLength: outputBytes * 8, customization }, handle, input));
};

export const nobleKmac = ({ key, input, customization, outputBytes }) =>
  kmac256(key, input, { dkLen: outputBytes, personalization: customization });

export async function generate(kmac = nativeKmac) {
  const { digestProvider, base } = await fixture();
  const outputs = {};
  for (const name of cases) {
    const f = structuredClone(base);
    if (name === 'ml-secret') f.mlSecret[0] ^= 1;
    if (name === 'hqc-secret') f.hqcSecret[0] ^= 1;
    if (name === 'ml-ciphertext' || name === 'both-ciphertexts') f.mlCiphertext[0] ^= 1;
    if (name === 'hqc-ciphertext' || name === 'both-ciphertexts') f.hqcCiphertext[0] ^= 1;
    if (name === 'ml-key') f.mlKey[1567] ^= 1;
    if (name === 'hqc-key') f.hqcKey[0] ^= 1;
    if (name === 'carrier-salt') f.context.carrierSalt[0] ^= 1;
    f.context.recipientKeyRef = compositeRecipientRef(f.mlKey, f.hqcKey, digestProvider);
    outputs[name] = hex(await combineCandidateKem(COMPOSITE_KEM_SUITE, f, { digestProvider, kmac256: kmac }));
  }
  return { format: 'qv-composite-kem-kat/v1', suiteId: COMPOSITE_KEM_SUITE,
    fixture: 'test-only-seeded-ml-kem-1024-and-synthetic-hqc5-v1',
    mlPublicKeySha3_512: sha3(base.mlKey), mlCiphertextSha3_512: sha3(base.mlCiphertext), cases: outputs };
}

if (import.meta.main) {
  const record = await generate();
  assert.deepEqual(await generate(nobleKmac), record);
  await writeFile(new URL('./kat.json', import.meta.url), JSON.stringify(record, null, 2) + '\n');
}
