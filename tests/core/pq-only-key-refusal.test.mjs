import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createNodeNativeV3MlDsa87VerificationProvider } from '../../src/core/crypto/v3/providers/node-native-ml-dsa.js';
import { createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { decapsulateNodeNativeV3MlKemSeed } from '../../src/core/crypto/v3/providers/node-native.js';
import { V3_ML_DSA_87_SIGNATURE_SUITE_ID } from '../../src/core/crypto/v3/auth/ml-dsa-87-key.js';

// A classical key must never be accepted where a post-quantum key is expected, so each boundary that
// imports an asymmetric key is exercised with Ed25519 and X25519 keys generated here.
const classical = ['ed25519', 'x25519'].map((type) => generateKeyPairSync(type));
test('native providers refuse a classical key object substituted for the post-quantum key', async () => {
  const [{ publicKey: edPublic }, { privateKey: xPrivate }] = classical;
  const mlDsaPublic = nodeCrypto.createPublicKey(generateKeyPairSync('ml-dsa-87').privateKey)
    .export({ format: 'der', type: 'spki' }).subarray(-2592);
  const swapped = { ...nodeCrypto, createPublicKey: () => edPublic, createPrivateKey: () => xPrivate };
  await assert.rejects(createNodeNativeV3MlDsa87VerificationProvider({ cryptoModule: swapped }).verify({
    context: new Uint8Array(), message: new Uint8Array(1), publicKey: new Uint8Array(mlDsaPublic),
    signature: new Uint8Array(4627), suiteId: V3_ML_DSA_87_SIGNATURE_SUITE_ID }), /wrong signature key type/);
  assert.throws(() => decapsulateNodeNativeV3MlKemSeed({ cryptoModule: swapped, ciphertext: new Uint8Array(1568),
    seed: new Uint8Array(64) }), /wrong KEM key type/);
  assert.equal(typeof createNodeNativeV3SlhDsaSha2_256sVerificationProvider({ cryptoModule: swapped }).verify, 'function');
});
