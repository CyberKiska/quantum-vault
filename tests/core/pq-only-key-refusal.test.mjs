import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  V3_G0_APPROVAL_CLAIMS_FORMAT,
  V3_G0_AUTHORITY_POLICY_FORMAT,
  V3_G0_AUTHORITY_POLICY_PROFILE,
  createV3G0ApprovalEnvelope,
  v3G0AuthorityKeyRecord,
  verifyV3G0ApprovalSet,
} from '../../scripts/lib/v3-g0-approval.mjs';
import { V3_M1_DELTA_POLICY_DIGEST } from '../../scripts/lib/v3-g0-transition.mjs';
import { createNodeNativeV3MlDsa87VerificationProvider } from '../../src/core/crypto/v3/providers/node-native-ml-dsa.js';
import { createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { decapsulateNodeNativeV3MlKemSeed } from '../../src/core/crypto/v3/providers/node-native.js';
import { V3_ML_DSA_87_SIGNATURE_SUITE_ID } from '../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

// A classical key must never be accepted where a post-quantum key is expected, so each boundary that
// imports an asymmetric key is exercised with Ed25519 and X25519 keys generated here.
const classical = ['ed25519', 'x25519'].map((type) => generateKeyPairSync(type));
const CLAIMS = {
  authorityPolicySha3_512: '0'.repeat(128), decision: 'accept-g0-disabled', dispositionDigest: '2'.repeat(128),
  format: V3_G0_APPROVAL_CLAIMS_FORMAT, gate: 'G0', policySequence: 7, principal: 'principal:classical',
  purpose: 'Quantum Vault v3 G0 technical authorization', role: 'decision-owner',
  subjectReviewRevisionDigest: '1'.repeat(128),
  transitionContext: { acceptanceSnapshotDigest: '3'.repeat(128), groundworkBaselineDigest: '3'.repeat(128),
    m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST, preauthorizationReadinessDigest: '4'.repeat(128),
    privateReviewPacketDigest: '5'.repeat(128), successorPhase: 'm1-implementation' },
};
const sha3 = (bytes) => createHash('sha3-512').update(bytes).digest('hex');

test('G0 approval signing and authority records refuse classical keys', () => {
  for (const { publicKey, privateKey } of classical) {
    assert.throws(() => createV3G0ApprovalEnvelope({ claims: CLAIMS, keyId: `QV-KEYID-SHA3-512:${'0'.repeat(128)}`, privateKey }),
      /requires an ML-DSA-87 private key/);
    assert.throws(() => v3G0AuthorityKeyRecord({ publicKey }), /requires an ML-DSA-87 public key/);
  }
});

test('a G0 authority policy carrying a classical SPKI is rejected even with a matching key ID', () => {
  const { publicKey } = classical[0];
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const policy = {
    format: V3_G0_AUTHORITY_POLICY_FORMAT, gate: 'G0', policySequence: 1, profile: V3_G0_AUTHORITY_POLICY_PROFILE,
    principals: [{ id: 'principal:classical', roles: ['decision-owner'], keys: [{
      algorithm: 'ML-DSA-87', keyId: `QV-KEYID-SHA3-512:${sha3(spki)}`, publicKeyEncoding: 'spki-der-base64',
      publicKeyValue: Buffer.from(spki).toString('base64'), status: 'active', validFromSequence: 0, validThroughSequence: null,
    }] }],
    quorum: { decisionOwners: 1, independentReviewers: 1 }, status: 'active',
  };
  assert.throws(() => verifyV3G0ApprovalSet({
    dispositionDigest: '2'.repeat(128), envelopes: [], expectedAuthorityPolicyDigest: sha3(canonicalizeJsonToBytes(policy)),
    expectedTransitionContext: CLAIMS.transitionContext, policy, subjectReviewRevisionDigest: '1'.repeat(128),
  }), /is not an ML-DSA-87 public key/);
});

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
