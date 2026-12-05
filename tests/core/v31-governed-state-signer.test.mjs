import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { parseExploratoryV3MlDsa87Spki, deriveExploratoryV3MlDsa87PublicKeyReference } from '../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import { parseExploratoryV3SlhDsaSha2_256sSpki, deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference } from '../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { inspectExploratoryV3Qsig } from '../../src/core/crypto/v3/auth/qsig.js';
import { createNodeNativeV3SlhDsaSha2_256sVerificationProvider } from '../../src/core/crypto/v3/providers/node-native-slh-dsa.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../src/core/crypto/v3/providers/node-v3-plan.js';
import { openGovernedStateSigner } from '../../scripts/lib/v31-governed-state-signer.mjs';
import { isV3M2QualifiedFixtureRuntime } from '../../scripts/lib/v3-m2-qualified-runtime.mjs';

const skip = !isV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
const profile = 'QV-GOVERNED-STATE-SIGNER-EXPERIMENT-v1';
const ref = (objectType, digit) => ({ objectType, digestAlgorithm: 'QV-DIGEST-SHA3-512-v1', digestValue: digit.repeat(128) });
const slhId = 'SLH-DSA-SHA2-256s-FIPS205-PURE-v1';

test('official NIST randomized external pure ACVP case verifies in Node and Noble', { skip }, async () => {
  const v = JSON.parse(await readFile('tests/fixtures/archive-agility/slh-dsa-acvp-tc510.json'));
  const message = Buffer.from(v.messageHex, 'hex');
  const publicKey = Buffer.from(v.publicKeyHex, 'hex');
  const signature = Buffer.from(v.signatureHex, 'hex');
  const verifier = createNodeNativeV3SlhDsaSha2_256sVerificationProvider({ cryptoModule: crypto });
  const args = { message, publicKey, signature, context: Buffer.alloc(0), suiteId: slhId };
  assert.equal(v.deterministic, false);
  assert.equal(v.contextHex, '');
  assert.equal(await verifier.verify(args), true);
  assert.equal(slh_dsa_sha2_256s.verify(signature, message, publicKey), true);
  message[0] ^= 1;
  assert.equal(await verifier.verify(args), false);
});

test('both detached signers bind the exact governed state, authority and independent key pins', { skip }, async () => {
  const signState = await openGovernedStateSigner(profile);
  await assert.rejects(openGovernedStateSigner(''), /profile/);
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  const digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
  const { source } = JSON.parse(await readFile('docs/schema/corpus/v3/preimages/stateId.source.json'));
  const governanceRootRef = ref('governance-root', 'a');
  const policyRef = ref('archive-approval-policy', 'b');
  const stateBytes = canonicalizeJsonToBytes({ ...source, archiveApprovalPolicyRef: policyRef,
    governanceRootRef, operatingProfileId: 'QV-OPERATING-AUDITED-ARCHIVE-v1' });
  const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider });
  for (const [keyType, signatureSuite, parse, derive] of [
    ['ml-dsa-87', 'ML-DSA-87-FIPS204-PURE-v1', parseExploratoryV3MlDsa87Spki, deriveExploratoryV3MlDsa87PublicKeyReference],
    ['slh-dsa-sha2-256s', slhId, parseExploratoryV3SlhDsaSha2_256sSpki, deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference],
  ]) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync(keyType);
    const publicKeyBytes = parse(publicKey.export({ format: 'der', type: 'spki' }));
    const expectedSignerRef = derive({ digestProvider, publicKeyBytes }).reference;
    const args = { stateBytes, expectedStateRef: state.reference, expectedPolicyRef: policyRef,
      expectedGovernanceRootRef: governanceRootRef, privateKey, expectedSignerRef, signatureSuite };
    for (const changes of [
      { expectedStateRef: ref('archive-state', 'd') }, { expectedGovernanceRootRef: ref('governance-root', 'd') },
      { expectedPolicyRef: ref('archive-approval-policy', 'd') }, { expectedSignerRef: ref('public-key', 'd') },
      { signatureSuite: 'unavailable' }, { privateKey: publicKey }, { stateBytes: canonicalizeJsonToBytes(source) },
    ]) assert.throws(() => signState({ ...args, ...changes }));
    const response = signState(args);
    const inspected = inspectExploratoryV3Qsig({ bytes: response, digestProvider });
    assert.equal(inspected.embeddedPublicKeyBytes, null);
    assert.equal(inspected.signatureInput.value.purpose, 'archive-state-approval');
    assert.deepEqual({ ...inspected.signatureInput.value.target }, state.reference);
    assert.ok(crypto.verify(null, inspected.signatureInputBytes, { key: publicKey, context: Buffer.alloc(0) }, inspected.signatureBytes));
    if (signatureSuite === slhId) {
      assert.ok(slh_dsa_sha2_256s.verify(inspected.signatureBytes, inspected.signatureInputBytes, publicKeyBytes));
      assert.notDeepEqual(signState(args), response);
    }
  }
});
