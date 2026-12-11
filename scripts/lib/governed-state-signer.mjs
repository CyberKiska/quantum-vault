import * as crypto from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { readArchiveState } from '../../src/core/crypto/archive-objects/archive-state.js';
import { readSignatureInput, SIGNATURE_INPUT_SCHEMA } from '../../src/core/crypto/archive-objects/signature-input.js';
import { encodeQsigVector, QSIG_SUITE_CODE_ML_DSA_87_PURE, QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE } from '../../src/core/crypto/auth/qsig.js';
import { deriveMlDsa87PublicKeyReference, parseMlDsa87Spki, ML_DSA_87_SIGNATURE_SUITE_ID } from '../../src/core/crypto/auth/ml-dsa-87-key.js';
import { deriveSlhDsaSha2_256sPublicKeyReference, parseSlhDsaSha2_256sSpki, SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID } from '../../src/core/crypto/auth/slh-dsa-sha2-256s-key.js';
import { compareTypedReferences } from '../../src/core/crypto/digest-profile.js';
import { createNodeNativeDigestProvider } from '../../src/core/crypto/providers/node-native.js';
import { buildNodeSymmetricPlan } from '../../src/core/crypto/providers/node-plan.js';
import { assertQualifiedFixtureRuntime } from './qualified-runtime.mjs';

const SUITES = new Map([
  [ML_DSA_87_SIGNATURE_SUITE_ID, {
    type: 'ml-dsa-87', code: QSIG_SUITE_CODE_ML_DSA_87_PURE,
    parse: parseMlDsa87Spki, derive: deriveMlDsa87PublicKeyReference,
  }],
  [SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID, {
    type: 'slh-dsa-sha2-256s', code: QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    parse: parseSlhDsaSha2_256sSpki, derive: deriveSlhDsaSha2_256sPublicKeyReference,
  }],
]);

// Engineering-only entry point. The kit never selects this signer.
export async function openGovernedStateSigner(profile) {
  if (profile !== 'QV-GOVERNED-STATE-SIGNER-EXPERIMENT-v1') throw new Error('signing profile unavailable');
  assertQualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const resolved = await buildNodeSymmetricPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  const digestProvider = createNodeNativeDigestProvider({ cryptoModule: crypto, resolved });
  return function signState({ stateBytes, expectedStateRef, expectedGovernanceRootRef, expectedPolicyRef,
    signatureSuite, expectedSignerRef, privateKey }) {
    const suite = SUITES.get(signatureSuite);
    if (!suite || !(privateKey instanceof crypto.KeyObject) || privateKey.type !== 'private'
      || privateKey.asymmetricKeyType !== suite.type) throw new Error('signing key or suite mismatch');
    const state = readArchiveState({ bytes: stateBytes, digestProvider });
    const { governanceRootRef, archiveApprovalPolicyRef: policyRef } = state.value;
    if (!policyRef || !governanceRootRef || !compareTypedReferences(state.reference, expectedStateRef)
      || !compareTypedReferences(governanceRootRef, expectedGovernanceRootRef)
      || !compareTypedReferences(policyRef, expectedPolicyRef)) throw new Error('governed state or policy pin mismatch');
    const key = crypto.createPublicKey(privateKey);
    const publicKeyBytes = suite.parse(key.export({ format: 'der', type: 'spki' }));
    const signerKeyRef = suite.derive({ publicKeyBytes, digestProvider }).reference;
    if (!compareTypedReferences(signerKeyRef, expectedSignerRef)) throw new Error('signer pin mismatch');
    const message = canonicalizeJsonToBytes({
      authorizationContext: { actionContextRef: null, governanceRootRef, policyRef }, formatGeneration: 3,
      purpose: 'archive-state-approval', schema: SIGNATURE_INPUT_SCHEMA, signatureSuite,
      signerKeyRef, target: state.reference, version: 3,
    });
    readSignatureInput({ bytes: message, digestProvider });
    const context = Buffer.alloc(0);
    const signatureBytes = crypto.sign(null, message, { key: privateKey, context });
    if (!crypto.verify(null, message, { key, context }, signatureBytes)) throw new Error('signer self-check failed');
    return encodeQsigVector({ suiteCode: suite.code, signatureBytes, signatureInputBytes: message });
  };
}
