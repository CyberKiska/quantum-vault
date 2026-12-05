import * as crypto from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { readExploratoryV3ArchiveState } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { readExploratoryV3SignatureInput, V3_SIGNATURE_INPUT_SCHEMA } from '../../src/core/crypto/v3/archive-objects/signature-input.js';
import { encodeExploratoryV3QsigVector, V3_QSIG_SUITE_CODE_ML_DSA_87_PURE, V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE } from '../../src/core/crypto/v3/auth/qsig.js';
import { deriveExploratoryV3MlDsa87PublicKeyReference, parseExploratoryV3MlDsa87Spki, V3_ML_DSA_87_SIGNATURE_SUITE_ID } from '../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import { deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference, parseExploratoryV3SlhDsaSha2_256sSpki, V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID } from '../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { compareV3TypedReferences } from '../../src/core/crypto/v3/digest-profile.js';
import { createNodeNativeExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../src/core/crypto/v3/providers/node-v3-plan.js';
import { assertV3M2QualifiedFixtureRuntime } from './v3-m2-qualified-runtime.mjs';

const SUITES = new Map([
  [V3_ML_DSA_87_SIGNATURE_SUITE_ID, {
    type: 'ml-dsa-87', code: V3_QSIG_SUITE_CODE_ML_DSA_87_PURE,
    parse: parseExploratoryV3MlDsa87Spki, derive: deriveExploratoryV3MlDsa87PublicKeyReference,
  }],
  [V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID, {
    type: 'slh-dsa-sha2-256s', code: V3_QSIG_SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
    parse: parseExploratoryV3SlhDsaSha2_256sSpki, derive: deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference,
  }],
]);

// Engineering-only entry point. The kit never selects this signer.
export async function openGovernedStateSigner(profile) {
  if (profile !== 'QV-GOVERNED-STATE-SIGNER-EXPERIMENT-v1') throw new Error('signing profile unavailable');
  assertV3M2QualifiedFixtureRuntime({ node: process.version, openssl: process.versions.openssl });
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  const digestProvider = createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
  return function signState({ stateBytes, expectedStateRef, expectedGovernanceRootRef, expectedPolicyRef,
    signatureSuite, expectedSignerRef, privateKey }) {
    const suite = SUITES.get(signatureSuite);
    if (!suite || !(privateKey instanceof crypto.KeyObject) || privateKey.type !== 'private'
      || privateKey.asymmetricKeyType !== suite.type) throw new Error('signing key or suite mismatch');
    const state = readExploratoryV3ArchiveState({ bytes: stateBytes, digestProvider });
    const { governanceRootRef, archiveApprovalPolicyRef: policyRef } = state.value;
    if (!policyRef || !governanceRootRef || !compareV3TypedReferences(state.reference, expectedStateRef)
      || !compareV3TypedReferences(governanceRootRef, expectedGovernanceRootRef)
      || !compareV3TypedReferences(policyRef, expectedPolicyRef)) throw new Error('governed state or policy pin mismatch');
    const key = crypto.createPublicKey(privateKey);
    const publicKeyBytes = suite.parse(key.export({ format: 'der', type: 'spki' }));
    const signerKeyRef = suite.derive({ publicKeyBytes, digestProvider }).reference;
    if (!compareV3TypedReferences(signerKeyRef, expectedSignerRef)) throw new Error('signer pin mismatch');
    const message = canonicalizeJsonToBytes({
      authorizationContext: { actionContextRef: null, governanceRootRef, policyRef }, formatGeneration: 3,
      purpose: 'archive-state-approval', schema: V3_SIGNATURE_INPUT_SCHEMA, signatureSuite,
      signerKeyRef, target: state.reference, version: 3,
    });
    readExploratoryV3SignatureInput({ bytes: message, digestProvider });
    const context = Buffer.alloc(0);
    const signatureBytes = crypto.sign(null, message, { key: privateKey, context });
    if (!crypto.verify(null, message, { key, context }, signatureBytes)) throw new Error('signer self-check failed');
    return encodeExploratoryV3QsigVector({ suiteCode: suite.code, signatureBytes, signatureInputBytes: message });
  };
}
