// Public, synthetic test only. Run with the repository's pinned Node from its root.
import * as crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import { V3_CORE_DIGEST_ALGORITHM_ID } from '../../../src/core/crypto/constants.js';
import { canonicalizeJsonToBytes } from '../../../src/core/crypto/manifest/jcs.js';
import { deriveExploratoryV3MlDsa87PublicKeyReference, V3_ML_DSA_87_SIGNATURE_SUITE_ID } from '../../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import { deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference, V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID } from '../../../src/core/crypto/v3/auth/slh-dsa-sha2-256s-key.js';
import { encodeExploratoryV3QsigVector } from '../../../src/core/crypto/v3/auth/qsig.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../../src/core/crypto/v3/providers/node-v3-plan.js';
import { createNodeNativeExploratoryDigestProvider } from '../../../src/core/crypto/v3/providers/node-native.js';

function ref(objectType, digestValue) {
  return { digestAlgorithm: V3_CORE_DIGEST_ALGORITHM_ID, digestValue, objectType };
}

export const target = ref('archive-state', '11'.repeat(64));
export const governance = ref('governance-root', '22'.repeat(64));

export function policyReference(policy) {
  // Experimental domain, never an authoritative V3 policy identifier.
  const digest = crypto.createHash('sha3-512')
    .update('QV-test-only-policy-ref/v1\0', 'ascii').update(canonicalizeJsonToBytes(policy)).digest('hex');
  return ref('archive-approval-policy', digest);
}

export function request(component, policyRef, targetRef, governanceRootRef) {
  return canonicalizeJsonToBytes({
    authorizationContext: { actionContextRef: null, governanceRootRef, policyRef },
    formatGeneration: 3, purpose: 'archive-state-approval', schema: 'quantum-vault-signature-input/v3',
    signatureSuite: component.signatureSuite, signerKeyRef: component.signerKeyRef,
    target: targetRef, version: 3,
  });
}

export async function createDigestProvider() {
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  return createNodeNativeExploratoryDigestProvider({ cryptoModule: crypto, resolved });
}

if (import.meta.main) {
  const digestProvider = await createDigestProvider();
  const suites = [
    { impl: ml_dsa87, code: 1, id: V3_ML_DSA_87_SIGNATURE_SUITE_ID, keyRef: deriveExploratoryV3MlDsa87PublicKeyReference },
    { impl: slh_dsa_sha2_256s, code: 2, id: V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID, keyRef: deriveExploratoryV3SlhDsaSha2_256sPublicKeyReference },
  ];
  // These intentionally public seeds must never identify a real signing key.
  const keys = suites.map(({ impl, code }) => impl.keygen(new Uint8Array(impl.lengths.seed).fill(code)));
  const components = suites.map(({ id, keyRef }, i) => ({
    signatureSuite: id, signerKeyRef: keyRef({ publicKeyBytes: keys[i].publicKey, digestProvider }).reference,
  }));
  const policy = {
    domain: 'QV-test-only-archive-coattestation', version: 1, epoch: 7, formatGeneration: 3,
    purpose: 'archive-state-approval', rule: 'ALL', components,
  };
  const policyRef = policyReference(policy);
  const carriersBase64 = suites.map(({ code, impl }, i) => {
    const signatureInputBytes = request(components[i], policyRef, target, governance);
    const signatureBytes = impl.sign(signatureInputBytes, keys[i].secretKey, { extraEntropy: false });
    keys[i].secretKey.fill(0);
    const carrier = encodeExploratoryV3QsigVector({
      suiteCode: code, signatureInputBytes, signatureBytes, embeddedPublicKeyBytes: keys[i].publicKey,
    });
    return Buffer.from(carrier).toString('base64');
  });
  process.stdout.write(JSON.stringify({ policy, carriersBase64 }, null, 2) + '\n');
}
