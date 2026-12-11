import { readFile, writeFile } from 'node:fs/promises';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import * as crypto from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../../src/core/crypto/manifest/jcs.js';
import { V3_COMPOSITE_SIGNATURE_SUITE_ID, V3_SIGNATURE_SUITE_ID } from '../../../src/core/crypto/v3/archive-objects/signature-input.js';
import { deriveExploratoryV3MlDsa87PublicKeyReference } from '../../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import { compositeSignerReferences, encodeExploratoryV3QsigVector } from '../../../src/core/crypto/v3/auth/qsig.js';
import { createNodeNativeExploratoryDigestProvider } from '../../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../../src/core/crypto/v3/providers/node-v3-plan.js';

export const candidateSuiteId = V3_COMPOSITE_SIGNATURE_SUITE_ID;
export const vectorUrl = new URL('./noble.qsig', import.meta.url);
export const suite1Url = new URL('./ml-dsa.qsig', import.meta.url);
const algorithms = [ml_dsa87, slh_dsa_sha2_256s];
const seed = length => Uint8Array.from({ length }, (_, i) => i);
export async function digest() {
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  return createNodeNativeExploratoryDigestProvider({ resolved, cryptoModule: crypto });
}

async function receiptInput(signatureSuite, signerKeyRef, componentRefs) {
  const { record } = JSON.parse(await readFile(new URL('../../../docs/schema/corpus/v3/m2/personal-reshare/receipt.json', import.meta.url)));
  record.profile = 'QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1';
  return canonicalizeJsonToBytes({
    authorizationContext: { actionContextRef: null, governanceRootRef: null, policyRef: null },
    continuityRecord: record, ...(componentRefs ? { componentSignerKeyRefs: componentRefs } : {}), formatGeneration: 3,
    purpose: 'personal-reshare-continuity', schema: 'quantum-vault-signature-input/v3', signatureSuite, signerKeyRef,
    target: record.successor.cohortRef, version: 3,
  });
}

export async function generate() {
  const digestProvider = await digest();
  const keys = [ml_dsa87.keygen(seed(32)), slh_dsa_sha2_256s.keygen(seed(96))];
  try {
    const raw = Buffer.concat(keys.map(k => k.publicKey));
    const refs = compositeSignerReferences({ publicKeyBytes: raw, digestProvider });
    const signatureInputBytes = await receiptInput(candidateSuiteId, refs.reference, refs.componentRefs);
    const sigs = algorithms.map((alg, i) => alg.sign(signatureInputBytes, keys[i].secretKey, { extraEntropy: false }));
    return encodeExploratoryV3QsigVector({ candidateSuiteId, suiteCode: 3, embeddedPublicKeyBytes: raw,
      signatureBytes: Buffer.concat(sigs), signatureInputBytes });
  } finally { for (const key of keys) key.secretKey.fill(0); }
}

// Suite 1 (ML-DSA-87 alone) is the receipt `reshare` writes by default.
export async function generateSuite1() {
  const digestProvider = await digest();
  const key = ml_dsa87.keygen(seed(32));
  try {
    const { reference } = deriveExploratoryV3MlDsa87PublicKeyReference({ digestProvider, publicKeyBytes: key.publicKey });
    const signatureInputBytes = await receiptInput(V3_SIGNATURE_SUITE_ID, reference, null);
    return encodeExploratoryV3QsigVector({ candidateSuiteId: V3_SIGNATURE_SUITE_ID, suiteCode: 1,
      embeddedPublicKeyBytes: key.publicKey, signatureInputBytes,
      signatureBytes: ml_dsa87.sign(signatureInputBytes, key.secretKey, { extraEntropy: false }) });
  } finally { key.secretKey.fill(0); }
}

export function syntheticNativeKeys() {
  const slh = slh_dsa_sha2_256s.keygen(seed(96));
  const encoded = [Buffer.concat([Buffer.from('3034020100300b060960864801650304031304228020', 'hex'), seed(32)]),
    Buffer.concat([Buffer.from('308193020100300b0609608648016503040318048180', 'hex'), slh.secretKey])];
  try { return encoded.map(key => crypto.createPrivateKey({ key, type: 'pkcs8', format: 'der' })); }
  finally { slh.secretKey.fill(0); for (const b of encoded) b.fill(0); }
}

if (import.meta.main) {
  for (const [make, url] of [[generate, vectorUrl], [generateSuite1, suite1Url]]) {
    const vector = await make();
    if (process.argv[2] === '--check') {
      if (!Buffer.from(vector).equals(await readFile(url))) throw new Error(`QSIG vector drift: ${url.pathname}`);
    } else await writeFile(url, vector);
  }
}
