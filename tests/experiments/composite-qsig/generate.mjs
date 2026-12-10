import { readFile, writeFile } from 'node:fs/promises';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa.js';
import * as crypto from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../../src/core/crypto/manifest/jcs.js';
import { V3_COMPOSITE_SIGNATURE_SUITE_ID } from '../../../src/core/crypto/v3/archive-objects/signature-input.js';
import { compositeSignerReferences, encodeExploratoryV3QsigVector } from '../../../src/core/crypto/v3/auth/qsig.js';
import { createNodeNativeExploratoryDigestProvider } from '../../../src/core/crypto/v3/providers/node-native.js';
import { buildNodeV3SymmetricExploratoryPlan } from '../../../src/core/crypto/v3/providers/node-v3-plan.js';

export const candidateSuiteId = V3_COMPOSITE_SIGNATURE_SUITE_ID;
export const vectorUrl = new URL('./noble.qsig', import.meta.url);
const algorithms = [ml_dsa87, slh_dsa_sha2_256s];
const seed = length => Uint8Array.from({ length }, (_, i) => i);
export async function digest() {
  const resolved = await buildNodeV3SymmetricExploratoryPlan({ cryptoModule: crypto, runtimeCrypto: crypto.webcrypto });
  return createNodeNativeExploratoryDigestProvider({ resolved, cryptoModule: crypto });
}

export async function generate() {
  const digestProvider = await digest();
  const keys = [ml_dsa87.keygen(seed(32)), slh_dsa_sha2_256s.keygen(seed(96))];
  try {
    const raw = Buffer.concat(keys.map(k => k.publicKey));
    const refs = compositeSignerReferences({ publicKeyBytes: raw, digestProvider });
    const { record } = JSON.parse(await readFile(new URL('../../../docs/schema/corpus/v3/m2/personal-reshare/receipt.json', import.meta.url)));
    record.profile = 'QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1';
    const signatureInputBytes = canonicalizeJsonToBytes({
      authorizationContext: { actionContextRef: null, governanceRootRef: null, policyRef: null },
      continuityRecord: record, componentSignerKeyRefs: refs.componentRefs, formatGeneration: 3, purpose: 'personal-reshare-continuity',
      schema: 'quantum-vault-signature-input/v3', signatureSuite: candidateSuiteId, signerKeyRef: refs.reference,
      target: record.successor.cohortRef, version: 3,
    });
    const sigs = algorithms.map((alg, i) => alg.sign(signatureInputBytes, keys[i].secretKey, { extraEntropy: false }));
    return encodeExploratoryV3QsigVector({ candidateSuiteId, suiteCode: 3, embeddedPublicKeyBytes: raw,
      signatureBytes: Buffer.concat(sigs), signatureInputBytes });
  } finally { for (const key of keys) key.secretKey.fill(0); }
}

export function syntheticNativeKeys() {
  const slh = slh_dsa_sha2_256s.keygen(seed(96));
  const encoded = [Buffer.concat([Buffer.from('3034020100300b060960864801650304031304228020', 'hex'), seed(32)]),
    Buffer.concat([Buffer.from('308193020100300b0609608648016503040318048180', 'hex'), slh.secretKey])];
  try { return encoded.map(key => crypto.createPrivateKey({ key, type: 'pkcs8', format: 'der' })); }
  finally { slh.secretKey.fill(0); for (const b of encoded) b.fill(0); }
}

if (import.meta.main) {
  const vector = await generate();
  if (process.argv[2] === '--check') {
    if (!Buffer.from(vector).equals(await readFile(vectorUrl))) throw new Error('composite QSIG vector drift');
  } else await writeFile(vectorUrl, vector);
}
