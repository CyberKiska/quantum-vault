import {
  V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID,
  encodeExploratoryV3SlhDsaSha2_256sSpki,
} from '../auth/slh-dsa-sha2-256s-key.js';

export const V3_NODE_SLH_DSA_EXACT_RUNTIME = 'v26.14.0';
export const V3_NODE_SLH_DSA_EXACT_OPENSSL = '3.5.9';

export function createNodeNativeV3SlhDsaSha2_256sVerificationProvider({
  cryptoModule,
  nodeVersion = globalThis.process?.version,
  opensslVersion = globalThis.process?.versions?.openssl,
} = {}) {
  if (nodeVersion !== V3_NODE_SLH_DSA_EXACT_RUNTIME
    || opensslVersion !== V3_NODE_SLH_DSA_EXACT_OPENSSL
    || typeof cryptoModule?.createPublicKey !== 'function'
    || typeof cryptoModule?.verify !== 'function') {
    throw new Error('exact Node/OpenSSL SLH-DSA-SHA2-256s verification provider is unavailable');
  }
  return Object.freeze({
    id: 'node-native-26.14.0-slh-dsa-sha2-256s-pure-empty-context',
    networkKeyDiscovery: false,
    offline: true,
    status: 'exploratory-disabled',
    async verify({ context, message, publicKey, signature, suiteId }) {
      if (suiteId !== V3_SLH_DSA_SHA2_256S_SIGNATURE_SUITE_ID
        || !(context instanceof Uint8Array) || context.byteLength !== 0
        || !(message instanceof Uint8Array)
        || !(signature instanceof Uint8Array) || signature.byteLength !== 29_792) {
        throw new TypeError('SLH-DSA suite, context, message, or signature mismatch');
      }
      const key = cryptoModule.createPublicKey({
        format: 'der',
        key: Buffer.from(encodeExploratoryV3SlhDsaSha2_256sSpki(publicKey)),
        type: 'spki',
      });
      if (key.asymmetricKeyType !== 'slh-dsa-sha2-256s') {
        throw new TypeError('provider imported the wrong signature key type');
      }
      return cryptoModule.verify(null, Buffer.from(message), { key, context: Buffer.alloc(0) }, Buffer.from(signature));
    },
  });
}

/** The experimental signer only accepts the exact suite and both locally supplied keys. */
export async function signCandidateCompositeQsig({ candidateSuiteId, cryptoModule, digestProvider, signatureInputBytes, privateKeys, embed = true }) {
  const { V3_COMPOSITE_SIGNATURE_SUITE_ID, readExploratoryV3SignatureInput } = await import('../archive-objects/signature-input.js');
  if (candidateSuiteId !== V3_COMPOSITE_SIGNATURE_SUITE_ID || process.version !== V3_NODE_SLH_DSA_EXACT_RUNTIME
    || process.versions.openssl !== V3_NODE_SLH_DSA_EXACT_OPENSSL || !Array.isArray(privateKeys) || privateKeys.length !== 2) {
    throw new TypeError('unsupported composite signing request');
  }
  const { compositeSignerReferences, encodeExploratoryV3QsigVector } = await import('../auth/qsig.js');
  const { parseExploratoryV3MlDsa87Spki } = await import('../auth/ml-dsa-87-key.js');
  const { parseExploratoryV3SlhDsaSha2_256sSpki } = await import('../auth/slh-dsa-sha2-256s-key.js');
  const { compareV3TypedReferences } = await import('../digest-profile.js');
  const input = readExploratoryV3SignatureInput({ bytes: signatureInputBytes, digestProvider, candidateSuiteId });
  const keys = [...privateKeys];
  if (keys[0]?.type !== 'private' || keys[1]?.type !== 'private'
    || keys[0].asymmetricKeyType !== 'ml-dsa-87' || keys[1].asymmetricKeyType !== 'slh-dsa-sha2-256s') {
    throw new TypeError('wrong composite signing keys');
  }
  const spki = keys.map(k => cryptoModule.createPublicKey(k).export({ format: 'der', type: 'spki' }));
  const raw = Buffer.concat([parseExploratoryV3MlDsa87Spki(spki[0]), parseExploratoryV3SlhDsaSha2_256sSpki(spki[1])]);
  const refs = compositeSignerReferences({ publicKeyBytes: raw, digestProvider });
  if (!compareV3TypedReferences(refs.reference, input.value.signerKeyRef)
    || !refs.componentRefs.every((r, i) => compareV3TypedReferences(r, input.value.componentSignerKeyRefs[i]))) {
    throw new TypeError('composite signing keys differ from the signed request');
  }
  const message = input.canonicalBytes;
  const parts = keys.map(key => cryptoModule.sign(null, message, { key, context: Buffer.alloc(0) }));
  return encodeExploratoryV3QsigVector({ signatureInputBytes: message, signatureBytes: Buffer.concat(parts),
    suiteCode: 3, candidateSuiteId, embeddedPublicKeyBytes: embed ? raw : null });
}
