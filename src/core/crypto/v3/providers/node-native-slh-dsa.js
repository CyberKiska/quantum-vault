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
