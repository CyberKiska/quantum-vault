import {
  V3_ML_DSA_87_SIGNATURE_SUITE_ID,
  encodeExploratoryV3MlDsa87Spki,
  validateExploratoryV3MlDsa87RawPublicKey,
} from '../auth/ml-dsa-87-key.js';

export const V3_NODE_ML_DSA_EXACT_RUNTIME = 'v26.14.0';
export const V3_NODE_ML_DSA_OPENSSL_SERIES = '3.5.';

function exactBytes(value, length, label) {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    throw new TypeError(`${label} has invalid geometry`);
  }
  return Buffer.from(value);
}

export function createNodeNativeV3MlDsa87VerificationProvider({
  cryptoModule,
  nodeVersion = globalThis.process?.version,
  opensslVersion = globalThis.process?.versions?.openssl,
} = {}) {
  if (nodeVersion !== V3_NODE_ML_DSA_EXACT_RUNTIME
    || typeof opensslVersion !== 'string'
    || !opensslVersion.startsWith(V3_NODE_ML_DSA_OPENSSL_SERIES)
    || typeof cryptoModule.createPublicKey !== 'function'
    || typeof cryptoModule.verify !== 'function') {
    throw new Error('exact Node/OpenSSL ML-DSA-87 verification provider is unavailable');
  }
  return Object.freeze({
    id: 'node-native-26.14.0-ml-dsa-87-pure-empty-context',
    networkKeyDiscovery: false,
    offline: true,
    status: 'exploratory-disabled',
    async verify({ context, message, publicKey, signature, suiteId }) {
      if (suiteId !== V3_ML_DSA_87_SIGNATURE_SUITE_ID
        || !(context instanceof Uint8Array)
        || context.byteLength !== 0) {
        throw new TypeError('ML-DSA suite or native context mismatch');
      }
      const rawPublicKey = validateExploratoryV3MlDsa87RawPublicKey(publicKey);
      const signatureBytes = exactBytes(signature, 4_627, 'ML-DSA-87 signature');
      if (!(message instanceof Uint8Array)) throw new TypeError('ML-DSA-87 message must be bytes');
      const key = cryptoModule.createPublicKey({
        format: 'der',
        key: Buffer.from(encodeExploratoryV3MlDsa87Spki(rawPublicKey)),
        type: 'spki',
      });
      if (key.asymmetricKeyType !== 'ml-dsa-87') {
        throw new TypeError('provider imported the wrong signature key type');
      }
      return cryptoModule.verify(
        null,
        Buffer.from(message),
        { context: Buffer.alloc(0), key },
        signatureBytes,
      );
    },
  });
}
