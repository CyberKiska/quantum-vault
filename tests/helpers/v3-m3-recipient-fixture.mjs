import { deriveExploratoryV3RecipientPublicKeyReference } from '../../src/core/crypto/v3/m2/qvcs.js';

// Public deterministic synthetic provisioning. Never imported by the reader.
export async function buildV3M3RecipientFixture(provider) {
  const seed = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
  const privateKeyDer = new Uint8Array(86);
  privateKeyDer.set(Buffer.from('3054020100300b060960864801650304040304428040', 'hex'));
  privateKeyDer.set(seed, 22);
  let keys;
  try {
    keys = await provider.carrierOperations.seedExpand({ seed });
    return { candidate: {
      claimedPublicKeyRef: deriveExploratoryV3RecipientPublicKeyReference({ publicKey: keys.publicKey,
        digestProvider: provider.digestProvider }),
      keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1', kemSuiteId: 'ML-KEM-1024-FIPS203-v1',
      privateKeyEncodingId: 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1', privateKeyDer,
    }, dispose: () => privateKeyDer.fill(0) };
  } finally { seed.fill(0); keys?.privateKey.fill(0); keys?.publicKey.fill(0); }
}
