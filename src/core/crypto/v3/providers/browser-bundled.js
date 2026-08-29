import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  V3_EXPLORATORY_PROVIDER_STATUS,
  defineExploratoryProviderDescriptor,
} from './contract.js';
import { defineExploratoryRuntimeAdapter } from './runtime-adapter.js';
import {
  assertResolvedDigestProvider,
  defineExploratoryDigestProvider,
} from './digest-operation.js';
import {
  V3_PROVIDER_PUBLIC_TEST_VECTORS,
  bytesFromProviderTestHex,
} from './public-test-vectors.js';
import {
  assertNotCancelled,
  assertPublicTestHex,
  equalPublicTestBytes,
  passedPublicTest,
  unsupportedPublicTest,
  wipeProviderTestBytes,
} from './provider-test-helpers.js';

export const V3_BROWSER_BUNDLED_PROVIDER_IDS = Object.freeze({
  kmac: 'browser-noble-hashes-kmac-2.3.0',
  mlKem: 'browser-noble-pq-0.7.0',
  sha3: 'browser-noble-hashes-sha3-2.3.0',
});

function sha3Test(id, operationId, streaming) {
  return async ({ signal }) => {
    assertNotCancelled(signal);
    const digest = streaming
      ? sha3_512.create().update(new Uint8Array()).update(new Uint8Array()).digest()
      : sha3_512(new Uint8Array());
    assertPublicTestHex(digest, V3_PROVIDER_PUBLIC_TEST_VECTORS.sha3_512.emptyHex);
    assertNotCancelled(signal);
    return passedPublicTest(id, operationId, [
      'fips-202-empty-message-kat',
      ...(streaming ? ['empty-partition-stream-parity'] : []),
    ]);
  };
}

function kmacTest(id, operationId) {
  return async ({ signal }) => {
    assertNotCancelled(signal);
    const vector = V3_PROVIDER_PUBLIC_TEST_VECTORS.kmac;
    const key = bytesFromProviderTestHex(vector.keyHex);
    const message = bytesFromProviderTestHex(vector.messageHex);
    const customization = new TextEncoder().encode(vector.customization);
    const outputBytes = operationId === 'kmac256-l64' ? 8 : 32;
    const expected = operationId === 'kmac256-l64' ? vector.l64Hex : vector.l256Hex;
    let output;
    let longOutput;
    let wrongByteUnitOutput;
    try {
      output = kmac256(key, message, { dkLen: outputBytes, personalization: customization });
      longOutput = kmac256(key, message, { dkLen: 64, personalization: customization });
      wrongByteUnitOutput = kmac256(key, message, {
        dkLen: outputBytes === 8 ? 1 : 4,
        personalization: customization,
      });
      assertPublicTestHex(output, expected);
      assertPublicTestHex(longOutput, vector.l512Hex);
      if (equalPublicTestBytes(output, wrongByteUnitOutput)) {
        throw new Error('KMAC accepted a bit count as a byte count');
      }
      if (longOutput.subarray(0, output.byteLength).every((byte, index) => byte === output[index])) {
        throw new Error('KMAC fixed output was truncated from a longer output');
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, [
        'sp-800-185-kmac256-fixed-output',
        'non-prefix-non-truncation',
        'wrong-unit-output-negative',
      ]);
    } finally {
      wipeProviderTestBytes(key, message, customization, output, longOutput, wrongByteUnitOutput);
    }
  };
}

function mlKemTest(id, operationId) {
  return async ({ signal }) => {
    assertNotCancelled(signal);
    const vector = V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024;
    const seed = bytesFromProviderTestHex(vector.seedHex);
    const message = bytesFromProviderTestHex(vector.messageHex);
    let publicKey;
    let secretKey;
    let cipherText;
    let sharedSecret;
    let recovered;
    let rejectionSecret;
    let corruptedCipherText;
    try {
      ({ publicKey, secretKey } = ml_kem1024.keygen(seed));
      if (publicKey.byteLength !== 1568 || secretKey.byteLength !== 3168) {
        throw new Error('ML-KEM seed-expansion output geometry mismatch');
      }
      assertPublicTestHex(sha3_512(publicKey), vector.publicKeySha3_512);
      if (operationId === 'ml-kem-1024-seed-expand') {
        assertPublicTestHex(sha3_512(secretKey), vector.decapsulationKeySha3_512);
      }
      if (!['ml-kem-1024-keygen', 'ml-kem-1024-seed-expand'].includes(operationId)) {
        ({ cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, message));
        assertPublicTestHex(sha3_512(cipherText), vector.ciphertextSha3_512);
        assertPublicTestHex(sharedSecret, vector.sharedSecretHex);
        recovered = ml_kem1024.decapsulate(cipherText, secretKey);
        if (!equalPublicTestBytes(recovered, sharedSecret)) throw new Error('ML-KEM pairwise mismatch');
        corruptedCipherText = cipherText.slice();
        corruptedCipherText[0] ^= 1;
        rejectionSecret = ml_kem1024.decapsulate(corruptedCipherText, secretKey);
        if (rejectionSecret.byteLength !== 32 || equalPublicTestBytes(rejectionSecret, sharedSecret)) {
          throw new Error('ML-KEM implicit-rejection KAT mismatch');
        }
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, [
        'fips-203-seed-public-key-kat',
        ...(['ml-kem-1024-keygen', 'ml-kem-1024-seed-expand'].includes(operationId)
          ? []
          : ['fips-203-deterministic-pairwise-kat', 'fips-203-implicit-rejection-negative']),
      ]);
    } finally {
      wipeProviderTestBytes(
        seed,
        message,
        publicKey,
        secretKey,
        cipherText,
        sharedSecret,
        recovered,
        rejectionSecret,
        corruptedCipherText,
      );
    }
  };
}

function reservedSignatureTest(id, operationId) {
  return async () => unsupportedPublicTest(id, operationId, ['reserved-signature-operation-disabled']);
}

export function createBrowserBundledExploratoryAdapters() {
  const shaDescriptor = defineExploratoryProviderDescriptor({
    id: V3_BROWSER_BUNDLED_PROVIDER_IDS.sha3,
    operationIds: ['sha3-512-one-shot', 'sha3-512-stream'],
    runtimeKind: 'browser',
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
  const kmacDescriptor = defineExploratoryProviderDescriptor({
    id: V3_BROWSER_BUNDLED_PROVIDER_IDS.kmac,
    operationIds: ['kmac256-l256', 'kmac256-l64'],
    runtimeKind: 'browser',
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
  const pqDescriptor = defineExploratoryProviderDescriptor({
    id: V3_BROWSER_BUNDLED_PROVIDER_IDS.mlKem,
    operationIds: [
      'ml-dsa-sign',
      'ml-dsa-verify',
      'ml-kem-1024-decapsulate',
      'ml-kem-1024-encapsulate',
      'ml-kem-1024-keygen',
      'ml-kem-1024-seed-expand',
      'slh-dsa-sign',
      'slh-dsa-verify',
    ],
    runtimeKind: 'browser',
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
  return Object.freeze([
    defineExploratoryRuntimeAdapter({
      descriptor: shaDescriptor,
      publicTests: [
        { id: 'sha3-512-fips202-empty', operationId: 'sha3-512-one-shot', run: sha3Test('sha3-512-fips202-empty', 'sha3-512-one-shot', false) },
        { id: 'sha3-512-empty-stream-parity', operationId: 'sha3-512-stream', run: sha3Test('sha3-512-empty-stream-parity', 'sha3-512-stream', true) },
      ],
    }),
    defineExploratoryRuntimeAdapter({
      descriptor: kmacDescriptor,
      publicTests: [
        { id: 'kmac256-l256-sp800185-kat', operationId: 'kmac256-l256', run: kmacTest('kmac256-l256-sp800185-kat', 'kmac256-l256') },
        { id: 'kmac256-l64-sp800185-kat', operationId: 'kmac256-l64', run: kmacTest('kmac256-l64-sp800185-kat', 'kmac256-l64') },
      ],
    }),
    defineExploratoryRuntimeAdapter({
      descriptor: pqDescriptor,
      publicTests: [
        { id: 'ml-dsa-sign-public-disabled', operationId: 'ml-dsa-sign', run: reservedSignatureTest('ml-dsa-sign-public-disabled', 'ml-dsa-sign') },
        { id: 'ml-dsa-verify-public-disabled', operationId: 'ml-dsa-verify', run: reservedSignatureTest('ml-dsa-verify-public-disabled', 'ml-dsa-verify') },
        { id: 'ml-kem-1024-decapsulate-kat', operationId: 'ml-kem-1024-decapsulate', run: mlKemTest('ml-kem-1024-decapsulate-kat', 'ml-kem-1024-decapsulate') },
        { id: 'ml-kem-1024-encapsulate-kat', operationId: 'ml-kem-1024-encapsulate', run: mlKemTest('ml-kem-1024-encapsulate-kat', 'ml-kem-1024-encapsulate') },
        { id: 'ml-kem-1024-seed-public-key-kat', operationId: 'ml-kem-1024-keygen', run: mlKemTest('ml-kem-1024-seed-public-key-kat', 'ml-kem-1024-keygen') },
        { id: 'ml-kem-1024-seed-expand-kat', operationId: 'ml-kem-1024-seed-expand', run: mlKemTest('ml-kem-1024-seed-expand-kat', 'ml-kem-1024-seed-expand') },
        { id: 'slh-dsa-sign-public-disabled', operationId: 'slh-dsa-sign', run: reservedSignatureTest('slh-dsa-sign-public-disabled', 'slh-dsa-sign') },
        { id: 'slh-dsa-verify-public-disabled', operationId: 'slh-dsa-verify', run: reservedSignatureTest('slh-dsa-verify-public-disabled', 'slh-dsa-verify') },
      ],
    }),
  ]);
}

export function createBrowserBundledExploratoryDigestProvider({ resolved }) {
  const descriptor = assertResolvedDigestProvider(
    resolved,
    V3_BROWSER_BUNDLED_PROVIDER_IDS.sha3,
  );
  return defineExploratoryDigestProvider({
    descriptor,
    createDigestState: () => sha3_512.create(),
    digestOneShot: (bytes) => sha3_512(bytes),
  });
}
