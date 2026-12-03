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
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
} from './errors.js';
import {
  V3_PROVIDER_PUBLIC_TEST_VECTORS,
  bytesFromProviderTestHex,
} from './public-test-vectors.js';
import {
  V3_NODE_EXACT_RUNTIME,
  assertNotCancelled,
  assertPublicTestHex,
  assertPublicTestLength,
  equalPublicTestBytes,
  passedPublicTest,
  unsupportedPublicTest,
  unsupportedUnlessExactNodeRuntime,
  wipeProviderTestBytes,
} from './provider-test-helpers.js';

export const V3_NODE_NATIVE_PROVIDER_ID = 'node-native-26.14.0';

const OPERATION_IDS = Object.freeze([
  'ml-dsa-sign',
  'ml-dsa-verify',
  'ml-kem-1024-decapsulate',
  'ml-kem-1024-encapsulate',
  'ml-kem-1024-keygen',
  'ml-kem-1024-seed-expand',
  'sha3-512-one-shot',
  'sha3-512-stream',
  'slh-dsa-sign',
  'slh-dsa-verify',
]);

const ML_KEM_SEED_PREFIX = bytesFromProviderTestHex('3054020100300b060960864801650304040304428040');
const ML_KEM_SPKI_PREFIX = bytesFromProviderTestHex('30820632300b06096086480165030404030382062100');
const ML_KEM_RAW_PUBLIC_KEY_BYTES = 1568;
const ML_KEM_POLYVEC_BYTES = 1536;
const ML_KEM_Q = 3329;

function concatBytes(left, right) {
  const output = new Uint8Array(left.byteLength + right.byteLength);
  output.set(left);
  output.set(right, left.byteLength);
  return output;
}

function nodeRuntimeGuard(runtimeVersion, id, operationId) {
  return unsupportedUnlessExactNodeRuntime(runtimeVersion, id, operationId);
}

function nodeCapabilitiesAvailable(cryptoModule, names) {
  return cryptoModule && names.every((name) => typeof cryptoModule[name] === 'function');
}

function deterministicMlKemKeyObjects(cryptoModule) {
  const seed = bytesFromProviderTestHex(V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024.seedHex);
  const seedWrapper = concatBytes(ML_KEM_SEED_PREFIX, seed);
  try {
    const privateKey = cryptoModule.createPrivateKey({
      format: 'der',
      key: seedWrapper,
      type: 'pkcs8',
    });
    const publicKey = cryptoModule.createPublicKey(privateKey);
    const spki = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }));
    if (spki.byteLength !== 1590
      || !equalPublicTestBytes(spki.subarray(0, ML_KEM_SPKI_PREFIX.byteLength), ML_KEM_SPKI_PREFIX)) {
      throw new Error('provider public key representation mismatch');
    }
    return { privateKey, publicKey, rawPublicKey: spki.slice(ML_KEM_SPKI_PREFIX.byteLength), seed, seedWrapper, spki };
  } catch (error) {
    wipeProviderTestBytes(seed, seedWrapper);
    throw error;
  }
}

function validateMlKemRawPublicKey(rawPublicKey) {
  assertPublicTestLength(rawPublicKey, ML_KEM_RAW_PUBLIC_KEY_BYTES);
  for (let offset = 0; offset < ML_KEM_POLYVEC_BYTES; offset += 3) {
    const first = rawPublicKey[offset] | ((rawPublicKey[offset + 1] & 0x0f) << 8);
    const second = (rawPublicKey[offset + 1] >> 4) | (rawPublicKey[offset + 2] << 4);
    if (first >= ML_KEM_Q || second >= ML_KEM_Q) {
      throw new Error('provider ML-KEM public key modulus check failed');
    }
  }
}

// Provider-local only (contract 10): Node/OpenSSL derives the ML-KEM-1024 key pair from the 64-byte seed
// (FIPS 203 ML-KEM.KeyGen_internal) inside its key object, so the expanded decapsulation key never crosses the
// provider boundary. Artifact imports still use the closed seed wrapper.
function seedKeyObject(cryptoModule, seed) {
  if (process.version !== 'v26.14.0' || process.versions.openssl !== '3.5.9'
    || !(seed instanceof Uint8Array) || seed.byteLength !== 64) {
    throw new Error('unsupported ML-KEM seed tuple');
  }
  const seedWrapper = concatBytes(ML_KEM_SEED_PREFIX, seed);
  try {
    const key = cryptoModule.createPrivateKey({ key: seedWrapper, format: 'der', type: 'pkcs8' });
    if (key.asymmetricKeyType !== 'ml-kem-1024') throw new Error('provider imported the wrong KEM key type');
    return key;
  } finally { wipeProviderTestBytes(seedWrapper); }
}

export function expandNodeNativeV3MlKemSeed({ cryptoModule, seed }) {
  let spki;
  try {
    spki = new Uint8Array(cryptoModule.createPublicKey(seedKeyObject(cryptoModule, seed))
      .export({ format: 'der', type: 'spki' }));
    if (spki.byteLength !== 1590
      || !equalPublicTestBytes(spki.subarray(0, ML_KEM_SPKI_PREFIX.length), ML_KEM_SPKI_PREFIX)) {
      throw new Error('provider public key representation mismatch');
    }
    const publicKey = spki.slice(ML_KEM_SPKI_PREFIX.length);
    validateMlKemRawPublicKey(publicKey);
    return { publicKey };
  } finally { wipeProviderTestBytes(spki); }
}

export function decapsulateNodeNativeV3MlKemSeed({ cryptoModule, ciphertext, seed }) {
  const shared = cryptoModule.decapsulate(seedKeyObject(cryptoModule, seed), ciphertext);
  try { return Uint8Array.from(shared); } finally { shared.fill(0); }
}

function mlKemPublicTest({ cryptoModule, id, operationId, runtimeVersion }) {
  return async ({ signal }) => {
    const guarded = nodeRuntimeGuard(runtimeVersion, id, operationId);
    if (guarded) return guarded;
    if (!nodeCapabilitiesAvailable(cryptoModule, ['createHash', 'createPrivateKey', 'createPublicKey', 'encapsulate', 'decapsulate'])) {
      return unsupportedPublicTest(id, operationId, ['required-node-crypto-api-absent']);
    }
    assertNotCancelled(signal);
    const material = deterministicMlKemKeyObjects(cryptoModule);
    let sharedKey;
    let recovered;
    let ciphertext;
    let rejectionSecret;
    let corruptedCiphertext;
    try {
      const publicDigest = new Uint8Array(cryptoModule.createHash('sha3-512').update(material.rawPublicKey).digest());
      assertPublicTestHex(publicDigest, V3_PROVIDER_PUBLIC_TEST_VECTORS.mlKem1024.publicKeySha3_512);
      if (operationId !== 'ml-kem-1024-keygen') {
        const encapsulated = cryptoModule.encapsulate(material.publicKey);
        ciphertext = new Uint8Array(encapsulated.ciphertext);
        sharedKey = new Uint8Array(encapsulated.sharedKey);
        assertPublicTestLength(ciphertext, 1568);
        assertPublicTestLength(sharedKey, 32);
        recovered = new Uint8Array(cryptoModule.decapsulate(material.privateKey, ciphertext));
        assertPublicTestLength(recovered, 32);
        if (!equalPublicTestBytes(sharedKey, recovered)) throw new Error('provider ML-KEM pairwise mismatch');
        corruptedCiphertext = ciphertext.slice();
        corruptedCiphertext[0] ^= 1;
        rejectionSecret = new Uint8Array(
          cryptoModule.decapsulate(material.privateKey, corruptedCiphertext),
        );
        assertPublicTestLength(rejectionSecret, 32);
        if (equalPublicTestBytes(sharedKey, rejectionSecret)) {
          throw new Error('provider ML-KEM implicit-rejection KAT mismatch');
        }
      }
      assertNotCancelled(signal);
      return passedPublicTest(id, operationId, [
        'fips-203-public-key-kat',
        ...(operationId === 'ml-kem-1024-seed-expand' ? ['rfc-9935-seed-only-provider-key-object'] : []),
        ...(operationId === 'ml-kem-1024-keygen'
          ? ['rfc-9935-seed-spki-profile']
          : ['ml-kem-randomized-pairwise-test', 'fips-203-implicit-rejection-negative']),
      ]);
    } finally {
      wipeProviderTestBytes(
        material.rawPublicKey,
        material.seed,
        material.seedWrapper,
        material.spki,
        ciphertext,
        sharedKey,
        recovered,
        rejectionSecret,
        corruptedCiphertext,
      );
    }
  };
}

function sha3PublicTest({ cryptoModule, id, operationId, runtimeVersion, streaming }) {
  return async ({ signal }) => {
    const guarded = nodeRuntimeGuard(runtimeVersion, id, operationId);
    if (guarded) return guarded;
    if (!nodeCapabilitiesAvailable(cryptoModule, ['createHash'])) {
      return unsupportedPublicTest(id, operationId, ['node-create-hash-absent']);
    }
    assertNotCancelled(signal);
    const state = cryptoModule.createHash('sha3-512');
    if (streaming) {
      state.update(new Uint8Array());
      state.update(new Uint8Array());
    }
    const digest = new Uint8Array(state.digest());
    assertPublicTestHex(digest, V3_PROVIDER_PUBLIC_TEST_VECTORS.sha3_512.emptyHex);
    assertNotCancelled(signal);
    return passedPublicTest(id, operationId, [
      'fips-202-empty-message-kat',
      ...(streaming ? ['empty-partition-stream-parity'] : []),
    ]);
  };
}

function reservedSignatureTest(id, operationId) {
  return async () => unsupportedPublicTest(id, operationId, ['reserved-signature-operation-disabled']);
}

export function createNodeNativeExploratoryAdapter({
  cryptoModule,
  runtimeVersion = globalThis.process?.version,
} = {}) {
  const descriptor = defineExploratoryProviderDescriptor({
    id: V3_NODE_NATIVE_PROVIDER_ID,
    operationIds: OPERATION_IDS,
    runtimeKind: 'node',
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
  const definitions = [
    ['ml-dsa-sign-public-disabled', 'ml-dsa-sign', reservedSignatureTest],
    ['ml-dsa-verify-public-disabled', 'ml-dsa-verify', reservedSignatureTest],
    ['ml-kem-1024-decapsulate-pairwise', 'ml-kem-1024-decapsulate', mlKemPublicTest],
    ['ml-kem-1024-encapsulate-pairwise', 'ml-kem-1024-encapsulate', mlKemPublicTest],
    ['ml-kem-1024-seed-public-key-kat', 'ml-kem-1024-keygen', mlKemPublicTest],
    ['ml-kem-1024-seed-expand-kat', 'ml-kem-1024-seed-expand', mlKemPublicTest],
    ['sha3-512-fips202-empty', 'sha3-512-one-shot', sha3PublicTest],
    ['sha3-512-empty-stream-parity', 'sha3-512-stream', sha3PublicTest],
    ['slh-dsa-sign-public-disabled', 'slh-dsa-sign', reservedSignatureTest],
    ['slh-dsa-verify-public-disabled', 'slh-dsa-verify', reservedSignatureTest],
  ];
  return defineExploratoryRuntimeAdapter({
    descriptor,
    publicTests: definitions.map(([id, operationId, factory]) => ({
      id,
      operationId,
      run: factory === reservedSignatureTest
        ? factory(id, operationId)
        : factory({
          cryptoModule,
          id,
          operationId,
          runtimeVersion,
          streaming: operationId === 'sha3-512-stream',
        }),
    })),
  });
}

export function createNodeNativeExploratoryDigestProvider({
  cryptoModule,
  resolved,
  runtimeVersion = globalThis.process?.version,
}) {
  if (runtimeVersion !== V3_NODE_EXACT_RUNTIME) {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.UNSUPPORTED);
  }
  const descriptor = assertResolvedDigestProvider(resolved, V3_NODE_NATIVE_PROVIDER_ID);
  if (!cryptoModule || typeof cryptoModule.createHash !== 'function') {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.UNSUPPORTED);
  }
  return defineExploratoryDigestProvider({
    descriptor,
    createDigestState: () => cryptoModule.createHash('sha3-512'),
    digestOneShot: (bytes) => cryptoModule.createHash('sha3-512').update(bytes).digest(),
  });
}
