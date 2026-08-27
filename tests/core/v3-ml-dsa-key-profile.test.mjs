import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  V3_ML_DSA_87_PUBLIC_KEY_BYTES,
  V3_ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID,
  V3_ML_DSA_87_SPKI_BYTES,
  V3_ML_DSA_87_SPKI_ENCODING_ID,
  deriveExploratoryV3MlDsa87PublicKeyReference,
  encodeExploratoryV3MlDsa87Spki,
  normalizeExploratoryV3MlDsa87PublicKey,
  parseExploratoryV3MlDsa87Spki,
  validateExploratoryV3MlDsa87RawPublicKey,
} from '../../src/core/crypto/v3/auth/ml-dsa-87-key.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

async function provider() {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  return createBrowserBundledExploratoryDigestProvider({ resolved });
}

function generatedRawPublicKey() {
  const { publicKey } = nodeCrypto.generateKeyPairSync('ml-dsa-87');
  return Buffer.from(publicKey.export({ format: 'jwk' }).pub, 'base64url');
}

test('ML-DSA-87 public-key profile freezes identity bytes without enabling persistence or trust', async () => {
  const profile = JSON.parse(await readFile(
    'docs/schema/v3/key-objects/ml-dsa-87-profile.json',
    'utf8',
  ));
  assert.equal(profile.status, 'proposed-disabled');
  assert.deepEqual(profile.registration, {
    canonicalPublicKeyEncodingId: 'ML-DSA-87-RAW-PK-v1',
    keyObjectGeneration: 'QV-KEY-OBJECT-GENERATION-1',
    portablePrivateInterchangeEncodingId: 'ML-DSA-87-RFC9881-SEED-ONEASYMMETRICKEY-v1',
    publicImportWrapperEncodingId: 'ML-DSA-87-RFC9881-SPKI-DER-v1',
    publicKeySuiteId: 'ML-DSA-87-FIPS204-PURE-v1',
  });
  assert.equal(profile.algorithm.publicKeyBytes, V3_ML_DSA_87_PUBLIC_KEY_BYTES);
  assert.equal(profile.algorithm.signatureBytes, 4_627);
  assert.equal(profile.canonicalPublicKey.wrapperBytesAreIdentity, false);
  assert.equal(profile.normalization.certificateTrustImported, false);
  assert.equal(profile.normalization.networkKeyDiscovery, false);
  assert.equal(profile.portablePrivateInterchange.atRestPersistenceByQuantumVault, false);
  assert.equal(profile.failure.signatureValidityEstablishesIdentityAuthorityOrApproval, false);
});

test('ML-DSA-87 raw and RFC 9881 SPKI public encodings normalize exactly', () => {
  const raw = generatedRawPublicKey();
  assert.equal(raw.byteLength, V3_ML_DSA_87_PUBLIC_KEY_BYTES);
  const spki = encodeExploratoryV3MlDsa87Spki(raw);
  assert.equal(spki.byteLength, V3_ML_DSA_87_SPKI_BYTES);
  assert.deepEqual(Buffer.from(parseExploratoryV3MlDsa87Spki(spki)), raw);
  assert.deepEqual(Buffer.from(normalizeExploratoryV3MlDsa87PublicKey({
    bytes: raw,
    encodingId: V3_ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID,
  })), raw);
  assert.deepEqual(Buffer.from(normalizeExploratoryV3MlDsa87PublicKey({
    bytes: spki,
    encodingId: V3_ML_DSA_87_SPKI_ENCODING_ID,
  })), raw);
});

test('ML-DSA-87 public-key reference binds generation, suite, encoding, and every raw byte', async () => {
  const digestProvider = await provider();
  const raw = generatedRawPublicKey();
  const first = deriveExploratoryV3MlDsa87PublicKeyReference({ digestProvider, publicKeyBytes: raw });
  const changed = Buffer.from(raw);
  changed[changed.byteLength - 1] ^= 1;
  const second = deriveExploratoryV3MlDsa87PublicKeyReference({ digestProvider, publicKeyBytes: changed });
  assert.deepEqual(first.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: Buffer.from(first.digestBytes).toString('hex'),
    objectType: 'public-key',
  });
  assert.notEqual(first.reference.digestValue, second.reference.digestValue);
  assert.equal(first.status, 'exploratory-disabled');
});

test('ML-DSA-87 key normalization rejects geometry, wrappers, shared memory, and trailing bytes', () => {
  const raw = generatedRawPublicKey();
  const spki = encodeExploratoryV3MlDsa87Spki(raw);
  const wrongOid = Buffer.from(spki);
  wrongOid[16] ^= 1;
  assert.throws(() => validateExploratoryV3MlDsa87RawPublicKey(raw.subarray(1)), /2592-byte/);
  assert.throws(() => parseExploratoryV3MlDsa87Spki(wrongOid), /exact RFC 9881/);
  assert.throws(() => parseExploratoryV3MlDsa87Spki(Buffer.concat([spki, Buffer.of(0)])), /2614-byte/);
  assert.throws(() => normalizeExploratoryV3MlDsa87PublicKey({
    bytes: raw,
    encodingId: 'provider-native',
  }), /unsupported/);
  const shared = new Uint8Array(new SharedArrayBuffer(V3_ML_DSA_87_PUBLIC_KEY_BYTES));
  assert.throws(() => validateExploratoryV3MlDsa87RawPublicKey(shared), /unshared/);
});
