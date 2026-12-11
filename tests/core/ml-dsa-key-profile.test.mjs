import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID,
  ML_DSA_87_SPKI_BYTES,
  ML_DSA_87_SPKI_ENCODING_ID,
  deriveMlDsa87PublicKeyReference,
  encodeMlDsa87Spki,
  normalizeMlDsa87PublicKey,
  parseMlDsa87Spki,
  validateMlDsa87RawPublicKey,
} from '../../src/core/crypto/auth/ml-dsa-87-key.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

async function provider() {
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  return createBrowserBundledDigestProvider({ resolved });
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
  assert.equal(profile.algorithm.publicKeyBytes, ML_DSA_87_PUBLIC_KEY_BYTES);
  assert.equal(profile.algorithm.signatureBytes, 4_627);
  assert.equal(profile.canonicalPublicKey.wrapperBytesAreIdentity, false);
  assert.equal(profile.normalization.certificateTrustImported, false);
  assert.equal(profile.normalization.networkKeyDiscovery, false);
  assert.equal(profile.portablePrivateInterchange.atRestPersistenceByQuantumVault, false);
  assert.equal(profile.failure.signatureValidityEstablishesIdentityAuthorityOrApproval, false);
});

test('ML-DSA-87 raw and RFC 9881 SPKI public encodings normalize exactly', () => {
  const raw = generatedRawPublicKey();
  assert.equal(raw.byteLength, ML_DSA_87_PUBLIC_KEY_BYTES);
  const spki = encodeMlDsa87Spki(raw);
  assert.equal(spki.byteLength, ML_DSA_87_SPKI_BYTES);
  assert.deepEqual(Buffer.from(parseMlDsa87Spki(spki)), raw);
  assert.deepEqual(Buffer.from(normalizeMlDsa87PublicKey({
    bytes: raw,
    encodingId: ML_DSA_87_RAW_PUBLIC_KEY_ENCODING_ID,
  })), raw);
  assert.deepEqual(Buffer.from(normalizeMlDsa87PublicKey({
    bytes: spki,
    encodingId: ML_DSA_87_SPKI_ENCODING_ID,
  })), raw);
});

test('ML-DSA-87 public-key reference binds generation, suite, encoding, and every raw byte', async () => {
  const digestProvider = await provider();
  const raw = generatedRawPublicKey();
  const first = deriveMlDsa87PublicKeyReference({ digestProvider, publicKeyBytes: raw });
  const changed = Buffer.from(raw);
  changed[changed.byteLength - 1] ^= 1;
  const second = deriveMlDsa87PublicKeyReference({ digestProvider, publicKeyBytes: changed });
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
  const spki = encodeMlDsa87Spki(raw);
  const wrongOid = Buffer.from(spki);
  wrongOid[16] ^= 1;
  assert.throws(() => validateMlDsa87RawPublicKey(raw.subarray(1)), /2592-byte/);
  assert.throws(() => parseMlDsa87Spki(wrongOid), /exact RFC 9881/);
  assert.throws(() => parseMlDsa87Spki(Buffer.concat([spki, Buffer.of(0)])), /2614-byte/);
  assert.throws(() => normalizeMlDsa87PublicKey({
    bytes: raw,
    encodingId: 'provider-native',
  }), /unsupported/);
  const shared = new Uint8Array(new SharedArrayBuffer(ML_DSA_87_PUBLIC_KEY_BYTES));
  assert.throws(() => validateMlDsa87RawPublicKey(shared), /unshared/);
});
