import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import {
  encodeV3MlKem1024SeedOneAsymmetricKey,
  encodeV3MlKem1024Spki,
  normalizeV3MlKem1024PublicKey,
  parseV3MlKem1024SeedOneAsymmetricKey,
  parseV3MlKem1024Spki,
  validateV3MlKem1024ExpandedDecapsulationKey,
  validateV3MlKem1024RawEncapsulationKey,
  verifyV3MlKem1024KeyProfile,
} from '../../scripts/lib/v3-ml-kem-key-profile.mjs';
import { runV3MlKemKeyKatCheck, verifyV3MlKemKeyKat } from '../../scripts/verify-v3-ml-kem-key-kat.mjs';
import { runV3MlKemKeyProfileCheck } from '../../scripts/verify-v3-ml-kem-key-profile.mjs';

async function inputs() {
  const [kat, profile] = await Promise.all([
    readFile('docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json', 'utf8').then(JSON.parse),
    readFile('docs/schema/v3/key-objects/ml-kem-1024-profile.json', 'utf8').then(JSON.parse),
  ]);
  return { kat, profile };
}

test('ADR 005 key profile is exact and remains proposed-disabled', async () => {
  assert.deepEqual(await runV3MlKemKeyProfileCheck(), {
    privateWrapperBytes: 86,
    publicKeyBytes: 1568,
    publicWrapperBytes: 1590,
    status: 'proposed-disabled',
  });
});

test('ML-KEM seed, raw key, SPKI, expanded key, reference, and PCT KAT agree', async () => {
  const report = await runV3MlKemKeyKatCheck();
  assert.match(report.publicKeyReference, /^[0-9a-f]{128}$/);
});

test('the key profile and provider operations agree on the seed-only private boundary', async () => {
  const { profile } = await inputs();
  const { operations } = JSON.parse(await readFile('docs/schema/v3/registry/provider-operations.json', 'utf8'));
  const expand = operations.find(({ id }) => id === 'ml-kem-1024-seed-expand').semanticContract;
  const decapsulate = operations.find(({ id }) => id === 'ml-kem-1024-decapsulate').semanticContract;
  assert.equal(profile.normalization.privateKeyInput, expand.input);
  assert.equal(profile.normalization.privateKeyInput, decapsulate.privateKeyInput);
  assert.equal(profile.normalization.seedExpansionOutput, expand.outputAtomicity);
  assert.equal(profile.normalization.decapsulationKey, expand.decapsulationKey);
});

test('strict DER profiles reject wrong OID, present parameters, choice changes, length drift, and trailing bytes', async () => {
  const { kat } = await inputs();
  const seedWrapper = Buffer.from(kat.expected.seedWrapperHex, 'hex');
  const seed = parseV3MlKem1024SeedOneAsymmetricKey(seedWrapper);
  const { publicKey } = ml_kem1024.keygen(seed);
  const spki = encodeV3MlKem1024Spki(publicKey);
  const privateMutations = [
    (bytes) => { bytes[16] ^= 1; },
    (bytes) => { bytes[18] = 0x04; },
    (bytes) => Buffer.concat([bytes, Buffer.from([0])]),
    (bytes) => bytes.subarray(0, bytes.byteLength - 1),
  ];
  for (const mutate of privateMutations) {
    const bytes = Buffer.from(seedWrapper);
    assert.throws(() => parseV3MlKem1024SeedOneAsymmetricKey(mutate(bytes)));
  }
  const publicMutations = [
    (bytes) => { bytes[16] ^= 1; },
    (bytes) => { bytes[17] = 0x05; },
    (bytes) => Buffer.concat([bytes, Buffer.from([0])]),
    (bytes) => bytes.subarray(0, bytes.byteLength - 1),
  ];
  for (const mutate of publicMutations) {
    const bytes = Buffer.from(spki);
    assert.throws(() => parseV3MlKem1024Spki(mutate(bytes)));
  }
});

test('raw and expanded key checks reject FIPS 203 modulus/hash/geometry substitutions', async () => {
  const { kat } = await inputs();
  const seed = Buffer.from(kat.inputs.seedHex, 'hex');
  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  const badModulus = Buffer.from(publicKey);
  badModulus[0] = 0x01;
  badModulus[1] = (badModulus[1] & 0xf0) | 0x0d;
  assert.throws(() => validateV3MlKem1024RawEncapsulationKey(badModulus), /modulus/);
  assert.throws(() => validateV3MlKem1024RawEncapsulationKey(publicKey.subarray(1)), /exactly 1568/);
  const badHash = Buffer.from(secretKey);
  badHash[3104] ^= 1;
  assert.throws(() => validateV3MlKem1024ExpandedDecapsulationKey(badHash), /hash check/);
  assert.throws(() => validateV3MlKem1024ExpandedDecapsulationKey(secretKey.subarray(1)), /exactly 3168/);
});

test('normalization accepts only the registered raw and SPKI public encodings', async () => {
  const { kat } = await inputs();
  const { publicKey } = ml_kem1024.keygen(Buffer.from(kat.inputs.seedHex, 'hex'));
  assert.deepEqual(normalizeV3MlKem1024PublicKey({ bytes: publicKey, encodingId: 'ML-KEM-1024-RAW-EK-v1' }), Buffer.from(publicKey));
  assert.deepEqual(normalizeV3MlKem1024PublicKey({ bytes: encodeV3MlKem1024Spki(publicKey), encodingId: 'ML-KEM-1024-RFC9935-SPKI-DER-v1' }), Buffer.from(publicKey));
  assert.throws(() => normalizeV3MlKem1024PublicKey({ bytes: publicKey, encodingId: 'provider-native' }), /unsupported/);
});

test('profile and KAT mutation cannot promote providers, broaden representations, or alter errata disposition', async () => {
  const original = await inputs();
  const profileMutations = [
    (profile) => { profile.status = 'enabled'; },
    (profile) => { profile.portablePrivateInterchange.expandedKeyAllowed = true; },
    (profile) => { profile.normalization.providerSerializationAuthority = true; },
    (profile) => { profile.failure.fallbackProviderOrRepresentation = true; },
    (profile) => { profile.fips203PotentialUpdateDisposition.entries[0].algorithmOrOutputChange = true; },
  ];
  for (const mutate of profileMutations) {
    const profile = structuredClone(original.profile);
    mutate(profile);
    assert.throws(() => verifyV3MlKem1024KeyProfile(profile));
  }
  const kat = structuredClone(original.kat);
  kat.expected.rawEncapsulationKeySha3_512 = createHash('sha3-512').update('substituted').digest('hex');
  await assert.rejects(() => verifyV3MlKemKeyKat({ kat, profile: original.profile }), /public key digest mismatch/);
});
