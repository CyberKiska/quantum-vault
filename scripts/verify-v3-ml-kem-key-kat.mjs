import { createHash, timingSafeEqual } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import {
  deriveV3MlKem1024PublicKeyReference,
  encodeV3MlKem1024SeedOneAsymmetricKey,
  encodeV3MlKem1024Spki,
  parseV3MlKem1024SeedOneAsymmetricKey,
  parseV3MlKem1024Spki,
  validateV3MlKem1024ExpandedDecapsulationKey,
  validateV3MlKem1024RawEncapsulationKey,
  verifyV3MlKem1024KeyProfile,
} from './lib/v3-ml-kem-key-profile.mjs';

const SHA3_512 = /^[0-9a-f]{128}$/;
const HEX_32 = /^[0-9a-f]{64}$/;
const HEX_64 = /^[0-9a-f]{128}$/;

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function sha3_512(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...expected].sort()), `${label} has an invalid member set`);
}

export async function verifyV3MlKemKeyKat({ kat, profile }) {
  verifyV3MlKem1024KeyProfile(profile);
  exactKeys(kat, ['expected', 'format', 'inputs', 'profile', 'status', 'testOnly'], 'ML-KEM KAT');
  exactKeys(kat.inputs, ['pairwiseMessageHex', 'seedHex'], 'ML-KEM KAT inputs');
  exactKeys(kat.expected, [
    'expandedDecapsulationKeySha3_512',
    'pairwiseCiphertextSha3_512',
    'pairwiseSharedSecretHex',
    'publicKeyReference',
    'rawEncapsulationKeySha3_512',
    'seedWrapperHex',
    'spkiSha3_512',
  ], 'ML-KEM KAT expected');
  exactKeys(kat.expected.publicKeyReference, ['digestAlgorithm', 'digestValue', 'objectType'], 'ML-KEM KAT public reference');
  exactKeys(kat.testOnly, ['allValuesPublic', 'conformingV3Bytes', 'productionEntropySource', 'providerQualificationEvidence'], 'ML-KEM KAT limits');
  assert(kat.format === 'quantum-vault-v3-ml-kem-1024-key-kat/v1'
    && kat.status === 'proposed-disabled-public-test-data'
    && kat.profile === profile.format, 'ML-KEM KAT identity/status mismatch');
  assert(HEX_64.test(kat.inputs.seedHex) && HEX_32.test(kat.inputs.pairwiseMessageHex), 'ML-KEM KAT input geometry mismatch');
  assert(/^[0-9a-f]{172}$/.test(kat.expected.seedWrapperHex)
    && HEX_32.test(kat.expected.pairwiseSharedSecretHex)
    && kat.expected.publicKeyReference.digestAlgorithm === 'QV-DIGEST-SHA3-512-v1'
    && SHA3_512.test(kat.expected.publicKeyReference.digestValue)
    && kat.expected.publicKeyReference.objectType === 'public-key', 'ML-KEM KAT expected geometry or reference mismatch');
  for (const name of ['rawEncapsulationKeySha3_512', 'spkiSha3_512', 'expandedDecapsulationKeySha3_512', 'pairwiseCiphertextSha3_512']) {
    assert(SHA3_512.test(kat.expected[name]), `ML-KEM KAT ${name} is invalid`);
  }
  assert(kat.testOnly.allValuesPublic === true
    && kat.testOnly.productionEntropySource === false
    && kat.testOnly.providerQualificationEvidence === false
    && kat.testOnly.conformingV3Bytes === false, 'ML-KEM KAT must remain nonproduction public test data');

  const seed = Buffer.from(kat.inputs.seedHex, 'hex');
  const pairwiseMessage = Buffer.from(kat.inputs.pairwiseMessageHex, 'hex');
  const seedWrapper = encodeV3MlKem1024SeedOneAsymmetricKey(seed);
  assert(seedWrapper.toString('hex') === kat.expected.seedWrapperHex, 'ML-KEM KAT seed wrapper mismatch');
  assert(timingSafeEqual(parseV3MlKem1024SeedOneAsymmetricKey(seedWrapper), seed), 'ML-KEM KAT seed wrapper round trip mismatch');

  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  validateV3MlKem1024RawEncapsulationKey(publicKey);
  const { embeddedEk } = validateV3MlKem1024ExpandedDecapsulationKey(secretKey);
  assert(timingSafeEqual(publicKey, embeddedEk), 'ML-KEM KAT returned and embedded encapsulation keys differ');
  assert(sha3_512(publicKey) === kat.expected.rawEncapsulationKeySha3_512, 'ML-KEM KAT public key digest mismatch');
  assert(sha3_512(secretKey) === kat.expected.expandedDecapsulationKeySha3_512, 'ML-KEM KAT expanded key digest mismatch');

  const spki = encodeV3MlKem1024Spki(publicKey);
  assert(sha3_512(spki) === kat.expected.spkiSha3_512, 'ML-KEM KAT SPKI digest mismatch');
  assert(timingSafeEqual(parseV3MlKem1024Spki(spki), publicKey), 'ML-KEM KAT SPKI normalization mismatch');
  assert(JSON.stringify(deriveV3MlKem1024PublicKeyReference(publicKey)) === JSON.stringify(kat.expected.publicKeyReference), 'ML-KEM KAT public-key reference mismatch');

  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey, pairwiseMessage);
  const decapsulated = ml_kem1024.decapsulate(cipherText, secretKey);
  assert(sharedSecret.byteLength === 32 && decapsulated.byteLength === 32 && timingSafeEqual(sharedSecret, decapsulated), 'ML-KEM KAT pairwise consistency check failed');
  assert(sha3_512(cipherText) === kat.expected.pairwiseCiphertextSha3_512, 'ML-KEM KAT pairwise ciphertext digest mismatch');
  assert(Buffer.from(sharedSecret).toString('hex') === kat.expected.pairwiseSharedSecretHex, 'ML-KEM KAT pairwise shared secret mismatch');
  return { publicKeyReference: kat.expected.publicKeyReference.digestValue };
}

export async function runV3MlKemKeyKatCheck({ rootDir = process.cwd() } = {}) {
  const [kat, profile] = await Promise.all([
    readJsonStrict(resolve(rootDir, 'docs/schema/corpus/v3/key-objects/ml-kem-1024.kat.json')),
    readJsonStrict(resolve(rootDir, 'docs/schema/v3/key-objects/ml-kem-1024-profile.json')),
  ]);
  return verifyV3MlKemKeyKat({ kat, profile });
}

async function main() {
  const report = await runV3MlKemKeyKatCheck();
  console.log(`V3 ML-KEM key KAT: VALID PROPOSED-DISABLED (${report.publicKeyReference})`);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) main().catch((error) => {
  console.error(`V3 ML-KEM key KAT: FAIL: ${error?.message || error}`);
  process.exit(1);
});
