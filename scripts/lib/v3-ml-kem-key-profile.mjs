import { createHash, timingSafeEqual } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { encodeV3PreimageKatFrame } from './v3-preimage-kat.mjs';

const RAW_EK_BYTES = 1568;
const EXPANDED_DK_BYTES = 3168;
const SEED_BYTES = 64;
const SEED_WRAPPER_BYTES = 86;
const SPKI_BYTES = 1590;
const POLYVEC_BYTES = 1536;
const Q = 3329;
const SEED_WRAPPER_PREFIX = Buffer.from('3054020100300b060960864801650304040304428040', 'hex');
const SPKI_PREFIX = Buffer.from('30820632300b06096086480165030404030382062100', 'hex');
const PROFILE_SHA3_512 = '699ab544cd5a71d91287f3b630342612c7a3cf84f98e0dafd1cf2b6edaff85aca90d7ddbf9204b7ae4505b797d619893778771f16fa08e1f9f661eaac113dec2';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function snapshotBytes(value, label) {
  assert(value instanceof Uint8Array, `${label} must be bytes`);
  assert(typeof SharedArrayBuffer === 'undefined' || !(value.buffer instanceof SharedArrayBuffer), `${label} must not use SharedArrayBuffer`);
  return Buffer.from(value);
}

function equalExact(left, right) {
  return left.byteLength === right.byteLength && timingSafeEqual(left, right);
}

export function validateV3MlKem1024RawEncapsulationKey(value) {
  const ek = snapshotBytes(value, 'ML-KEM-1024 encapsulation key');
  assert(ek.byteLength === RAW_EK_BYTES, `ML-KEM-1024 encapsulation key must be exactly ${RAW_EK_BYTES} bytes`);
  for (let offset = 0; offset < POLYVEC_BYTES; offset += 3) {
    const first = ek[offset] | ((ek[offset + 1] & 0x0f) << 8);
    const second = (ek[offset + 1] >> 4) | (ek[offset + 2] << 4);
    assert(first < Q && second < Q, 'ML-KEM-1024 encapsulation key fails the FIPS 203 modulus check');
  }
  return ek;
}

export function validateV3MlKem1024ExpandedDecapsulationKey(value) {
  const dk = snapshotBytes(value, 'ML-KEM-1024 expanded decapsulation key');
  assert(dk.byteLength === EXPANDED_DK_BYTES, `ML-KEM-1024 expanded decapsulation key must be exactly ${EXPANDED_DK_BYTES} bytes`);
  const ek = validateV3MlKem1024RawEncapsulationKey(dk.subarray(1536, 3104));
  const expectedHash = createHash('sha3-256').update(ek).digest();
  assert(equalExact(expectedHash, dk.subarray(3104, 3136)), 'ML-KEM-1024 expanded decapsulation key fails the FIPS 203 hash check');
  return { dk, embeddedEk: ek };
}

export function encodeV3MlKem1024SeedOneAsymmetricKey(value) {
  const seed = snapshotBytes(value, 'ML-KEM-1024 seed');
  assert(seed.byteLength === SEED_BYTES, `ML-KEM-1024 seed must be exactly ${SEED_BYTES} bytes`);
  return Buffer.concat([SEED_WRAPPER_PREFIX, seed]);
}

export function parseV3MlKem1024SeedOneAsymmetricKey(value) {
  const input = snapshotBytes(value, 'ML-KEM-1024 seed OneAsymmetricKey');
  assert(input.byteLength === SEED_WRAPPER_BYTES, `ML-KEM-1024 seed OneAsymmetricKey must be exactly ${SEED_WRAPPER_BYTES} bytes`);
  assert(equalExact(input.subarray(0, SEED_WRAPPER_PREFIX.byteLength), SEED_WRAPPER_PREFIX), 'ML-KEM-1024 seed OneAsymmetricKey is not the exact seed-only RFC 5958/RFC 9935 DER profile');
  return Buffer.from(input.subarray(SEED_WRAPPER_PREFIX.byteLength));
}

export function encodeV3MlKem1024Spki(value) {
  const ek = validateV3MlKem1024RawEncapsulationKey(value);
  return Buffer.concat([SPKI_PREFIX, ek]);
}

export function parseV3MlKem1024Spki(value) {
  const input = snapshotBytes(value, 'ML-KEM-1024 SubjectPublicKeyInfo');
  assert(input.byteLength === SPKI_BYTES, `ML-KEM-1024 SubjectPublicKeyInfo must be exactly ${SPKI_BYTES} bytes`);
  assert(equalExact(input.subarray(0, SPKI_PREFIX.byteLength), SPKI_PREFIX), 'ML-KEM-1024 SubjectPublicKeyInfo is not the exact RFC 9935 DER profile');
  return validateV3MlKem1024RawEncapsulationKey(input.subarray(SPKI_PREFIX.byteLength));
}

export function normalizeV3MlKem1024PublicKey({ bytes, encodingId }) {
  if (encodingId === 'ML-KEM-1024-RAW-EK-v1') return validateV3MlKem1024RawEncapsulationKey(bytes);
  if (encodingId === 'ML-KEM-1024-RFC9935-SPKI-DER-v1') return parseV3MlKem1024Spki(bytes);
  throw new Error(`unsupported ML-KEM-1024 public key encoding ${encodingId}`);
}

export function deriveV3MlKem1024PublicKeyReference(value) {
  const ek = validateV3MlKem1024RawEncapsulationKey(value);
  const frame = encodeV3PreimageKatFrame({
    purpose: 'public-key-reference/v1',
    fields: [
      { encodedValueHex: Buffer.from('QV-KEY-OBJECT-GENERATION-1', 'ascii').toString('hex'), id: 1, type: 'ASCII_ID' },
      { encodedValueHex: Buffer.from('ML-KEM-1024-FIPS203-v1', 'ascii').toString('hex'), id: 2, type: 'ASCII_ID' },
      { encodedValueHex: Buffer.from('ML-KEM-1024-RAW-EK-v1', 'ascii').toString('hex'), id: 3, type: 'ASCII_ID' },
      { encodedValueHex: ek.toString('hex'), id: 4, type: 'OCTETS' },
    ],
  });
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: createHash('sha3-512').update(frame).digest('hex'),
    objectType: 'public-key',
  };
}

function digestCanonical(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

export function verifyV3MlKem1024KeyProfile(profile) {
  assert(profile?.format === 'quantum-vault-v3-ml-kem-1024-key-profile/v1'
    && profile.status === 'proposed-disabled'
    && profile.ownerAdr === '005', 'ML-KEM key profile identity/status mismatch');
  assert(profile.registration?.keyObjectGeneration === 'QV-KEY-OBJECT-GENERATION-1'
    && profile.registration?.publicKeySuiteId === 'ML-KEM-1024-FIPS203-v1'
    && profile.registration?.canonicalPublicKeyEncodingId === 'ML-KEM-1024-RAW-EK-v1'
    && profile.registration?.publicImportWrapperEncodingId === 'ML-KEM-1024-RFC9935-SPKI-DER-v1'
    && profile.registration?.portablePrivateInterchangeEncodingId === 'ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1', 'ML-KEM key profile registration mismatch');
  assert(profile.algorithm?.oid === '2.16.840.1.101.3.4.4.3'
    && profile.algorithm?.encapsulationKeyBytes === RAW_EK_BYTES
    && profile.algorithm?.decapsulationKeyBytes === EXPANDED_DK_BYTES
    && profile.algorithm?.ciphertextBytes === RAW_EK_BYTES
    && profile.algorithm?.sharedSecretBytes === 32
    && profile.algorithm?.seedBytes === SEED_BYTES, 'ML-KEM key profile geometry mismatch');
  assert(profile.publicImportWrapper?.totalBytes === SPKI_BYTES
    && profile.portablePrivateInterchange?.totalBytes === SEED_WRAPPER_BYTES
    && profile.portablePrivateInterchange?.acceptedChoice === 'seed-context-specific-implicit-0-only'
    && profile.portablePrivateInterchange?.expandedKeyAllowed === false
    && profile.portablePrivateInterchange?.bothAllowed === false
    && profile.portablePrivateInterchange?.attributesAllowed === false
    && profile.portablePrivateInterchange?.publicKeyFieldAllowed === false, 'ML-KEM key wrapper closure mismatch');
  const update = profile.fips203PotentialUpdateDisposition;
  assert(update?.planningNoteDate === '2025-11-17'
    && update?.sourceSha3_512 === 'fa862a7b621f000fadee79f0eeaa80e2e3ea291b2629223016957f3410d4f78fe9a98800076ba55473b43e065a783b950319b12fc8f380a6d928c3d855a7c180'
    && update?.entries?.length === 2
    && update.entries.every((entry) => entry.algorithmOrOutputChange === false)
    && update.qvDisposition === 'reviewed-no-normative-algorithm-key-geometry-or-output-change-incorporated-final-2024-edition-remains-authority', 'FIPS 203 potential-update disposition mismatch');
  assert(profile.failure?.partialKeyOutput === false
    && profile.failure?.sharedSecretOutputOnCheckFailure === false
    && profile.failure?.fallbackProviderOrRepresentation === false, 'ML-KEM key failure contract must fail closed');
  assert(profile.normalization?.providerSerializationAuthority === false
    && profile.normalization?.providerFallback === 'none-provider-or-conversion-failure-makes-that-candidate-unsupported', 'ML-KEM provider normalization must not become format authority or fallback');
  assert(profile.generation?.expandedKeyToSeedRecovery === 'impossible-and-prohibited'
    && profile.generation?.unsupportedProviderRule === 'provider-without-exact-original-seed-output-cannot-perform-portable-key-generation'
    && profile.generation?.portableRelease === 'atomic-explicitly-authorized-final-artifact-transaction-after-all-key-checks', 'ML-KEM portable generation must retain the original seed or remain unsupported');
  assert(digestCanonical(profile) === PROFILE_SHA3_512, 'ML-KEM key profile differs from the authoritative proposed-disabled ADR 005 contract');
  return profile;
}

export const V3_ML_KEM_1024_KEY_CONSTANTS = Object.freeze({
  expandedDecapsulationKeyBytes: EXPANDED_DK_BYTES,
  rawEncapsulationKeyBytes: RAW_EK_BYTES,
  seedBytes: SEED_BYTES,
  seedWrapperBytes: SEED_WRAPPER_BYTES,
  spkiBytes: SPKI_BYTES,
});
