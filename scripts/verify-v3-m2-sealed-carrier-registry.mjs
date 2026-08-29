import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import {
  V3_SEALED_CARRIER_CONTEXTS,
  encodeExploratoryV3SealedCarrierContext,
} from '../src/core/crypto/v3/qenc/contexts.js';
import { buildV3M2SealedCarrierContextKats } from './generate-v3-m2-sealed-context-kats.mjs';
import { readJsonStrict } from './lib/strict-json.mjs';

const REGISTRY_SHA3_512 =
  'a9e4d23921e9ec1accd400d40813af3ecc24339c8decb1e28b17d9cfec9a42d1b28a0a21991c5079ea1a9ccae666219a40c395f008c12cf257a91a6fb3d2c1be';
const SUITE_ID = 'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1';
const CONTEXT_IDS = Object.freeze([
  'sealedCarrierKeyContext',
  'sealedCarrierRecordKeyContext',
  'sealedCarrierRecordAad',
]);
const PROVIDER_ROLES = Object.freeze([
  'carrier-salt',
  'kem-encapsulation',
  'kem-decapsulation-trial',
  'key-check',
  'record-root-key',
  'iv-key',
  'nonce-prefix',
  'record-key',
  'record-encryption',
  'record-decryption',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function sha3_512(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function decodeHex(value, expectedBytes, label) {
  assert(typeof value === 'string' && /^(?:[0-9a-f]{2})+$/.test(value), `${label} is not lowercase hexadecimal octets`);
  const bytes = Buffer.from(value, 'hex');
  assert(bytes.byteLength === expectedBytes, `${label} length mismatch`);
  return bytes;
}

function contextIndex(registry) {
  assert(Array.isArray(registry.contexts) && registry.contexts.length === CONTEXT_IDS.length, 'sealed context registry must contain exactly three contexts');
  const index = new Map(registry.contexts.map((entry) => [entry.id, entry]));
  assert(index.size === CONTEXT_IDS.length && sameJson(registry.contexts.map(({ id }) => id), CONTEXT_IDS), 'sealed context registry order or IDs mismatch');
  return index;
}

function assertFieldTable(actual, expected, label) {
  assert(sameJson(actual.map(({ id, type }) => ({ id, type })), expected), `${label} QVHF field table mismatch`);
}

function verifyContexts(registry, wireProfile) {
  const contexts = contextIndex(registry);
  const key = contexts.get('sealedCarrierKeyContext');
  const recordKey = contexts.get('sealedCarrierRecordKeyContext');
  const recordAad = contexts.get('sealedCarrierRecordAad');
  const keyFields = [
    { id: 1, type: 'UINT64' },
    { id: 2, type: 'ASCII_ID' },
    { id: 3, type: 'ASCII_ID' },
    { id: 4, type: 'OCTETS' },
    { id: 5, type: 'CANONICAL_JCS' },
  ];
  const recordFields = [
    { id: 1, type: 'OCTETS' },
    { id: 2, type: 'UINT64' },
    { id: 3, type: 'UINT64' },
    { id: 4, type: 'UINT64' },
    { id: 5, type: 'UINT64' },
  ];
  assert(key.purposeId === 'sealed-carrier-key-context/v1', 'sealed key-context purpose mismatch');
  assert(recordKey.purposeId === 'sealed-carrier-record-key-context/v1', 'sealed record-key purpose mismatch');
  assert(recordAad.purposeId === 'sealed-carrier-record-aad/v1', 'sealed record-AAD purpose mismatch');
  assert(new Set(registry.contexts.map(({ purposeId }) => purposeId)).size === 3, 'sealed context purposes must be unique');
  for (const context of registry.contexts) {
    assert(context.maximumFrameBytes === 4_096, `${context.id} maximum frame size mismatch`);
    const runtime = V3_SEALED_CARRIER_CONTEXTS[context.id];
    assert(runtime?.purpose === context.purposeId, `${context.id} runtime purpose differs from registry`);
    assert(runtime.maximumBytes === context.maximumFrameBytes, `${context.id} runtime bound differs from registry`);
    assert(sameJson(runtime.fields, context.fields.map(({ type }) => type)), `${context.id} runtime types differ from registry`);
  }
  assertFieldTable(key.fields, keyFields, 'sealed key context');
  assertFieldTable(recordKey.fields, recordFields, 'sealed record-key context');
  assertFieldTable(recordAad.fields, recordFields, 'sealed record AAD');
  assert(key.fields[0].constant === 3
    && key.fields[1].constant === SUITE_ID
    && key.fields[2].constant === 'QV-SEALED-CAPSULE-CONTEXT-v1'
    && key.fields[3].exactBytes === 1_636,
  'sealed key-context constants mismatch');
  for (const context of [recordKey, recordAad]) {
    assert(context.fields[0].exactBytes === 1_668
      && context.fields[2].maximum === 1_048_576
      && context.fields[3].equalsField === 3
      && context.fields[4].maximum === 12_288
      && context.fields[4].greaterThanField === 2,
    `${context.id} geometry constraints mismatch`);
  }
  assert(wireProfile.sealedCarrier.keyContext.purposeId === key.purposeId, 'wire-profile sealed key purpose differs from registry');
  assert(wireProfile.sealedCarrier.recordContext.keyPurposeId === recordKey.purposeId, 'wire-profile record-key purpose differs from registry');
  assert(wireProfile.sealedCarrier.recordContext.aadPurposeId === recordAad.purposeId, 'wire-profile record-AAD purpose differs from registry');
  assertFieldTable(wireProfile.sealedCarrier.keyContext.fields, keyFields, 'wire-profile sealed key context');
  assertFieldTable(wireProfile.sealedCarrier.recordContext.fields, recordFields, 'wire-profile sealed record context');
  assert(registry.semanticValidation.timing === 'before-QVHF-encoding-and-before-any-provider-call'
    && registry.semanticValidation.inputOwnership.includes('reject-shared-array-buffer-views')
    && registry.semanticValidation.keyContextConstants.includes('field-1-exactly-3')
    && registry.semanticValidation.outerCore.includes('one-of-13-closed-class-capacities')
    && registry.semanticValidation.publicKeyReference.includes('objectType-public-key')
    && registry.semanticValidation.recordContext.includes('equal-the-wire-derived-current-record-length')
    && registry.semanticValidation.failure === 'sealed-context-invalid-zero-provider-calls-zero-plaintext-callbacks',
  'sealed runtime semantic-validation contract mismatch');
}

function verifySuite(algorithms, registry, wireProfile) {
  const { suite } = registry;
  const sealed = wireProfile.sealedCarrier;
  assert(suite.id === SUITE_ID && suite.code === 1, 'sealed suite registration mismatch');
  assert(suite.carrierProfileId === sealed.profileId
    && suite.id === sealed.suiteId
    && suite.code === sealed.suiteCode
    && suite.sealingContextProfileId === sealed.sealingContextProfileId
    && suite.sealingContextCode === sealed.sealingContextCode,
  'sealed suite differs from the M2 wire profile');
  assert(suite.kemProfileId === 'ML-KEM-1024-FIPS203-v1'
    && suite.kemCiphertextBytes === 1_568
    && suite.kemSharedSecretBytes === 32,
  'sealed suite ML-KEM registration mismatch');
  assert(suite.kdf === 'KMAC256-fixed-output-SP800-185'
    && suite.aead === 'AES-256-GCM'
    && suite.aeadKeyBytes === 32
    && suite.aeadNonceBytes === 12
    && suite.aeadTagBytes === 16,
  'sealed suite KMAC/AES-GCM registration mismatch');
  assert(suite.recordPlaintextMaximumBytes === sealed.limits.recordPlaintextMaximumBytes
    && suite.recordMaximumCount === sealed.limits.recordMaximumCount
    && sameJson(suite.contextIds, CONTEXT_IDS),
  'sealed suite resource or context registration mismatch');
  const algorithm = algorithms.algorithms.find(({ id }) => id === SUITE_ID);
  assert(algorithm?.kind === 'sealed-carrier-suite'
    && algorithm.ownerAdr === '004'
    && algorithm.eligibility === 'proposed-disabled'
    && algorithm.suiteCode === suite.code
    && algorithm.carrierProfileId === suite.carrierProfileId
    && algorithm.sealingContextProfileId === suite.sealingContextProfileId
    && algorithm.sealingContextCode === suite.sealingContextCode
    && algorithm.semanticRegistry === 'docs/schema/v3/m2/sealed-carrier-registry.json',
  'sealed suite algorithm-registry entry mismatch');
}

function verifyProviderDispatch(registry, providerOperations) {
  assert(providerOperations.status === 'proposed-disabled', 'provider operation registry must remain proposed-disabled');
  const operations = new Map(providerOperations.operations.map((entry) => [entry.id, entry]));
  assert(Array.isArray(registry.providerDispatch)
    && sameJson(registry.providerDispatch.map(({ role }) => role), PROVIDER_ROLES),
  'sealed provider role order or set mismatch');
  for (const dispatch of registry.providerDispatch) {
    const primitive = operations.get(dispatch.primitiveOperationId);
    assert(primitive?.status === 'proposed-disabled', `sealed role ${dispatch.role} references an unavailable or enabled primitive`);
    assert(primitive.semanticContract?.closure === 'complete'
      && primitive.semanticContract.blockers?.length === 0,
    `sealed role ${dispatch.role} references an incomplete primitive contract`);
  }
  const byRole = new Map(registry.providerDispatch.map((entry) => [entry.role, entry]));
  assert(byRole.size === PROVIDER_ROLES.length, 'sealed provider roles must be unique');
  const kmac = [
    ['key-check', 'kmac256-l256', 'sealedCarrierKeyContext', 'QV-v3 sealed carrier key check', 32],
    ['record-root-key', 'kmac256-l256', 'sealedCarrierKeyContext', 'QV-v3 sealed carrier record root', 32],
    ['iv-key', 'kmac256-l256', 'sealedCarrierKeyContext', 'QV-v3 sealed carrier IV key', 32],
    ['nonce-prefix', 'kmac256-l64', 'sealedCarrierKeyContext', 'QV-v3 sealed carrier nonce prefix', 8],
    ['record-key', 'kmac256-l256', 'sealedCarrierRecordKeyContext', 'QV-v3 sealed carrier record key', 32],
  ];
  for (const [role, operation, context, customization, outputBytes] of kmac) {
    const entry = byRole.get(role);
    const primitive = operations.get(operation)?.semanticContract;
    assert(entry.primitiveOperationId === operation
      && entry.inputContextId === context
      && entry.customizationAscii === customization
      && entry.outputBytes === outputBytes
      && primitive?.registeredCustomizations?.includes(customization),
    `sealed ${role} KMAC dispatch mismatch`);
  }
  assert(new Set(kmac.map((entry) => entry[3])).size === kmac.length, 'sealed KMAC customizations must be unique');
  for (const [role, operation] of [
    ['record-encryption', 'aes-256-gcm-encrypt'],
    ['record-decryption', 'aes-256-gcm-decrypt'],
  ]) {
    const entry = byRole.get(role);
    const primitive = operations.get(operation)?.semanticContract;
    const binding = primitive?.compositionBindings?.find(({ id }) => id === 'sealed-carrier-records-v1');
    assert(entry.primitiveOperationId === operation
      && entry.compositionBindingId === 'sealed-carrier-records-v1'
      && entry.aadContextId === 'sealedCarrierRecordAad'
      && entry.nonce.includes('UINT32_BE-recordIndex')
      && binding?.compositionRegistry === 'docs/schema/v3/m2/sealed-carrier-registry.json'
      && binding.recordKeyContextPurpose === 'sealed-carrier-record-key-context/v1'
      && binding.aadPurpose === 'sealed-carrier-record-aad/v1'
      && binding.recordIndexMaximum === 12_287
      && (role !== 'record-decryption'
        || binding.carrierDependentProviderFailurePublicResult === 'locked-or-corrupt')
      && (role !== 'record-encryption'
        || binding.providerFailureResult === 'abort-creation-no-carrier-output'),
    `sealed ${role} AES-GCM dispatch mismatch`);
  }
  assert(byRole.get('record-encryption').input.includes('1048576')
    && byRole.get('record-decryption').input.includes('1048576')
    && byRole.get('record-decryption').repeat.includes('byte-identical-nonce-aad-ciphertext-tag')
    && byRole.get('record-decryption').successfulSchedule.includes('two-times-recordCount')
    && byRole.get('record-decryption').failureSchedule.includes('stop-immediately-after-first')
    && byRole.get('record-decryption').failureSchedule.includes('no-later-record-call'),
  'sealed AES-GCM record or repeat-use semantics mismatch');
  assert(byRole.get('kem-encapsulation').primitiveOperationId === 'ml-kem-1024-encapsulate'
    && byRole.get('kem-decapsulation-trial').primitiveOperationId === 'ml-kem-1024-decapsulate'
    && byRole.get('kem-decapsulation-trial').failure.includes('zero-32-octet-dummy-KMAC-key')
    && byRole.get('kem-decapsulation-trial').failure.includes('continue-all-trials'),
  'sealed ML-KEM dispatch or masked-trial semantics mismatch');
  assert(registry.dispatchRules.providerBindingModel.includes('must-both-match-before-provider-entry')
    && registry.dispatchRules.genericCompositionMetadata.includes('payload-binding-never-inherited')
    && registry.dispatchRules.artifactNegotiation === 'forbidden'
    && registry.dispatchRules.providerFallback === 'forbidden'
    && registry.dispatchRules.purposeOverride === 'forbidden'
    && registry.dispatchRules.customizationOverride === 'forbidden'
    && registry.dispatchRules.outputLengthOverride === 'forbidden'
    && registry.dispatchRules.carrierDependentProviderFailure === 'locked-or-corrupt',
  'sealed closed-dispatch rules mismatch');
}

function verifyKats(registry, kats) {
  assert(sameJson(kats, buildV3M2SealedCarrierContextKats()), 'sealed-carrier context KAT corpus differs from its reproducible source');
  assert(kats.status === 'proposed-disabled-reference-vectors-not-independent-evidence', 'sealed-carrier KAT status overclaims evidence');
  assert(kats.registryPath === 'docs/schema/v3/m2/sealed-carrier-registry.json', 'sealed-carrier KAT registry path mismatch');
  const outerCore = decodeHex(kats.inputs.outerCoreHex, 1_636, 'sealed-carrier KAT outerCore');
  assert(sha3_512(outerCore) === kats.inputs.outerCoreSha3_512, 'sealed-carrier KAT outerCore digest mismatch');
  const keyCheck = decodeHex(kats.inputs.keyCheckHex, 32, 'sealed-carrier KAT keyCheck');
  const referenceJcs = canonicalizeJsonToBytes(kats.inputs.recipientPublicKeyReference);
  assert(Buffer.from(referenceJcs).toString('hex') === kats.inputs.recipientPublicKeyReferenceJcsHex, 'sealed-carrier KAT typed-reference JCS mismatch');
  const header = Buffer.concat([outerCore, keyCheck]);
  const record = kats.inputs.record;
  const values = {
    sealedCarrierKeyContext: [3, registry.suite.id, registry.suite.sealingContextProfileId, outerCore, kats.inputs.recipientPublicKeyReference],
    sealedCarrierRecordKeyContext: [header, record.recordIndex, record.plaintextLength, record.ciphertextLength, record.recordCount],
    sealedCarrierRecordAad: [header, record.recordIndex, record.plaintextLength, record.ciphertextLength, record.recordCount],
  };
  const vectors = new Map(kats.contexts.map((entry) => [entry.id, entry]));
  assert(vectors.size === CONTEXT_IDS.length && sameJson(kats.contexts.map(({ id }) => id), CONTEXT_IDS), 'sealed-carrier KAT context set mismatch');
  for (const contextId of CONTEXT_IDS) {
    const vector = vectors.get(contextId);
    const frame = Buffer.from(encodeExploratoryV3SealedCarrierContext(contextId, values[contextId]));
    assert(vector.purposeId === V3_SEALED_CARRIER_CONTEXTS[contextId].purpose, `${contextId} KAT purpose mismatch`);
    assert(vector.expectedFrameBytes === frame.byteLength, `${contextId} KAT frame length mismatch`);
    assert(vector.expectedFrameHex === frame.toString('hex'), `${contextId} KAT frame bytes mismatch`);
    assert(vector.expectedSha3_512 === sha3_512(frame), `${contextId} KAT digest mismatch`);
  }
  const expectedNegatives = [
    ['record-aad-as-record-key', 'sealedCarrierRecordKeyContext', 'sealedCarrierRecordAad'],
    ['record-key-as-record-aad', 'sealedCarrierRecordAad', 'sealedCarrierRecordKeyContext'],
  ];
  assert(kats.purposeSubstitutionNegatives.length === expectedNegatives.length, 'sealed purpose-substitution negative count mismatch');
  for (let index = 0; index < expectedNegatives.length; index += 1) {
    const negative = kats.purposeSubstitutionNegatives[index];
    const [id, requiredContextId, suppliedContextId] = expectedNegatives[index];
    assert(negative.id === id
      && negative.requiredContextId === requiredContextId
      && negative.suppliedContextId === suppliedContextId
      && negative.expectedError === 'sealed-context-purpose-mismatch'
      && negative.expectedProviderCallCount === 0
      && negative.plaintextCallbackForbidden === true,
    `sealed purpose-substitution negative ${id} mismatch`);
    assert(vectors.get(requiredContextId).purposeId !== vectors.get(suppliedContextId).purposeId
      && vectors.get(requiredContextId).expectedFrameHex !== vectors.get(suppliedContextId).expectedFrameHex,
    `sealed purpose-substitution negative ${id} does not substitute a distinct exact purpose/frame`);
  }
}

export function verifyV3M2SealedCarrierRegistry({
  algorithms,
  kats,
  providerOperations,
  registry,
  reviewPhase,
  wireProfile,
}) {
  assert(registry.format === 'quantum-vault-v3-m2-sealed-carrier-registry/v1', 'sealed-carrier registry format mismatch');
  assert(registry.status === 'proposed-disabled', 'sealed-carrier registry must remain proposed-disabled');
  for (const flag of [
    'conformingBytesEnabled',
    'providerOperationsEnabled',
    'providerPlanEnabled',
    'plaintextReleaseEnabled',
    'providerAuthority',
  ]) assert(registry[flag] === false, `sealed-carrier registry must keep ${flag} false`);
  for (const standard of [
    'NIST-FIPS-203-final-2024-08-13',
    'NIST-SP-800-38D-final-2007-11-28',
    'NIST-SP-800-185-final-2016-12-22',
    'RFC-5958-2010-08',
    'RFC-8785-2020-06',
    'RFC-9935-2026-03',
  ]) assert(registry.standards.includes(standard), `sealed-carrier standards inventory omits ${standard}`);
  assert(reviewPhase.phase === 'm1-exploratory', 'sealed-carrier registry must not promote the review phase');
  assert(wireProfile.status === 'proposed-disabled'
    && wireProfile.providerOperationsEnabled === false
    && wireProfile.conformingBytesEnabled === false
    && wireProfile.plaintextReleaseEnabled === false,
  'sealed-carrier wire profile must remain proposed-disabled');
  assert(registry.qvhf.magic === 'QVHF'
    && registry.qvhf.version === 1
    && registry.qvhf.formatGenerationId === 'qv-v3'
    && registry.qvhf.profileId === 'qv-hash-frame-v1'
    && registry.qvhf.integerEncoding === 'unsigned-big-endian'
    && registry.qvhf.fieldFlags === 0
    && registry.qvhf.callerSuppliedPurposeAllowed === false,
  'sealed-carrier QVHF framing or dispatch mismatch');
  verifySuite(algorithms, registry, wireProfile);
  verifyContexts(registry, wireProfile);
  verifyProviderDispatch(registry, providerOperations);
  verifyKats(registry, kats);
  assert(registry.crossLanguageEvidence.status === 'required-before-m2-completion'
    && registry.crossLanguageEvidence.purposeSubstitutionMustFail === true,
  'sealed-carrier cross-language evidence gate mismatch');
  assert(sha3_512(canonicalizeJsonToBytes(registry)) === REGISTRY_SHA3_512, 'sealed-carrier registry SHA3-512 pin mismatch');
  return {
    contexts: registry.contexts.length,
    conformingBytesEnabled: registry.conformingBytesEnabled,
    providerOperationsEnabled: registry.providerOperationsEnabled,
    providerRoles: registry.providerDispatch.length,
    status: registry.status,
    suiteId: registry.suite.id,
  };
}

export async function runV3M2SealedCarrierRegistryCheck({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const root = rootDir || resolve(scriptDir, '..');
  const read = (path) => readJsonStrict(resolve(root, path));
  return verifyV3M2SealedCarrierRegistry({
    algorithms: await read('docs/schema/v3/registry/algorithms.json'),
    kats: await read('docs/schema/corpus/v3/m2/sealed-carrier-contexts.kat.json'),
    providerOperations: await read('docs/schema/v3/registry/provider-operations.json'),
    registry: await read('docs/schema/v3/m2/sealed-carrier-registry.json'),
    reviewPhase: await read('docs/schema/v3/registry/review-phase.json'),
    wireProfile: await read('docs/schema/v3/m2/wire-profiles.json'),
  });
}

async function main() {
  const report = await runV3M2SealedCarrierRegistryCheck();
  console.log(`V3 M2 sealed carrier: VALID ${report.status.toUpperCase()} (${report.contexts} contexts, ${report.providerRoles} closed provider roles, ${Number(report.providerOperationsEnabled)} enabled provider paths)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 M2 sealed carrier: FAIL: ${error.message}`);
    process.exit(1);
  });
}
