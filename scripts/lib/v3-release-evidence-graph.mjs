import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createSchemaRegistry } from './json-schema-lite.mjs';
import { parseJsonBytesStrict } from './strict-json.mjs';

const DIGEST_ALGORITHM = 'QV-DIGEST-SHA3-512-v1';
const TYPED_REFERENCE_KEYS = ['digestAlgorithm', 'digestValue', 'objectType'];
const TYPED_REFERENCE_PATTERN = /^[0-9a-f]{128}$/;
const ASCII_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const PORTABLE_PATH_PATTERN = /^(?!.*(?:^|\/)\.{1,2}(?:\/|$))(?!.*(?:^|\/)[^/]*\.(?:\/|$))(?!.*(?:^|\/)(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][1-9]|[Ll][Pp][Tt][1-9])(?:\.[^/]*)?(?:\/|$))[A-Za-z0-9_@+.-]+(?:\/[A-Za-z0-9_@+.-]+)*$/;
export const V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID = 'QV-BUILD-ARTIFACT-BYTES-v1';
export const V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES = 1024 * 1024;
export const V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES = 16 * 1024 * 1024;

export const V3_RELEASE_EVIDENCE_ORDERING_RULES = Object.freeze([
  Object.freeze({ path: 'audit-scope.dependencyRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'audit-scope.excludedPaths', key: 'utf16-string' }),
  Object.freeze({ path: 'audit-scope.findings', key: 'findingId' }),
  Object.freeze({ path: 'audit-scope.includedPaths', key: 'utf16-string' }),
  Object.freeze({ path: 'audit-scope.invariantIds', key: 'utf16-string' }),
  Object.freeze({ path: 'audit-scope.normativeInputRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'audit-scope.reviewerClaims', key: 'role-identityClaim' }),
  Object.freeze({ path: 'audit-scope.runtimeProviderRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'implementation-manifest.buildInvocation.configurationRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'implementation-manifest.buildInvocation.features', key: 'utf16-string' }),
  Object.freeze({ path: 'implementation-manifest.cryptoProviders', key: 'operationId-target-providerId' }),
  Object.freeze({ path: 'implementation-manifest.dependencyGraphs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'implementation-manifest.environmentProfile.variables', key: 'name' }),
  Object.freeze({ path: 'implementation-manifest.normativeInputs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'implementation-manifest.outputs', key: 'path' }),
  Object.freeze({ path: 'implementation-manifest.runtimeToolchains', key: 'kind-name-target' }),
  Object.freeze({ path: 'implementation-manifest.source.generatedSourceRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'implementation-manifest.source.patchRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'local-capability-report.operationResults', key: 'operationId-providerId' }),
  Object.freeze({ path: 'offline-input-archive.archiveEntries', key: 'path' }),
  Object.freeze({ path: 'offline-input-archive.archiveEntries[].upstreamIntegrity', key: 'originProfile-algorithm' }),
  Object.freeze({ path: 'offline-input-archive.inputClassCoverage', key: 'inputClass' }),
  Object.freeze({ path: 'offline-input-inventory.requiredInputClasses', key: 'id' }),
  Object.freeze({ path: 'provenance.byproductRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'provenance.materialRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'provenance.providerReportRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'provenance.subjectRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-evidence-snapshot.auditScopeRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-evidence-snapshot.provenanceRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-evidence-snapshot.reproductionReportRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-evidence-snapshot.sbomRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-evidence-snapshot.testEvidenceRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-evidence-snapshot.vulnerabilitySnapshotRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'release-preservation-inventory.inventoryEntries', key: 'path' }),
  Object.freeze({ path: 'reproduction.builderRuns', key: 'runId' }),
  Object.freeze({ path: 'reproduction.builderRuns[].outputRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'reproduction.candidateSubjectRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'reproduction.comparisons', key: 'subjectPath' }),
  Object.freeze({ path: 'reproduction.exclusions', key: 'role-innerSubjectRef' }),
  Object.freeze({ path: 'sbom-envelope.subjectRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'test-evidence.providerQualificationRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'test-evidence.runnerRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'test-evidence.suites', key: 'suiteId' }),
  Object.freeze({ path: 'vulnerability-snapshot.advisoryDatabaseRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'vulnerability-snapshot.findings', key: 'advisoryId-affectedComponent' }),
  Object.freeze({ path: 'vulnerability-snapshot.scannerRefs', key: 'objectType-digestValue' }),
  Object.freeze({ path: 'vulnerability-snapshot.subjectRefs', key: 'objectType-digestValue' }),
]);

const ROLE_SCHEMA_FILES = Object.freeze({
  'audit-scope': 'audit-scope.schema.json',
  'implementation-manifest': 'implementation-manifest.schema.json',
  'offline-input-archive': 'offline-input-archive.schema.json',
  provenance: 'provenance.schema.json',
  'release-evidence-snapshot': 'release-evidence-snapshot.schema.json',
  'release-preservation-inventory': 'release-preservation-inventory.schema.json',
  reproduction: 'reproduction.schema.json',
  'sbom-envelope': 'sbom-envelope.schema.json',
  'test-evidence': 'test-evidence.schema.json',
  'vulnerability-snapshot': 'vulnerability-snapshot.schema.json',
});
const AUTHORITATIVE_SCHEMA_CONTRACTS = Object.freeze({
  'audit-scope.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/audit-scope.schema.json',
    sha3_512: '1adcf17debdcdd97d284869c87b0e7adc1f741ef10bc9b9f36e88f4afc81a077f9d25fc8cd4eda638e9409f5701dafce6c34efe11793b91fec15fcac05382830',
  }),
  'common.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/common.schema.json',
    sha3_512: 'ee2a31f76be2cab6f6021c03b2401dffbaa6c70a6fd00771f412c91b73aa86c2925753dc77ee4e278cff225971e52fb472b67335025c760c85986b6d7b7b750f',
  }),
  'implementation-manifest.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/implementation-manifest.schema.json',
    sha3_512: '440b07e6575232fb868cf064426c6ebd39aedf7f1eb046dc49a64734d6050e492a2a0935975d2b8301200552aa3327004c3955c28eb7dde02deeaa5a23d78e8f',
  }),
  'offline-input-archive.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/offline-input-archive.schema.json',
    sha3_512: 'dcc0bf28d986094b00cbec715034433d33eb90ad44a56d3ff99ca2485e99d584bf02bb97342f4c2e4266cc77944208794e9a3faddb992a1721acc98f64e10cc2',
  }),
  'provenance.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/provenance.schema.json',
    sha3_512: '9a60e1c41ba07ef4ba2cd75edfca0218d6a589889e679fea20e9024e8af343d949ddb03d0c1087e002e192ccb5923116916b2d07e3f3b8b6798f81a073ff0cfa',
  }),
  'release-evidence-snapshot.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/release-evidence-snapshot.schema.json',
    sha3_512: 'fc2825b6b4ddae2145659d12bc423a6a6275b9c206dce5ebc49e0c94582915a2b02279356854414b626ecab53c6e2aa24466666f45b1cae938cd3cbc511878ce',
  }),
  'release-preservation-inventory.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/release-preservation-inventory.schema.json',
    sha3_512: 'c986d6dbf4e179acf426ace947cfde2d04ac29927627f517cc1d7140214243f18dbdfe1f1d9a3065b382e1e01d8c19e351e5a8fd19b9d93892f5b35515408da2',
  }),
  'reproduction.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/reproduction.schema.json',
    sha3_512: 'deab503940c9b4ad3c83afc31ea9c8d3dddf07d83832a5f4cf16746f09178644bbf9d4fb923ca5679b825cbc1a2138b6f5647f1fbb566249ee8ad64f2f141423',
  }),
  'sbom-envelope.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/sbom-envelope.schema.json',
    sha3_512: '75746a9466fdaa5da053e5a89291cecc8ba27f2c6486949a1ff7d1d65fabaa07aff4eb9e6792355845d7a953225da6191274c60a00b5fb3c8aa0e8e5dd594bd6',
  }),
  'test-evidence.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/test-evidence.schema.json',
    sha3_512: '1b78adb6b399fdcfa333e6cd2cd2670387277877a8d4fc22046620fdd95b7b4079c5cc9cc6ba0476febb7a787bd1630114adedaa75436e032f2b31ea0605caa7',
  }),
  'vulnerability-snapshot.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/vulnerability-snapshot.schema.json',
    sha3_512: '06cc7f3ea377142c680f1542d3bf837f2d099355bfd892610e2af25d898cc967dedc2158d482c48bd71aadf3d04bb6b98fff67c80c2dcfdac7c2ad3e299e183a',
  }),
});
const RELEASE_ROLE_TYPES = new Set(Object.keys(ROLE_SCHEMA_FILES));
const PRESERVABLE_ROLE_TYPES = new Set([
  'audit-scope',
  'implementation-manifest',
  'offline-input-archive',
  'provenance',
  'reproduction',
  'sbom-envelope',
  'test-evidence',
  'vulnerability-snapshot',
]);

export const V3_RELEASE_EVIDENCE_RELATIONSHIPS = Object.freeze([
  Object.freeze({ sourceType: 'implementation-manifest', path: '$.offlineInputArchiveRef', targetTypes: Object.freeze(['offline-input-archive']) }),
  Object.freeze({ sourceType: 'reproduction', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'sbom-envelope', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'provenance', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'audit-scope', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'audit-scope', path: '$.reproductionReportRef', targetTypes: Object.freeze(['reproduction']) }),
  Object.freeze({ sourceType: 'test-evidence', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'vulnerability-snapshot', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'release-preservation-inventory', path: '$.inventoryEntries[*].objectRef', targetTypes: Object.freeze([...PRESERVABLE_ROLE_TYPES].sort()) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.implementationManifestRef', targetTypes: Object.freeze(['implementation-manifest']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.preservationInventoryRef', targetTypes: Object.freeze(['release-preservation-inventory']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.auditScopeRefs[*]', targetTypes: Object.freeze(['audit-scope']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.provenanceRefs[*]', targetTypes: Object.freeze(['provenance']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.reproductionReportRefs[*]', targetTypes: Object.freeze(['reproduction']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.sbomRefs[*]', targetTypes: Object.freeze(['sbom-envelope']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.testEvidenceRefs[*]', targetTypes: Object.freeze(['test-evidence']) }),
  Object.freeze({ sourceType: 'release-evidence-snapshot', path: '$.vulnerabilitySnapshotRefs[*]', targetTypes: Object.freeze(['vulnerability-snapshot']) }),
]);

function relationshipPathPattern(path) {
  const escaped = path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^${escaped.replace(/\\\[\\\*\\\]/g, '\\[\\d+\\]')}$`);
}

const RELATIONSHIP_MATCHERS = V3_RELEASE_EVIDENCE_RELATIONSHIPS.map((entry) => ({
  ...entry,
  pattern: relationshipPathPattern(entry.path),
}));

const DEFAULT_LIMITS = Object.freeze({
  maxObjectRecords: 4096,
  maxResourceRecords: 65535,
  maxObjectBytes: V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES,
  maxResourceBytes: V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES,
  maxTotalObjectBytes: 64 * 1024 * 1024,
  maxTotalResourceBytes: 64 * 1024 * 1024,
  maxJsonDepth: 24,
  maxTraversalDepth: 4096,
});

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export class V3ReleaseEvidenceGraphError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'V3ReleaseEvidenceGraphError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new V3ReleaseEvidenceGraphError(code, message);
}

function requireCondition(condition, code, message) {
  if (!condition) fail(code, message);
}

function abortIfRequested(signal) {
  if (signal?.aborted) fail('RELEASE_GRAPH_ABORTED', 'verification was cancelled');
}

function exactKeys(value, keys) {
  return isPlainObject(value) && sameJson(Object.keys(value).sort(compareText), [...keys].sort(compareText));
}

function validateTypedReference(reference, label) {
  requireCondition(exactKeys(reference, TYPED_REFERENCE_KEYS), 'INVALID_TYPED_REFERENCE', `${label} must contain exactly digestAlgorithm, digestValue, and objectType`);
  requireCondition(reference.digestAlgorithm === DIGEST_ALGORITHM, 'INVALID_TYPED_REFERENCE', `${label} uses an unsupported digest algorithm`);
  requireCondition(typeof reference.digestValue === 'string' && TYPED_REFERENCE_PATTERN.test(reference.digestValue), 'INVALID_TYPED_REFERENCE', `${label} has an invalid SHA3-512 digest value`);
  requireCondition(typeof reference.objectType === 'string' && ASCII_ID_PATTERN.test(reference.objectType), 'INVALID_TYPED_REFERENCE', `${label} has an invalid object type`);
  return reference;
}

export function v3ReleaseReferenceKey(reference) {
  validateTypedReference(reference, 'typed reference');
  return `${reference.objectType}\u0000${reference.digestAlgorithm}\u0000${reference.digestValue}`;
}

function lengthPrefixedAscii(value, label) {
  requireCondition(typeof value === 'string' && ASCII_ID_PATTERN.test(value), 'INVALID_RELEASE_IDENTITY_PREIMAGE', `${label} is not an ASCII identifier`);
  const bytes = Buffer.from(value, 'ascii');
  requireCondition(bytes.byteLength <= 0xffff, 'INVALID_RELEASE_IDENTITY_PREIMAGE', `${label} exceeds the u16 bound`);
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.byteLength);
  return [length, bytes];
}

function deriveQvHashFrameSha3({ fields, purpose }) {
  const hash = createHash('sha3-512');
  hash.update(Buffer.from('QVHF', 'ascii'));
  hash.update(Buffer.from([0x00, 0x01]));
  for (const chunk of lengthPrefixedAscii('qv-v3', 'format generation')) hash.update(chunk);
  for (const chunk of lengthPrefixedAscii('qv-hash-frame-v1', 'preimage profile')) hash.update(chunk);
  for (const chunk of lengthPrefixedAscii(purpose, 'purpose')) hash.update(chunk);
  const count = Buffer.alloc(2);
  count.writeUInt16BE(fields.length);
  hash.update(count);
  let previousId = 0;
  const typeCodes = { ASCII_ID: 0x02, CANONICAL_JCS: 0x06, OCTETS: 0x01 };
  for (const field of fields) {
    requireCondition(Number.isSafeInteger(field.id) && field.id > previousId && field.id <= 0xffff, 'INVALID_RELEASE_IDENTITY_PREIMAGE', 'identity field IDs must be increasing u16 values');
    requireCondition(Object.hasOwn(typeCodes, field.type), 'INVALID_RELEASE_IDENTITY_PREIMAGE', `unsupported identity field type ${field.type}`);
    requireCondition(field.bytes instanceof Uint8Array, 'INVALID_RELEASE_IDENTITY_PREIMAGE', `identity field ${field.id} must be bytes`);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(field.id, 0);
    header[2] = typeCodes[field.type];
    header.writeBigUInt64BE(BigInt(field.bytes.byteLength), 4);
    hash.update(header);
    hash.update(field.bytes);
    previousId = field.id;
  }
  return hash.digest('hex');
}

export function deriveV3ReleaseEvidenceReference({ bytes, objectType }) {
  requireCondition(bytes instanceof Uint8Array, 'INVALID_RELEASE_IDENTITY_INPUT', 'identity source bytes must be Uint8Array bytes');
  requireCondition(typeof SharedArrayBuffer === 'undefined' || !(bytes.buffer instanceof SharedArrayBuffer), 'SHARED_RELEASE_BYTES_FORBIDDEN', 'identity source must not use concurrently mutable SharedArrayBuffer storage');
  requireCondition(typeof objectType === 'string' && ASCII_ID_PATTERN.test(objectType), 'INVALID_RELEASE_IDENTITY_INPUT', 'identity object type is invalid');
  const identityBytes = Buffer.from(bytes);
  let purpose;
  let fields;
  if (RELEASE_ROLE_TYPES.has(objectType)) {
    requireCondition(identityBytes.byteLength <= V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES, 'RELEASE_GRAPH_RESOURCE_LIMIT', `package object exceeds ${V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES} bytes`);
    let document;
    try {
      document = parseJsonBytesStrict(identityBytes, {
        source: `${objectType} identity source`,
        maxBytes: V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES,
        maxDepth: 64,
      });
      requireCondition(Buffer.from(canonicalizeJsonToBytes(document)).equals(identityBytes), 'NONCANONICAL_RELEASE_OBJECT', `${objectType} identity source is not exact RFC 8785 bytes`);
    } catch (error) {
      if (error instanceof V3ReleaseEvidenceGraphError) throw error;
      fail('INVALID_RELEASE_IDENTITY_PREIMAGE', `${objectType} identity source is invalid: ${error?.message || error}`);
    }
    requireCondition(document?.objectType === objectType, 'CROSS_TYPE_REFERENCE', `${objectType} identity source has a different objectType`);
    purpose = 'package-object-id/v1';
    fields = [
      { bytes: Buffer.from(objectType, 'ascii'), id: 1, type: 'ASCII_ID' },
      { bytes: identityBytes, id: 2, type: 'CANONICAL_JCS' },
    ];
  } else {
    requireCondition(objectType === 'build-artifact', 'UNSUPPORTED_RELEASE_RESOURCE_TYPE', `release resource type ${objectType} is not build-artifact`);
    requireCondition(identityBytes.byteLength <= V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES, 'RELEASE_GRAPH_RESOURCE_LIMIT', `build artifact exceeds ${V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES} bytes`);
    purpose = 'build-artifact-id/v1';
    fields = [
      { bytes: Buffer.from(V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID, 'ascii'), id: 1, type: 'ASCII_ID' },
      { bytes: identityBytes, id: 2, type: 'OCTETS' },
    ];
  }
  return {
    digestAlgorithm: DIGEST_ALGORITHM,
    digestValue: deriveQvHashFrameSha3({ fields, purpose }),
    objectType,
  };
}

function referenceEqual(left, right) {
  return v3ReleaseReferenceKey(left) === v3ReleaseReferenceKey(right);
}

function verifyRecordIdentity(reference, bytes, label) {
  const derived = deriveV3ReleaseEvidenceReference({ bytes, objectType: reference.objectType });
  requireCondition(referenceEqual(reference, derived), reference.objectType === 'build-artifact'
    ? 'BUILD_ARTIFACT_IDENTITY_MISMATCH'
    : 'PACKAGE_OBJECT_IDENTITY_MISMATCH', `${label} reference does not match its exact qv-hash-frame-v1 SHA3-512 preimage`);
}

function validateLimits(overrides = {}) {
  requireCondition(isPlainObject(overrides), 'INVALID_RELEASE_GRAPH_LIMIT', 'limits must be a plain object');
  const limits = { ...DEFAULT_LIMITS };
  for (const [name, value] of Object.entries(overrides)) {
    requireCondition(Object.hasOwn(DEFAULT_LIMITS, name), 'INVALID_RELEASE_GRAPH_LIMIT', `unknown limit ${name}`);
    requireCondition(Number.isSafeInteger(value) && value >= 1 && value <= DEFAULT_LIMITS[name], 'INVALID_RELEASE_GRAPH_LIMIT', `${name} must be a positive safe integer no greater than the verifier ceiling`);
    limits[name] = value;
  }
  return limits;
}

function assertRecordArray(records, maxRecords, label) {
  requireCondition(Array.isArray(records), 'INVALID_RELEASE_GRAPH_INPUT', `${label} must be an array`);
  requireCondition(records.length <= maxRecords, 'RELEASE_GRAPH_RESOURCE_LIMIT', `${label} exceeds ${maxRecords} records`);
}

function asBoundedBytes(value, maxBytes, label) {
  requireCondition(value instanceof Uint8Array, 'INVALID_RELEASE_GRAPH_INPUT', `${label} must be Uint8Array bytes`);
  requireCondition(value.byteLength <= maxBytes, 'RELEASE_GRAPH_RESOURCE_LIMIT', `${label} exceeds ${maxBytes} bytes`);
  requireCondition(typeof SharedArrayBuffer === 'undefined' || !(value.buffer instanceof SharedArrayBuffer), 'SHARED_RELEASE_BYTES_FORBIDDEN', `${label} must not use concurrently mutable SharedArrayBuffer storage`);
  return Buffer.from(value);
}

function addTotal(total, amount, maximum, label) {
  requireCondition(Number.isSafeInteger(total) && Number.isSafeInteger(amount) && total <= maximum - amount, 'RELEASE_GRAPH_RESOURCE_LIMIT', `${label} exceeds ${maximum} bytes`);
  return total + amount;
}

function collectTypedReferences(value, path = '$', out = []) {
  if (!value || typeof value !== 'object') return out;
  if (isPlainObject(value)
    && Object.hasOwn(value, 'digestAlgorithm')
    && Object.hasOwn(value, 'digestValue')
    && Object.hasOwn(value, 'objectType')) {
    validateTypedReference(value, path);
    out.push({ path, reference: value });
    return out;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) collectTypedReferences(value[index], `${path}[${index}]`, out);
    return out;
  }
  for (const [name, child] of Object.entries(value)) collectTypedReferences(child, `${path}.${name}`, out);
  return out;
}

function relationshipFor(sourceType, path) {
  return RELATIONSHIP_MATCHERS.find((entry) => entry.sourceType === sourceType && entry.pattern.test(path)) || null;
}

function assertReferenceArray(references, label, { sorted = true } = {}) {
  requireCondition(Array.isArray(references), 'INVALID_REFERENCE_ARRAY', `${label} must be an array`);
  const keys = references.map((reference, index) => v3ReleaseReferenceKey(validateTypedReference(reference, `${label}[${index}]`)));
  requireCondition(new Set(keys).size === keys.length, 'DUPLICATE_TYPED_REFERENCE', `${label} contains a duplicate typed reference`);
  if (sorted) requireCondition(sameJson(keys, [...keys].sort(compareText)), 'NONCANONICAL_REFERENCE_ORDER', `${label} is not in canonical reference order`);
  return keys;
}

function referenceOrderingKey(reference) {
  validateTypedReference(reference, 'ordered typed reference');
  return [reference.objectType, reference.digestValue];
}

function compareSemanticKeys(left, right) {
  const leftParts = Array.isArray(left) ? left : [left];
  const rightParts = Array.isArray(right) ? right : [right];
  const length = Math.max(leftParts.length, rightParts.length);
  for (let index = 0; index < length; index += 1) {
    if (index >= leftParts.length) return -1;
    if (index >= rightParts.length) return 1;
    const compared = compareText(leftParts[index], rightParts[index]);
    if (compared !== 0) return compared;
  }
  return 0;
}

function assertStrictSemanticOrder(values, keyFor, label) {
  requireCondition(Array.isArray(values), 'INVALID_RELEASE_ORDERING_INPUT', `${label} must be an array`);
  let previous = null;
  for (let index = 0; index < values.length; index += 1) {
    const key = keyFor(values[index]);
    const parts = Array.isArray(key) ? key : [key];
    requireCondition(parts.length > 0 && parts.every((part) => typeof part === 'string'), 'INVALID_RELEASE_ORDERING_INPUT', `${label}[${index}] has an invalid semantic key`);
    if (previous !== null) {
      requireCondition(compareSemanticKeys(previous, parts) < 0, 'NONCANONICAL_SEMANTIC_ORDER', `${label} must be strictly ordered by its declared semantic key`);
    }
    previous = parts;
  }
}

export function verifyV3ReleaseEvidenceDocumentOrdering(document) {
  const refs = (values, label) => assertStrictSemanticOrder(values, referenceOrderingKey, label);
  const text = (values, label) => assertStrictSemanticOrder(values, (value) => value, label);
  if (document.objectType === 'audit-scope') {
    refs(document.dependencyRefs, 'audit-scope.dependencyRefs');
    text(document.excludedPaths, 'audit-scope.excludedPaths');
    assertStrictSemanticOrder(document.findings, (entry) => entry.findingId, 'audit-scope.findings');
    text(document.includedPaths, 'audit-scope.includedPaths');
    text(document.invariantIds, 'audit-scope.invariantIds');
    refs(document.normativeInputRefs, 'audit-scope.normativeInputRefs');
    assertStrictSemanticOrder(document.reviewerClaims, (entry) => [entry.role, entry.identityClaim], 'audit-scope.reviewerClaims');
    refs(document.runtimeProviderRefs, 'audit-scope.runtimeProviderRefs');
  } else if (document.objectType === 'implementation-manifest') {
    refs(document.buildInvocation.configurationRefs, 'implementation-manifest.buildInvocation.configurationRefs');
    text(document.buildInvocation.features, 'implementation-manifest.buildInvocation.features');
    assertStrictSemanticOrder(document.cryptoProviders, (entry) => [entry.operationId, entry.target, entry.providerId], 'implementation-manifest.cryptoProviders');
    const providerAssignments = new Set();
    for (const provider of document.cryptoProviders) {
      const assignment = `${provider.operationId}\u0000${provider.target}`;
      requireCondition(!providerAssignments.has(assignment), 'DUPLICATE_PROVIDER_OPERATION_ASSIGNMENT', `implementation-manifest.cryptoProviders assigns more than one provider to ${provider.operationId}/${provider.target}`);
      providerAssignments.add(assignment);
    }
    refs(document.dependencyGraphs, 'implementation-manifest.dependencyGraphs');
    assertStrictSemanticOrder(document.environmentProfile.variables, (entry) => entry.name, 'implementation-manifest.environmentProfile.variables');
    refs(document.normativeInputs, 'implementation-manifest.normativeInputs');
    assertStrictSemanticOrder(document.outputs, (entry) => entry.path, 'implementation-manifest.outputs');
    assertStrictSemanticOrder(document.runtimeToolchains, (entry) => [entry.kind, entry.name, entry.target], 'implementation-manifest.runtimeToolchains');
    refs(document.source.generatedSourceRefs, 'implementation-manifest.source.generatedSourceRefs');
    refs(document.source.patchRefs, 'implementation-manifest.source.patchRefs');
  } else if (document.objectType === 'offline-input-archive') {
    assertStrictSemanticOrder(document.archiveEntries, (entry) => entry.path, 'offline-input-archive.archiveEntries');
    for (const [index, entry] of document.archiveEntries.entries()) {
      assertStrictSemanticOrder(entry.upstreamIntegrity, (integrity) => [integrity.originProfile, integrity.algorithm], `offline-input-archive.archiveEntries[${index}].upstreamIntegrity`);
    }
    assertStrictSemanticOrder(document.inputClassCoverage, (entry) => entry.inputClass, 'offline-input-archive.inputClassCoverage');
  } else if (document.objectType === 'provenance') {
    refs(document.byproductRefs, 'provenance.byproductRefs');
    refs(document.materialRefs, 'provenance.materialRefs');
    refs(document.providerReportRefs, 'provenance.providerReportRefs');
    refs(document.subjectRefs, 'provenance.subjectRefs');
  } else if (document.objectType === 'release-evidence-snapshot') {
    refs(document.auditScopeRefs, 'release-evidence-snapshot.auditScopeRefs');
    refs(document.provenanceRefs, 'release-evidence-snapshot.provenanceRefs');
    refs(document.reproductionReportRefs, 'release-evidence-snapshot.reproductionReportRefs');
    refs(document.sbomRefs, 'release-evidence-snapshot.sbomRefs');
    refs(document.testEvidenceRefs, 'release-evidence-snapshot.testEvidenceRefs');
    refs(document.vulnerabilitySnapshotRefs, 'release-evidence-snapshot.vulnerabilitySnapshotRefs');
  } else if (document.objectType === 'release-preservation-inventory') {
    assertStrictSemanticOrder(document.inventoryEntries, (entry) => entry.path, 'release-preservation-inventory.inventoryEntries');
  } else if (document.objectType === 'reproduction') {
    assertStrictSemanticOrder(document.builderRuns, (entry) => entry.runId, 'reproduction.builderRuns');
    for (const [index, run] of document.builderRuns.entries()) refs(run.outputRefs, `reproduction.builderRuns[${index}].outputRefs`);
    refs(document.candidateSubjectRefs, 'reproduction.candidateSubjectRefs');
    assertStrictSemanticOrder(document.comparisons, (entry) => entry.subjectPath, 'reproduction.comparisons');
    assertStrictSemanticOrder(document.exclusions, (entry) => [entry.role, ...referenceOrderingKey(entry.innerSubjectRef)], 'reproduction.exclusions');
  } else if (document.objectType === 'sbom-envelope') {
    refs(document.subjectRefs, 'sbom-envelope.subjectRefs');
  } else if (document.objectType === 'test-evidence') {
    refs(document.providerQualificationRefs, 'test-evidence.providerQualificationRefs');
    refs(document.runnerRefs, 'test-evidence.runnerRefs');
    assertStrictSemanticOrder(document.suites, (entry) => entry.suiteId, 'test-evidence.suites');
  } else if (document.objectType === 'vulnerability-snapshot') {
    refs(document.advisoryDatabaseRefs, 'vulnerability-snapshot.advisoryDatabaseRefs');
    assertStrictSemanticOrder(document.findings, (entry) => [entry.advisoryId, entry.affectedComponent], 'vulnerability-snapshot.findings');
    refs(document.scannerRefs, 'vulnerability-snapshot.scannerRefs');
    refs(document.subjectRefs, 'vulnerability-snapshot.subjectRefs');
  } else if (document.objectType === 'local-capability-report') {
    assertStrictSemanticOrder(document.operationResults, (entry) => [entry.operationId, entry.providerId], 'local-capability-report.operationResults');
  } else if (document.format === 'quantum-vault-v3-offline-input-inventory/v1') {
    assertStrictSemanticOrder(document.requiredInputClasses, (entry) => entry.id, 'offline-input-inventory.requiredInputClasses');
  } else {
    fail('UNSUPPORTED_RELEASE_OBJECT_TYPE', 'semantic ordering received an unsupported release document');
  }
}

function assertPortablePathCollection(paths, label) {
  requireCondition(Array.isArray(paths), 'INVALID_PORTABLE_PATH', `${label} must be an array`);
  const caseFolded = new Map();
  for (let index = 0; index < paths.length; index += 1) {
    const path = paths[index];
    requireCondition(typeof path === 'string' && path.length <= 1024 && PORTABLE_PATH_PATTERN.test(path), 'INVALID_PORTABLE_PATH', `${label}[${index}] is not canonical`);
    const alias = path.toLowerCase();
    requireCondition(!caseFolded.has(alias), 'PORTABLE_PATH_ALIAS', `${label} contains case-fold aliases ${caseFolded.get(alias)} and ${path}`);
    caseFolded.set(alias, path);
  }
}

function setEquals(left, right) {
  if (left.size !== right.size) return false;
  for (const entry of left) if (!right.has(entry)) return false;
  return true;
}

function requireSetEquals(actual, expected, code, label) {
  requireCondition(setEquals(actual, expected), code, `${label} differs: expected ${[...expected].sort(compareText).join(', ')}, received ${[...actual].sort(compareText).join(', ')}`);
}

function requireSubset(actual, expected, code, label) {
  for (const entry of actual) requireCondition(expected.has(entry), code, `${label} contains unrelated reference ${entry}`);
}

function createAuthoritativeSchemaRegistry(schemas) {
  requireCondition(isPlainObject(schemas), 'INVALID_RELEASE_SCHEMA_SET', 'schemas must be a plain object keyed by filename');
  const expectedNames = Object.keys(AUTHORITATIVE_SCHEMA_CONTRACTS).sort(compareText);
  const actualNames = Object.keys(schemas).sort(compareText);
  requireCondition(sameJson(actualNames, expectedNames), 'INVALID_RELEASE_SCHEMA_SET', `schema filenames differ: expected ${expectedNames.join(', ')}, received ${actualNames.join(', ')}`);

  const entries = [];
  const uriOwners = new Map();
  for (const name of expectedNames) {
    const schema = schemas[name];
    requireCondition(isPlainObject(schema), 'INVALID_RELEASE_SCHEMA', `${name} must be a plain JSON schema object`);
    let canonicalBytes;
    let semanticSchema;
    try {
      canonicalBytes = Buffer.from(canonicalizeJsonToBytes(schema));
      semanticSchema = parseJsonBytesStrict(canonicalBytes, {
        source: name,
        maxBytes: 1024 * 1024,
        maxDepth: 256,
      });
    } catch (error) {
      fail('INVALID_RELEASE_SCHEMA', `${name} is not bounded canonical JSON data: ${error?.message || error}`);
    }
    const uri = semanticSchema.$id;
    requireCondition(typeof uri === 'string' && uri.length > 0, 'INVALID_RELEASE_SCHEMA', `${name} has no schema URI`);
    requireCondition(!uriOwners.has(uri), 'DUPLICATE_RELEASE_SCHEMA_URI', `${name} duplicates schema URI from ${uriOwners.get(uri)}`);
    uriOwners.set(uri, name);

    const contract = AUTHORITATIVE_SCHEMA_CONTRACTS[name];
    requireCondition(uri === contract.id, 'RELEASE_SCHEMA_ID_MISMATCH', `${name} schema URI differs from the authoritative contract`);
    const digest = createHash('sha3-512').update(canonicalBytes).digest('hex');
    requireCondition(digest === contract.sha3_512, 'RELEASE_SCHEMA_DIGEST_MISMATCH', `${name} canonical semantic digest differs from the authoritative contract`);
    entries.push({ uri, schema: semanticSchema });
  }
  try {
    return createSchemaRegistry(entries);
  } catch (error) {
    fail('INVALID_RELEASE_SCHEMA', `authoritative schema registry is invalid: ${error?.message || error}`);
  }
}

function mapRecords(records, {
  label,
  maxBytes,
  maxTotalBytes,
  permittedReleaseRoles,
  signal,
  parseObjects,
  schemaRegistry,
  maxJsonDepth,
}) {
  const byKey = new Map();
  const contentIdentity = new Map();
  let totalBytes = 0;
  for (let index = 0; index < records.length; index += 1) {
    abortIfRequested(signal);
    const record = records[index];
    requireCondition(exactKeys(record, ['bytes', 'reference']), 'INVALID_RELEASE_GRAPH_INPUT', `${label}[${index}] has an invalid member set`);
    const reference = validateTypedReference(record.reference, `${label}[${index}].reference`);
    const key = v3ReleaseReferenceKey(reference);
    requireCondition(!byKey.has(key), 'DUPLICATE_TYPED_REFERENCE', `${label} repeats ${key}`);
    const bytes = asBoundedBytes(record.bytes, maxBytes, `${label}[${index}].bytes`);
    totalBytes = addTotal(totalBytes, bytes.byteLength, maxTotalBytes, label);
    if (parseObjects) {
      requireCondition(permittedReleaseRoles.has(reference.objectType), 'UNSUPPORTED_RELEASE_OBJECT_TYPE', `${label}[${index}] has unsupported release role ${reference.objectType}`);
      const schemaName = ROLE_SCHEMA_FILES[reference.objectType];
      const schemaUri = AUTHORITATIVE_SCHEMA_CONTRACTS[schemaName].id;
      let document;
      try {
        document = parseJsonBytesStrict(bytes, {
          source: `${label}[${index}]`,
          maxBytes,
          maxDepth: maxJsonDepth,
        });
        const canonical = Buffer.from(canonicalizeJsonToBytes(document));
        requireCondition(canonical.equals(Buffer.from(bytes)), 'NONCANONICAL_RELEASE_OBJECT', `${label}[${index}] is not exact RFC 8785 bytes`);
        schemaRegistry.validate(schemaUri, document);
        verifyV3ReleaseEvidenceDocumentOrdering(document);
      } catch (error) {
        if (error instanceof V3ReleaseEvidenceGraphError) throw error;
        fail('INVALID_RELEASE_OBJECT', `${label}[${index}] failed strict schema validation: ${error?.message || error}`);
      }
      requireCondition(document.objectType === reference.objectType, 'CROSS_TYPE_REFERENCE', `${label}[${index}] reference type differs from document type`);
      verifyRecordIdentity(reference, bytes, `${label}[${index}]`);
      const fingerprint = `${reference.objectType}\u0000${createHash('sha3-512').update(bytes).digest('hex')}`;
      requireCondition(!contentIdentity.has(fingerprint), 'REFERENCE_ALIAS', `${label}[${index}] repeats identical ${reference.objectType} bytes under another reference`);
      contentIdentity.set(fingerprint, key);
      byKey.set(key, { bytes, document, key, reference, references: [] });
    } else {
      requireCondition(!RELEASE_ROLE_TYPES.has(reference.objectType), 'RELEASE_OBJECT_AS_OPAQUE_RESOURCE', `${label}[${index}] attempts to carry release role ${reference.objectType} as opaque bytes`);
      requireCondition(reference.objectType === 'build-artifact', 'UNSUPPORTED_RELEASE_RESOURCE_TYPE', `${label}[${index}] resource type must be build-artifact`);
      verifyRecordIdentity(reference, bytes, `${label}[${index}]`);
      const fingerprint = `${reference.objectType}\u0000${createHash('sha3-512').update(bytes).digest('hex')}`;
      requireCondition(!contentIdentity.has(fingerprint), 'REFERENCE_ALIAS', `${label}[${index}] repeats identical ${reference.objectType} bytes under another reference`);
      contentIdentity.set(fingerprint, key);
      byKey.set(key, { bytes, key, reference });
    }
  }
  return { byKey, totalBytes };
}

function resolveReference(reference, objectByKey, resourceByKey, label) {
  const key = v3ReleaseReferenceKey(reference);
  const record = objectByKey.get(key) || resourceByKey.get(key);
  requireCondition(record, 'MISSING_REFERENCED_BYTES', `${label} does not resolve ${key}`);
  return record;
}

function verifyDeclaredRelationships(objectByKey, resourceByKey, signal) {
  const referencedKeys = new Set();
  const objectEdges = new Map([...objectByKey.keys()].map((key) => [key, new Set()]));
  for (const record of objectByKey.values()) {
    abortIfRequested(signal);
    record.references = collectTypedReferences(record.document);
    for (const { path, reference } of record.references) {
      const target = resolveReference(reference, objectByKey, resourceByKey, `${record.reference.objectType}${path}`);
      const targetKey = v3ReleaseReferenceKey(reference);
      referencedKeys.add(targetKey);
      if (objectByKey.has(targetKey)) {
        const relationship = relationshipFor(record.reference.objectType, path);
        requireCondition(relationship, 'UNDECLARED_RELEASE_GRAPH_EDGE', `${record.reference.objectType}${path} points to release role ${reference.objectType}`);
        requireCondition(relationship.targetTypes.includes(reference.objectType), 'CROSS_TYPE_REFERENCE', `${record.reference.objectType}${path} has forbidden target type ${reference.objectType}`);
        objectEdges.get(record.key).add(target.key);
      }
    }
  }
  return { objectEdges, referencedKeys };
}

function verifyAcyclicAndReachable(rootKey, objectByKey, objectEdges, maxTraversalDepth, signal) {
  const inDegree = new Map([...objectByKey.keys()].map((key) => [key, 0]));
  for (const targets of objectEdges.values()) {
    for (const target of targets) inDegree.set(target, inDegree.get(target) + 1);
  }
  const zeroInDegree = [...inDegree.entries()]
    .filter(([, degree]) => degree === 0)
    .map(([key]) => key);
  let processed = 0;
  while (zeroInDegree.length > 0) {
    abortIfRequested(signal);
    const key = zeroInDegree.pop();
    processed += 1;
    for (const target of objectEdges.get(key) || []) {
      const remaining = inDegree.get(target) - 1;
      inDegree.set(target, remaining);
      if (remaining === 0) zeroInDegree.push(target);
    }
  }
  requireCondition(processed === objectByKey.size, 'RELEASE_GRAPH_CYCLE', 'release graph contains a directed cycle');

  const reachable = new Set();
  const pending = [{ depth: 1, key: rootKey }];
  while (pending.length > 0) {
    abortIfRequested(signal);
    const { depth, key } = pending.pop();
    requireCondition(depth <= maxTraversalDepth, 'RELEASE_GRAPH_RESOURCE_LIMIT', `release graph exceeds traversal depth ${maxTraversalDepth}`);
    if (reachable.has(key)) continue;
    reachable.add(key);
    for (const target of objectEdges.get(key) || []) pending.push({ depth: depth + 1, key: target });
  }
  requireCondition(reachable.size === objectByKey.size, 'UNREACHABLE_RELEASE_OBJECT', 'object records contain an object outside the snapshot closure');
}

function documentFor(reference, objectByKey, expectedType, label) {
  requireCondition(reference.objectType === expectedType, 'CROSS_TYPE_REFERENCE', `${label} must reference ${expectedType}`);
  const record = objectByKey.get(v3ReleaseReferenceKey(reference));
  requireCondition(record, 'MISSING_REFERENCED_BYTES', `${label} is missing ${expectedType} bytes`);
  return record.document;
}

function documentsFor(references, objectByKey, expectedType, label) {
  assertReferenceArray(references, label);
  return references.map((reference, index) => documentFor(reference, objectByKey, expectedType, `${label}[${index}]`));
}

function referenceKeySet(references, label, options) {
  return new Set(assertReferenceArray(references, label, options));
}

function subjectArtifactKeys(manifest, resourceByKey) {
  assertPortablePathCollection(manifest.outputs.map((subject) => subject.path), 'implementation manifest output paths');
  const keys = new Set();
  for (const [index, subject] of manifest.outputs.entries()) {
    const key = v3ReleaseReferenceKey(subject.artifactRef);
    requireCondition(!keys.has(key), 'DUPLICATE_SUBJECT', `manifest outputs repeat ${key}`);
    const resource = resourceByKey.get(key);
    requireCondition(resource, 'MISSING_REFERENCED_BYTES', `manifest output ${index} is missing artifact bytes`);
    requireCondition(resource.bytes.byteLength === subject.byteLength, 'SUBJECT_LENGTH_MISMATCH', `manifest output ${subject.path} byte length differs from carried bytes`);
    keys.add(key);
  }
  return keys;
}

function manifestInputReferenceKeys(manifest) {
  const references = [
    ...manifest.buildInvocation.configurationRefs,
    ...manifest.dependencyGraphs,
    ...manifest.normativeInputs,
    ...manifest.runtimeToolchains.map((entry) => entry.distributionRef),
    ...manifest.source.generatedSourceRefs,
    ...manifest.source.patchRefs,
    manifest.source.sourceTreeRef,
  ];
  for (const provider of manifest.cryptoProviders) {
    for (const field of ['binaryRef', 'configurationRef', 'sourceRef']) {
      if (provider[field] !== null) references.push(provider[field]);
    }
  }
  return new Set(references.map((reference) => v3ReleaseReferenceKey(reference)));
}

function verifyOfflineArchive(offline, resourceByKey, requiredInputClasses, blockers) {
  assertPortablePathCollection(offline.archiveEntries.map((entry) => entry.path), 'offline archive paths');
  const entryKeys = new Set();
  const inputClassByKey = new Map();
  const classesWithEntries = new Set();
  for (const [index, entry] of offline.archiveEntries.entries()) {
    const key = v3ReleaseReferenceKey(entry.artifactRef);
    requireCondition(!entryKeys.has(key), 'DUPLICATE_ARCHIVE_ENTRY', `offline archive repeats artifact ${key}`);
    const resource = resourceByKey.get(key);
    requireCondition(resource, 'MISSING_REFERENCED_BYTES', `offline archive entry ${index} lacks exact bytes`);
    requireCondition(resource.bytes.byteLength === entry.byteLength, 'ARCHIVE_ENTRY_LENGTH_MISMATCH', `offline archive entry ${entry.path} length differs from bytes`);
    for (const integrity of entry.upstreamIntegrity) {
      let algorithm;
      let encoding;
      let prefix = '';
      if (integrity.algorithm === 'SHA-256') {
        algorithm = 'sha256';
        encoding = 'hex';
      } else if (integrity.algorithm === 'SHA-512') {
        algorithm = 'sha512';
        encoding = 'hex';
      } else if (integrity.algorithm === 'SRI-SHA-256') {
        algorithm = 'sha256';
        encoding = 'base64';
        prefix = 'sha256-';
      } else if (integrity.algorithm === 'SRI-SHA-384') {
        algorithm = 'sha384';
        encoding = 'base64';
        prefix = 'sha384-';
      } else if (integrity.algorithm === 'SRI-SHA-512') {
        algorithm = 'sha512';
        encoding = 'base64';
        prefix = 'sha512-';
      } else {
        fail('UNSUPPORTED_UPSTREAM_INTEGRITY_ALGORITHM', `offline archive entry ${entry.path} has unsupported upstream integrity ${integrity.algorithm}`);
      }
      const expectedIntegrity = `${prefix}${createHash(algorithm).update(resource.bytes).digest(encoding)}`;
      requireCondition(integrity.value === expectedIntegrity, 'UPSTREAM_INTEGRITY_MISMATCH', `offline archive entry ${entry.path} ${integrity.originProfile}/${integrity.algorithm} integrity differs from bytes`);
    }
    entryKeys.add(key);
    inputClassByKey.set(key, entry.inputClass);
    classesWithEntries.add(entry.inputClass);
  }
  const lockfileKey = v3ReleaseReferenceKey(offline.lockfileRef);
  requireCondition(entryKeys.has(lockfileKey), 'LOCKFILE_NOT_ARCHIVED', 'offline archive lockfileRef is not an archive entry');
  requireCondition(inputClassByKey.get(lockfileKey) === 'lockfile', 'INPUT_CLASS_ROLE_MISMATCH', 'offline archive lockfileRef is not classified as lockfile');

  if (requiredInputClasses === null || requiredInputClasses === undefined) {
    blockers.add('REQUIRED_INPUT_CLASS_POLICY_UNAVAILABLE');
  } else {
    requireCondition(Array.isArray(requiredInputClasses) && requiredInputClasses.length >= 1 && requiredInputClasses.length <= 64, 'INVALID_REQUIRED_INPUT_CLASSES', 'requiredInputClasses must contain 1..64 values');
    const required = new Set();
    for (const [index, inputClass] of requiredInputClasses.entries()) {
      requireCondition(typeof inputClass === 'string' && ASCII_ID_PATTERN.test(inputClass), 'INVALID_REQUIRED_INPUT_CLASSES', `requiredInputClasses[${index}] is invalid`);
      requireCondition(!required.has(inputClass), 'DUPLICATE_INPUT_CLASS', `required input class ${inputClass} is duplicated`);
      required.add(inputClass);
    }
    const coverage = new Map();
    for (const entry of offline.inputClassCoverage) {
      requireCondition(!coverage.has(entry.inputClass), 'DUPLICATE_INPUT_CLASS', `inputClassCoverage repeats ${entry.inputClass}`);
      coverage.set(entry.inputClass, entry.result);
    }
    requireSetEquals(new Set(coverage.keys()), required, 'INPUT_CLASS_COVERAGE_MISMATCH', 'input-class coverage');
    requireSubset(classesWithEntries, required, 'UNDECLARED_INPUT_CLASS', 'archive entry classes');
    if (offline.closureResult === 'complete') {
      for (const inputClass of required) {
        requireCondition(coverage.get(inputClass) === 'complete', 'CONTRADICTORY_OFFLINE_CLOSURE', `complete closure has noncomplete class ${inputClass}`);
        requireCondition(classesWithEntries.has(inputClass), 'MISSING_REQUIRED_INPUT_CLASS', `complete closure has no bytes for ${inputClass}`);
      }
    }
  }
  if (offline.closureResult === 'complete') {
    requireCondition(offline.restoreVerificationResult === 'succeeded' && offline.networkRequiredForRestore === false, 'CONTRADICTORY_OFFLINE_CLOSURE', 'complete offline closure lacks successful network-denied restore verification');
    blockers.add('OFFLINE_RESTORE_TRANSCRIPT_PROFILE_UNAVAILABLE');
  } else {
    blockers.add('OFFLINE_ARCHIVE_CLOSURE_INCOMPLETE');
  }
  return { entryKeys, inputClassByKey };
}

function requireArchivedInputClass(reference, expectedClass, archiveIndex, missingCode, label) {
  const key = v3ReleaseReferenceKey(reference);
  requireCondition(archiveIndex.entryKeys.has(key), missingCode, `${label} is not in the offline archive`);
  requireCondition(archiveIndex.inputClassByKey.get(key) === expectedClass, 'INPUT_CLASS_ROLE_MISMATCH', `${label} must be classified as ${expectedClass}`);
}

function verifyReproductionReports(reproductionRefs, reports, manifest, outputKeys, resourceByKey, blockers) {
  const expectedCandidatePaths = new Map(manifest.outputs
    .filter((subject) => subject.reproductionSubject)
    .map((subject) => [v3ReleaseReferenceKey(subject.artifactRef), subject.path]));
  const expectedCandidates = new Set(expectedCandidatePaths.keys());
  const expectedExcludedOutputs = new Set(manifest.outputs
    .filter((subject) => !subject.reproductionSubject)
    .map((subject) => v3ReleaseReferenceKey(subject.artifactRef)));
  const unionCandidates = new Set();
  const unionExcludedOutputs = new Set();
  for (let reportIndex = 0; reportIndex < reports.length; reportIndex += 1) {
    const report = reports[reportIndex];
    const candidateKeys = referenceKeySet(report.candidateSubjectRefs, `reproduction[${reportIndex}].candidateSubjectRefs`);
    requireSubset(candidateKeys, expectedCandidates, 'REPRODUCTION_SUBJECT_MISMATCH', `reproduction[${reportIndex}] candidates`);
    for (const key of candidateKeys) {
      requireCondition(!unionCandidates.has(key), 'DUPLICATE_REPRODUCTION_SUBJECT', `multiple reproduction reports claim ${key}`);
      unionCandidates.add(key);
    }
    requireCondition(report.builderRuns.length === 2 && new Set(report.builderRuns.map((run) => run.runId)).size === 2, 'CONTRADICTORY_REPRODUCTION', `reproduction[${reportIndex}] lacks two distinct builder runs`);
    const runOutputs = report.builderRuns.map((run, runIndex) => {
      requireCondition(run.networking === 'denied' && run.mutableCacheShared === false, 'CONTRADICTORY_REPRODUCTION', `reproduction[${reportIndex}] builder ${runIndex} is not isolated offline`);
      return referenceKeySet(run.outputRefs, `reproduction[${reportIndex}].builderRuns[${runIndex}].outputRefs`);
    });
    const comparisonCandidates = new Set();
    const firstComparisonOutputs = new Set();
    const secondComparisonOutputs = new Set();
    assertPortablePathCollection(report.comparisons.map((comparison) => comparison.subjectPath), `reproduction[${reportIndex}] subject paths`);
    for (const comparison of report.comparisons) {
      const candidateKey = v3ReleaseReferenceKey(comparison.candidateRef);
      requireCondition(!comparisonCandidates.has(candidateKey), 'DUPLICATE_REPRODUCTION_SUBJECT', `reproduction[${reportIndex}] compares ${candidateKey} twice`);
      comparisonCandidates.add(candidateKey);
      requireCondition(expectedCandidatePaths.get(candidateKey) === comparison.subjectPath, 'REPRODUCTION_SUBJECT_PATH_MISMATCH', `reproduction comparison path ${comparison.subjectPath} differs from the implementation manifest`);
      requireCondition(runOutputs[0].has(v3ReleaseReferenceKey(comparison.firstBuildRef))
        && runOutputs[1].has(v3ReleaseReferenceKey(comparison.secondBuildRef)), 'REPRODUCTION_OUTPUT_MISMATCH', `reproduction comparison ${comparison.subjectPath} does not use builder outputs`);
      firstComparisonOutputs.add(v3ReleaseReferenceKey(comparison.firstBuildRef));
      secondComparisonOutputs.add(v3ReleaseReferenceKey(comparison.secondBuildRef));
      if (comparison.result === 'identical') {
        requireCondition(referenceEqual(comparison.candidateRef, comparison.firstBuildRef)
          && referenceEqual(comparison.candidateRef, comparison.secondBuildRef), 'CONTRADICTORY_REPRODUCTION', `identical comparison ${comparison.subjectPath} has different build-artifact identities`);
      }
      resolveReference(comparison.candidateRef, new Map(), resourceByKey, `reproduction comparison ${comparison.subjectPath}`);
    }
    requireSetEquals(comparisonCandidates, candidateKeys, 'REPRODUCTION_SUBJECT_MISMATCH', `reproduction[${reportIndex}] comparisons`);
    requireSetEquals(runOutputs[0], firstComparisonOutputs, 'REPRODUCTION_OUTPUT_MISMATCH', `reproduction[${reportIndex}] first builder output closure`);
    requireSetEquals(runOutputs[1], secondComparisonOutputs, 'REPRODUCTION_OUTPUT_MISMATCH', `reproduction[${reportIndex}] second builder output closure`);
    const reportEnvelopeKeys = new Set();
    for (const [exclusionIndex, exclusion] of report.exclusions.entries()) {
      const envelopeKey = v3ReleaseReferenceKey(exclusion.envelopeRef);
      const innerKey = v3ReleaseReferenceKey(exclusion.innerSubjectRef);
      requireCondition(expectedExcludedOutputs.has(envelopeKey), 'REPRODUCTION_EXCLUSION_MISMATCH', `reproduction[${reportIndex}] exclusion ${exclusionIndex} does not identify a non-reproduction manifest output`);
      requireCondition(candidateKeys.has(innerKey), 'REPRODUCTION_EXCLUSION_MISMATCH', `reproduction[${reportIndex}] exclusion ${exclusionIndex} does not wrap a reproduced candidate`);
      requireCondition(!reportEnvelopeKeys.has(envelopeKey) && !unionExcludedOutputs.has(envelopeKey), 'DUPLICATE_REPRODUCTION_EXCLUSION', `reproduction exclusion repeats envelope ${envelopeKey}`);
      resolveReference(exclusion.envelopeRef, new Map(), resourceByKey, `reproduction exclusion ${exclusionIndex} envelope`);
      resolveReference(exclusion.innerSubjectRef, new Map(), resourceByKey, `reproduction exclusion ${exclusionIndex} inner subject`);
      reportEnvelopeKeys.add(envelopeKey);
      unionExcludedOutputs.add(envelopeKey);
    }
    if (report.finalResult === 'reproduced') {
      requireCondition(report.builderRuns.every((run) => run.result === 'succeeded')
        && report.comparisons.every((comparison) => comparison.result === 'identical'), 'CONTRADICTORY_REPRODUCTION', `reproduction[${reportIndex}] claims reproduced without successful identical builds`);
    } else {
      blockers.add('REPRODUCTION_NOT_ESTABLISHED');
    }
  }
  requireSetEquals(unionCandidates, expectedCandidates, 'REPRODUCTION_SUBJECT_OMISSION', 'reproduction report candidate union');
  requireSetEquals(unionExcludedOutputs, expectedExcludedOutputs, 'REPRODUCTION_EXCLUSION_OMISSION', 'reproduction exclusion union');
  requireSubset(expectedCandidates, outputKeys, 'REPRODUCTION_SUBJECT_MISMATCH', 'reproduction subjects');
  return new Set(reproductionRefs.map(v3ReleaseReferenceKey));
}

function verifySubjectCoverage(documents, field, outputKeys, label, options) {
  const union = new Set();
  for (let index = 0; index < documents.length; index += 1) {
    const keys = referenceKeySet(documents[index][field], `${label}[${index}].${field}`, options);
    requireSubset(keys, outputKeys, 'SUBJECT_COVERAGE_MISMATCH', `${label}[${index}] subjects`);
    for (const key of keys) union.add(key);
  }
  requireSetEquals(union, outputKeys, 'SUBJECT_COVERAGE_OMISSION', `${label} subject union`);
}

function daysFromCivil(year, month, day) {
  let adjustedYear = year;
  adjustedYear -= month <= 2 ? 1 : 0;
  const era = Math.floor(adjustedYear / 400);
  const yearOfEra = adjustedYear - (era * 400);
  const adjustedMonth = month + (month > 2 ? -3 : 9);
  const dayOfYear = Math.floor(((153 * adjustedMonth) + 2) / 5) + day - 1;
  const dayOfEra = (yearOfEra * 365) + Math.floor(yearOfEra / 4) - Math.floor(yearOfEra / 100) + dayOfYear;
  return (era * 146097) + dayOfEra - 719468;
}

function timestampOrderValue(value, label) {
  requireCondition(typeof value === 'string' && value.length >= 20 && value.length <= 64, 'INVALID_ADVISORY_CUTOFF', `${label} must be a bounded RFC 3339 date-time`);
  const match = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/.exec(value);
  requireCondition(match, 'INVALID_ADVISORY_CUTOFF', `${label} is not RFC 3339 date-time`);
  const [, y, m, d, hh, mm, ss, fraction = '', sign, oh = '00', om = '00'] = match;
  const year = Number(y);
  const month = Number(m);
  const day = Number(d);
  const hour = Number(hh);
  const minute = Number(mm);
  const second = Number(ss);
  const offsetHour = Number(oh);
  const offsetMinute = Number(om);
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  requireCondition(month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1]
    && hour <= 23 && minute <= 59 && second <= 60 && offsetHour <= 23 && offsetMinute <= 59, 'INVALID_ADVISORY_CUTOFF', `${label} is not a valid RFC 3339 date-time`);
  const signedOffset = (sign === '-' ? -1 : 1) * ((offsetHour * 60) + offsetMinute);
  if (second === 60) {
    const utcMinutesUnbounded = (hour * 60) + minute - signedOffset;
    const dayDelta = Math.floor(utcMinutesUnbounded / (24 * 60));
    const utcMinuteOfDay = ((utcMinutesUnbounded % (24 * 60)) + (24 * 60)) % (24 * 60);
    let utcYear = year;
    let utcMonth = month;
    let utcDay = day + dayDelta;
    if (utcDay === 0) {
      utcMonth -= 1;
      if (utcMonth === 0) {
        utcYear -= 1;
        utcMonth = 12;
      }
      const previousLeapYear = utcYear % 4 === 0 && (utcYear % 100 !== 0 || utcYear % 400 === 0);
      utcDay = [31, previousLeapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][utcMonth - 1];
    } else if (utcDay > days[month - 1]) {
      utcDay = 1;
      utcMonth += 1;
      if (utcMonth === 13) {
        utcYear += 1;
        utcMonth = 1;
      }
    }
    const utcLeapYear = utcYear % 4 === 0 && (utcYear % 100 !== 0 || utcYear % 400 === 0);
    const utcMonthDays = [31, utcLeapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    requireCondition(utcMinuteOfDay === 1439 && utcDay === utcMonthDays[utcMonth - 1], 'INVALID_ADVISORY_CUTOFF', `${label} has an invalid RFC 3339 leap second`);
  }
  const wholeSeconds = (BigInt(daysFromCivil(year, month, day)) * 86400n)
    + BigInt((hour * 3600) + (minute * 60) + Math.min(second, 59) - (signedOffset * 60))
    + (second === 60 ? 1n : 0n);
  return { fraction: fraction.replace(/0+$/, ''), wholeSeconds };
}

function compareTimestamps(left, right) {
  if (left.wholeSeconds < right.wholeSeconds) return -1;
  if (left.wholeSeconds > right.wholeSeconds) return 1;
  const width = Math.max(left.fraction.length, right.fraction.length);
  return compareText(left.fraction.padEnd(width, '0'), right.fraction.padEnd(width, '0'));
}

function verifyTestEvidence(testDocuments, archiveIndex, blockers) {
  const providerQualificationKeys = new Set();
  for (let index = 0; index < testDocuments.length; index += 1) {
    const evidence = testDocuments[index];
    for (const reference of evidence.providerQualificationRefs) {
      const key = v3ReleaseReferenceKey(reference);
      requireCondition(!providerQualificationKeys.has(key), 'DUPLICATE_PROVIDER_QUALIFICATION', `test evidence repeats provider qualification report ${key}`);
      providerQualificationKeys.add(key);
    }
    requireArchivedInputClass(evidence.corpusIndexRef, 'test-corpus', archiveIndex, 'TEST_INPUT_NOT_ARCHIVED', `test evidence ${index} corpus index`);
    for (const runner of evidence.runnerRefs) {
      requireArchivedInputClass(runner, 'test-runner', archiveIndex, 'TEST_INPUT_NOT_ARCHIVED', `test evidence ${index} runner`);
    }
    const suiteIds = new Set();
    const transcriptKeys = new Set();
    for (const suite of evidence.suites) {
      requireCondition(!suiteIds.has(suite.suiteId), 'DUPLICATE_TEST_SUITE', `test evidence ${index} repeats suite ${suite.suiteId}`);
      suiteIds.add(suite.suiteId);
      const transcriptKey = v3ReleaseReferenceKey(suite.transcriptRef);
      requireCondition(!transcriptKeys.has(transcriptKey), 'DUPLICATE_TEST_TRANSCRIPT', `test evidence ${index} reuses a transcript`);
      transcriptKeys.add(transcriptKey);
      if (evidence.result === 'succeeded') {
        requireCondition(suite.failed === 0 && suite.passed >= 1, 'CONTRADICTORY_TEST_RESULT', `test evidence ${index} success contradicts suite ${suite.suiteId} counts`);
      }
    }
    if (evidence.result !== 'succeeded') blockers.add('TEST_EVIDENCE_NOT_SUCCESSFUL');
  }
  blockers.add('TEST_TRANSCRIPT_SEMANTICS_UNAVAILABLE');
  blockers.add('PROVIDER_QUALIFICATION_REPORT_SEMANTICS_UNAVAILABLE');
  return providerQualificationKeys;
}

function verifyVulnerabilityEvidence(vulnerabilityDocuments, outputKeys, archiveIndex, minimumCutoff, blockers) {
  verifySubjectCoverage(vulnerabilityDocuments, 'subjectRefs', outputKeys, 'vulnerability snapshots', { sorted: false });
  let minimum;
  if (minimumCutoff === null || minimumCutoff === undefined) {
    blockers.add('VULNERABILITY_FRESHNESS_POLICY_UNAVAILABLE');
  } else {
    minimum = timestampOrderValue(minimumCutoff, 'minimumAdvisoryDataCutoff');
  }
  for (let index = 0; index < vulnerabilityDocuments.length; index += 1) {
    const snapshot = vulnerabilityDocuments[index];
    for (const reference of snapshot.advisoryDatabaseRefs) requireArchivedInputClass(reference, 'advisory', archiveIndex, 'VULNERABILITY_INPUT_NOT_ARCHIVED', `vulnerability snapshot ${index} advisory database`);
    for (const reference of snapshot.scannerRefs) requireArchivedInputClass(reference, 'scanner', archiveIndex, 'VULNERABILITY_INPUT_NOT_ARCHIVED', `vulnerability snapshot ${index} scanner`);
    if (minimum) {
      const cutoff = timestampOrderValue(snapshot.advisoryDataCutoff, `vulnerability snapshot ${index} advisoryDataCutoff`);
      requireCondition(compareTimestamps(cutoff, minimum) >= 0, 'STALE_VULNERABILITY_SNAPSHOT', `vulnerability snapshot ${index} predates local minimum advisory cutoff`);
    }
    const findingKeys = new Set();
    let applicable = 0;
    for (const finding of snapshot.findings) {
      const key = `${finding.advisoryId}\u0000${finding.affectedComponent}`;
      requireCondition(!findingKeys.has(key), 'DUPLICATE_VULNERABILITY_FINDING', `vulnerability snapshot ${index} repeats ${finding.advisoryId}/${finding.affectedComponent}`);
      findingKeys.add(key);
      if (finding.disposition === 'affected' || finding.disposition === 'unresolved') applicable += 1;
    }
    if (snapshot.assessmentResult === 'no-known-applicable-vulnerabilities') {
      requireCondition(applicable === 0, 'CONTRADICTORY_VULNERABILITY_RESULT', `vulnerability snapshot ${index} has an applicable finding`);
    } else if (snapshot.assessmentResult === 'findings-present') {
      requireCondition(applicable > 0, 'CONTRADICTORY_VULNERABILITY_RESULT', `vulnerability snapshot ${index} reports findings-present without an applicable finding`);
      blockers.add('VULNERABILITY_FINDINGS_PRESENT');
    } else {
      blockers.add('VULNERABILITY_ASSESSMENT_INCOMPLETE');
    }
  }
  blockers.add('VULNERABILITY_ADVISORY_CUTOFF_BINDING_UNAVAILABLE');
  blockers.add('VULNERABILITY_SCANNER_INVOCATION_BINDING_UNAVAILABLE');
}

function verifyPreservationInventory(inventory, snapshot, manifest, objectByKey, blockers) {
  assertPortablePathCollection(inventory.inventoryEntries.map((entry) => entry.path), 'preservation inventory paths');
  const expected = new Set([
    v3ReleaseReferenceKey(snapshot.implementationManifestRef),
    v3ReleaseReferenceKey(manifest.offlineInputArchiveRef),
    ...snapshot.auditScopeRefs.map(v3ReleaseReferenceKey),
    ...snapshot.provenanceRefs.map(v3ReleaseReferenceKey),
    ...snapshot.reproductionReportRefs.map(v3ReleaseReferenceKey),
    ...snapshot.sbomRefs.map(v3ReleaseReferenceKey),
    ...snapshot.testEvidenceRefs.map(v3ReleaseReferenceKey),
    ...snapshot.vulnerabilitySnapshotRefs.map(v3ReleaseReferenceKey),
  ]);
  const actual = new Set();
  for (const [index, entry] of inventory.inventoryEntries.entries()) {
    requireCondition(PRESERVABLE_ROLE_TYPES.has(entry.objectRef.objectType), 'UNPRESERVABLE_RELEASE_ROLE', `preservation inventory entry ${index} has forbidden role ${entry.objectRef.objectType}`);
    const key = v3ReleaseReferenceKey(entry.objectRef);
    requireCondition(!actual.has(key), 'DUPLICATE_PRESERVATION_ENTRY', `preservation inventory repeats ${key}`);
    const record = objectByKey.get(key);
    requireCondition(record, 'MISSING_REFERENCED_BYTES', `preservation inventory entry ${index} lacks object bytes`);
    requireCondition(record.bytes.byteLength === entry.byteLength, 'PRESERVATION_LENGTH_MISMATCH', `preservation inventory entry ${entry.path} length differs from canonical object bytes`);
    actual.add(key);
  }
  requireSetEquals(actual, expected, 'PRESERVATION_CLOSURE_MISMATCH', 'preservation inventory object closure');
  if (inventory.verificationResult !== 'succeeded') blockers.add('PRESERVATION_VERIFICATION_INCOMPLETE');
}

function addStatusBlockers({ audits, provenances, reproductions, sboms }, blockers) {
  if (audits.some((record) => record.result !== 'covered')) blockers.add('AUDIT_COVERAGE_INCOMPLETE');
  if (audits.some((record) => record.findings.some((finding) => finding.status === 'open'))) blockers.add('AUDIT_FINDINGS_OPEN');
  if (audits.some((record) => record.reviewerClaims.length === 0 || record.reviewerClaims.some((claim) => (
    claim.authorityResult === 'not-established'
      || claim.authorityResult === 'unanchored'
      || claim.competenceResult === 'not-established'
      || claim.competenceResult === 'unanchored'
      || claim.independenceResult === 'not-established'
      || claim.independenceResult === 'unanchored'
  )))) blockers.add('AUDIT_REVIEWER_CLAIMS_UNESTABLISHED');
  if (provenances.some((record) => record.completionResult !== 'succeeded')) blockers.add('PROVENANCE_INCOMPLETE');
  if (reproductions.some((record) => record.finalResult !== 'reproduced')) blockers.add('REPRODUCTION_NOT_ESTABLISHED');
  if (sboms.some((record) => record.closureComparisonResult !== 'succeeded')) blockers.add('SBOM_CLOSURE_INCOMPLETE');
  blockers.add('SBOM_DOCUMENT_SEMANTICS_UNAVAILABLE');
}

/**
 * Verifies the exact offline relationship closure that current ADR 015 and its
 * proposed-disabled schemas define. Every object and resource identity is
 * recomputed from the exact qv-hash-frame-v1 preimage and full SHA3-512 output.
 * A structurally valid report can still carry later evidence blockers and is
 * never interpreted as release authority or conforming archive-byte authority.
 */
export function verifyV3ReleaseEvidenceGraph({
  rootReference,
  objectRecords,
  resourceRecords,
  schemas,
  requiredInputClasses = null,
  minimumAdvisoryDataCutoff = null,
  limits: limitOverrides = {},
  signal,
} = {}) {
  abortIfRequested(signal);
  validateTypedReference(rootReference, 'rootReference');
  requireCondition(rootReference.objectType === 'release-evidence-snapshot', 'INVALID_RELEASE_GRAPH_ROOT', 'rootReference must identify a release-evidence-snapshot');
  const limits = validateLimits(limitOverrides);
  assertRecordArray(objectRecords, limits.maxObjectRecords, 'objectRecords');
  assertRecordArray(resourceRecords, limits.maxResourceRecords, 'resourceRecords');
  const schemaRegistry = createAuthoritativeSchemaRegistry(schemas);

  const { byKey: objectByKey, totalBytes: objectBytes } = mapRecords(objectRecords, {
    label: 'objectRecords',
    maxBytes: limits.maxObjectBytes,
    maxTotalBytes: limits.maxTotalObjectBytes,
    permittedReleaseRoles: RELEASE_ROLE_TYPES,
    signal,
    parseObjects: true,
    schemaRegistry,
    maxJsonDepth: limits.maxJsonDepth,
  });
  const { byKey: resourceByKey, totalBytes: resourceBytes } = mapRecords(resourceRecords, {
    label: 'resourceRecords',
    maxBytes: limits.maxResourceBytes,
    maxTotalBytes: limits.maxTotalResourceBytes,
    permittedReleaseRoles: RELEASE_ROLE_TYPES,
    signal,
    parseObjects: false,
    maxJsonDepth: limits.maxJsonDepth,
  });
  for (const key of objectByKey.keys()) requireCondition(!resourceByKey.has(key), 'DUPLICATE_TYPED_REFERENCE', `object and resource records both carry ${key}`);

  const rootKey = v3ReleaseReferenceKey(rootReference);
  const rootRecord = objectByKey.get(rootKey);
  requireCondition(rootRecord, 'MISSING_RELEASE_GRAPH_ROOT', 'root snapshot bytes are unavailable');
  const { objectEdges, referencedKeys } = verifyDeclaredRelationships(objectByKey, resourceByKey, signal);
  verifyAcyclicAndReachable(rootKey, objectByKey, objectEdges, limits.maxTraversalDepth, signal);
  for (const key of resourceByKey.keys()) requireCondition(referencedKeys.has(key), 'UNREACHABLE_RELEASE_RESOURCE', `resource records contain unreferenced bytes ${key}`);

  const snapshot = rootRecord.document;
  const manifest = documentFor(snapshot.implementationManifestRef, objectByKey, 'implementation-manifest', 'snapshot implementationManifestRef');
  const offline = documentFor(manifest.offlineInputArchiveRef, objectByKey, 'offline-input-archive', 'manifest offlineInputArchiveRef');
  const preservation = documentFor(snapshot.preservationInventoryRef, objectByKey, 'release-preservation-inventory', 'snapshot preservationInventoryRef');
  const audits = documentsFor(snapshot.auditScopeRefs, objectByKey, 'audit-scope', 'snapshot auditScopeRefs');
  const provenances = documentsFor(snapshot.provenanceRefs, objectByKey, 'provenance', 'snapshot provenanceRefs');
  const reproductions = documentsFor(snapshot.reproductionReportRefs, objectByKey, 'reproduction', 'snapshot reproductionReportRefs');
  const sboms = documentsFor(snapshot.sbomRefs, objectByKey, 'sbom-envelope', 'snapshot sbomRefs');
  const tests = documentsFor(snapshot.testEvidenceRefs, objectByKey, 'test-evidence', 'snapshot testEvidenceRefs');
  const vulnerabilities = documentsFor(snapshot.vulnerabilitySnapshotRefs, objectByKey, 'vulnerability-snapshot', 'snapshot vulnerabilitySnapshotRefs');

  for (const [label, documents] of [
    ['audit', audits], ['provenance', provenances], ['reproduction', reproductions],
    ['SBOM', sboms], ['test', tests], ['vulnerability', vulnerabilities],
  ]) {
    for (const [index, document] of documents.entries()) {
      requireCondition(referenceEqual(document.implementationManifestRef, snapshot.implementationManifestRef), 'CROSS_MANIFEST_EVIDENCE', `${label} ${index} targets another implementation manifest`);
    }
  }

  const blockers = new Set([
    'BUILD_ARTIFACT_STREAMING_IDENTITY_UNAVAILABLE',
    'PACKAGE_OBJECT_IDENTITY_AUTHORITY_UNAVAILABLE',
    'PROVENANCE_DESCRIPTOR_BINDING_UNAVAILABLE',
    'RELEASE_RESOURCE_CARRIER_GRAMMAR_UNAVAILABLE',
    'REPRODUCTION_ENVELOPE_BINDING_UNAVAILABLE',
    'REPRODUCTION_RUN_ISOLATION_EVIDENCE_UNAVAILABLE',
    'UPSTREAM_INTEGRITY_ORIGIN_AUTHORITY_UNAVAILABLE',
  ]);
  const outputKeys = subjectArtifactKeys(manifest, resourceByKey);
  const sourceRecord = resourceByKey.get(v3ReleaseReferenceKey(manifest.source.sourceTreeRef));
  requireCondition(sourceRecord?.bytes.byteLength === manifest.source.byteLength, 'SOURCE_LENGTH_MISMATCH', 'manifest source byte length differs from carried source-tree bytes');
  const manifestInputKeys = manifestInputReferenceKeys(manifest);
  const archiveIndex = verifyOfflineArchive(offline, resourceByKey, requiredInputClasses, blockers);
  requireSubset(manifestInputKeys, archiveIndex.entryKeys, 'MANIFEST_INPUT_NOT_ARCHIVED', 'implementation manifest input references');
  requireArchivedInputClass(manifest.source.sourceTreeRef, 'source', archiveIndex, 'MANIFEST_INPUT_NOT_ARCHIVED', 'implementation manifest source tree');
  for (const [index, toolchain] of manifest.runtimeToolchains.entries()) {
    requireArchivedInputClass(toolchain.distributionRef, 'toolchain', archiveIndex, 'MANIFEST_INPUT_NOT_ARCHIVED', `implementation manifest runtime toolchain ${index}`);
  }

  const reproductionRefKeys = verifyReproductionReports(snapshot.reproductionReportRefs, reproductions, manifest, outputKeys, resourceByKey, blockers);
  const auditedReproductionKeys = new Set();
  for (const [index, audit] of audits.entries()) {
    requireCondition(referenceEqual(audit.sourceRef, manifest.source.sourceTreeRef), 'AUDIT_SCOPE_TUPLE_MISMATCH', `audit ${index} source differs from manifest`);
    requireSetEquals(referenceKeySet(audit.dependencyRefs, `audit[${index}].dependencyRefs`), referenceKeySet(manifest.dependencyGraphs, 'manifest dependencyGraphs'), 'AUDIT_SCOPE_TUPLE_MISMATCH', `audit ${index} dependency scope`);
    requireSetEquals(referenceKeySet(audit.normativeInputRefs, `audit[${index}].normativeInputRefs`), referenceKeySet(manifest.normativeInputs, 'manifest normativeInputs'), 'AUDIT_SCOPE_TUPLE_MISMATCH', `audit ${index} normative scope`);
    const reproductionKey = v3ReleaseReferenceKey(audit.reproductionReportRef);
    requireCondition(reproductionRefKeys.has(reproductionKey), 'AUDIT_SCOPE_REPRODUCTION_MISMATCH', `audit ${index} references a reproduction outside the snapshot`);
    auditedReproductionKeys.add(reproductionKey);
    assertPortablePathCollection([...audit.includedPaths, ...audit.excludedPaths], `audit[${index}] path scope`);
  }
  requireSetEquals(auditedReproductionKeys, reproductionRefKeys, 'AUDIT_SCOPE_REPRODUCTION_OMISSION', 'audited reproduction reports');

  const expectedMaterials = manifestInputKeys;
  for (const [index, provenance] of provenances.entries()) {
    requireSetEquals(referenceKeySet(provenance.materialRefs, `provenance[${index}].materialRefs`), expectedMaterials, 'PROVENANCE_MATERIAL_MISMATCH', `provenance ${index} materials`);
  }
  verifySubjectCoverage(provenances, 'subjectRefs', outputKeys, 'provenance');
  verifySubjectCoverage(sboms, 'subjectRefs', outputKeys, 'SBOM envelopes');
  const providerQualificationKeys = verifyTestEvidence(tests, archiveIndex, blockers);
  for (const [index, audit] of audits.entries()) {
    requireSetEquals(referenceKeySet(audit.runtimeProviderRefs, `audit[${index}].runtimeProviderRefs`), providerQualificationKeys, 'AUDIT_SCOPE_TUPLE_MISMATCH', `audit ${index} provider qualification scope`);
  }
  for (const [index, provenance] of provenances.entries()) {
    requireSetEquals(referenceKeySet(provenance.providerReportRefs, `provenance[${index}].providerReportRefs`), providerQualificationKeys, 'PROVENANCE_PROVIDER_MISMATCH', `provenance ${index} provider reports`);
  }
  verifyVulnerabilityEvidence(vulnerabilities, outputKeys, archiveIndex, minimumAdvisoryDataCutoff, blockers);
  verifyPreservationInventory(preservation, snapshot, manifest, objectByKey, blockers);
  addStatusBlockers({ audits, provenances, reproductions, sboms }, blockers);

  const blockerList = [...blockers].sort(compareText).map((code) => ({
    code,
    hard: true,
  }));
  return {
    blockers: blockerList,
    counts: {
      objects: objectByKey.size,
      objectBytes,
      references: [...objectByKey.values()].reduce((total, record) => total + record.references.length, 0),
      resourceBytes,
      resources: resourceByKey.size,
    },
    identityDerivation: 'verified-qv-hash-frame-v1-sha3-512',
    ready: blockerList.length === 0,
    relationshipsValid: true,
    rootKey,
  };
}
