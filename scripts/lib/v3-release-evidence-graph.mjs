import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createSchemaRegistry } from './json-schema-lite.mjs';
import { parseJsonBytesStrict } from './strict-json.mjs';

const DIGEST_ALGORITHM = 'QV-DIGEST-SHA3-512-v1';
const TYPED_REFERENCE_KEYS = ['digestAlgorithm', 'digestValue', 'objectType'];
const TYPED_REFERENCE_PATTERN = /^[0-9a-f]{128}$/;
const ASCII_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const PORTABLE_PATH_PATTERN = /^(?!.*(?:^|\/)\.{1,2}(?:\/|$))(?!.*(?:^|\/)[^/]*\.(?:\/|$))(?!.*(?:^|\/)(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][1-9]|[Ll][Pp][Tt][1-9])(?:\.[^/]*)?(?:\/|$))[A-Za-z0-9_@+.-]+(?:\/[A-Za-z0-9_@+.-]+)*$/;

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
    sha3_512: '0174b895d156f7592f62510b301abf67cc2dc5923f65452f557ca706bf893ccd92b73eabc61be0dec08116a93bd72b17bb08bb57bfb2106462c49fa6468fe8d9',
  }),
  'common.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/common.schema.json',
    sha3_512: '502e51c0c3ab0b28d3ba85c298d65664b95960291d5964cbadc27bba9f45135ccf80fc534b47f27ded988e3493d346306e44df1c64b0aef303c0c5ebd516aef7',
  }),
  'implementation-manifest.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/implementation-manifest.schema.json',
    sha3_512: 'f52626f1768edd2a43d505108e7f22aeb3eb623ff326f86b4b95b500879504b562434ef7ffde4944006d46770f0ff0cf04952e3f1471bac71488df7e6db01ef3',
  }),
  'offline-input-archive.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/offline-input-archive.schema.json',
    sha3_512: 'ce58600561f88f20c20d16a077695fb84feb435b3c8a8873333a00164cda2fd10da58d64dab5046f1ba6774872b8e1799c82047cfffa83505a39229ec8f86880',
  }),
  'provenance.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/provenance.schema.json',
    sha3_512: 'af0bd2900ea3408530d27d95a5bd386e2ed2726726ce5c60bfd16a044c45a9c39dc1af4f3f7f498b2a0d005e82b605e321079a30dd8f34d4a7fb11976c1f605c',
  }),
  'release-evidence-snapshot.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/release-evidence-snapshot.schema.json',
    sha3_512: 'fc2825b6b4ddae2145659d12bc423a6a6275b9c206dce5ebc49e0c94582915a2b02279356854414b626ecab53c6e2aa24466666f45b1cae938cd3cbc511878ce',
  }),
  'release-preservation-inventory.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/release-preservation-inventory.schema.json',
    sha3_512: 'a90ddbcec7758a05386638c7b6fb5728c51add412eb4e071f4ae782bb83e235d14e5b43dfd9ac87a431bca6201c40451eb049249be6cb3325b7283af0641a81d',
  }),
  'reproduction.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/reproduction.schema.json',
    sha3_512: '1478dce0090f413e3903b74b5597dafda65ad76d395356397e4c959fcaee555d1eae652ac7e4b21a2c7e7222b72df1e92e9e2a5965edbe57c45fe28c585ee371',
  }),
  'sbom-envelope.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/sbom-envelope.schema.json',
    sha3_512: '73742aa5f8ab4880b6b46b4ccf112a915cea88a2168f99fc797bec03c59d04a55729f2133b26c11aefd59231b4fd07989d6860b3462bd5f0af651afad78d5e1e',
  }),
  'test-evidence.schema.json': Object.freeze({
    id: 'https://quantum-vault.local/schema/v3/release-evidence/test-evidence.schema.json',
    sha3_512: '4892de1cb3f931349dba5a26d9dd5104e7a3c5c4507430af03bfaad254327a34f8a2a48cb2a087cde6050167f87df3b7ee1ae3452b15227322cf0ddfc7eccc2e',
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
  maxObjectBytes: 1024 * 1024,
  maxResourceBytes: 16 * 1024 * 1024,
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

function referenceEqual(left, right) {
  return v3ReleaseReferenceKey(left) === v3ReleaseReferenceKey(right);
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
  return value;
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
      } catch (error) {
        if (error instanceof V3ReleaseEvidenceGraphError) throw error;
        fail('INVALID_RELEASE_OBJECT', `${label}[${index}] failed strict schema validation: ${error?.message || error}`);
      }
      requireCondition(document.objectType === reference.objectType, 'CROSS_TYPE_REFERENCE', `${label}[${index}] reference type differs from document type`);
      const fingerprint = `${reference.objectType}\u0000${createHash('sha3-512').update(bytes).digest('hex')}`;
      requireCondition(!contentIdentity.has(fingerprint), 'REFERENCE_ALIAS', `${label}[${index}] repeats identical ${reference.objectType} bytes under another reference`);
      contentIdentity.set(fingerprint, key);
      byKey.set(key, { bytes, document, key, reference, references: [] });
    } else {
      requireCondition(!RELEASE_ROLE_TYPES.has(reference.objectType), 'RELEASE_OBJECT_AS_OPAQUE_RESOURCE', `${label}[${index}] attempts to carry release role ${reference.objectType} as opaque bytes`);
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
  return referenceKeySet(references, 'implementation manifest input references', { sorted: false });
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
    const sha512 = createHash('sha512').update(resource.bytes).digest();
    const expectedIntegrity = entry.sourceIntegrity.algorithm === 'SHA-512'
      ? sha512.toString('hex')
      : `sha512-${sha512.toString('base64')}`;
    requireCondition(entry.sourceIntegrity.value === expectedIntegrity, 'ARCHIVE_SOURCE_INTEGRITY_MISMATCH', `offline archive entry ${entry.path} source integrity differs from bytes`);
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
  const unionCandidates = new Set();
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
    assertPortablePathCollection(report.comparisons.map((comparison) => comparison.subjectPath), `reproduction[${reportIndex}] subject paths`);
    for (const comparison of report.comparisons) {
      const candidateKey = v3ReleaseReferenceKey(comparison.candidateRef);
      requireCondition(!comparisonCandidates.has(candidateKey), 'DUPLICATE_REPRODUCTION_SUBJECT', `reproduction[${reportIndex}] compares ${candidateKey} twice`);
      comparisonCandidates.add(candidateKey);
      requireCondition(expectedCandidatePaths.get(candidateKey) === comparison.subjectPath, 'REPRODUCTION_SUBJECT_PATH_MISMATCH', `reproduction comparison path ${comparison.subjectPath} differs from the implementation manifest`);
      requireCondition(runOutputs[0].has(v3ReleaseReferenceKey(comparison.firstBuildRef))
        && runOutputs[1].has(v3ReleaseReferenceKey(comparison.secondBuildRef)), 'REPRODUCTION_OUTPUT_MISMATCH', `reproduction comparison ${comparison.subjectPath} does not use builder outputs`);
      if (comparison.result === 'identical') {
        requireCondition(referenceEqual(comparison.candidateRef, comparison.firstBuildRef)
          && referenceEqual(comparison.candidateRef, comparison.secondBuildRef), 'CONTRADICTORY_REPRODUCTION', `identical comparison ${comparison.subjectPath} has different build-artifact identities`);
      }
      resolveReference(comparison.candidateRef, new Map(), resourceByKey, `reproduction comparison ${comparison.subjectPath}`);
    }
    requireSetEquals(comparisonCandidates, candidateKeys, 'REPRODUCTION_SUBJECT_MISMATCH', `reproduction[${reportIndex}] comparisons`);
    if (report.finalResult === 'reproduced') {
      requireCondition(report.builderRuns.every((run) => run.result === 'succeeded')
        && report.comparisons.every((comparison) => comparison.result === 'identical'), 'CONTRADICTORY_REPRODUCTION', `reproduction[${reportIndex}] claims reproduced without successful identical builds`);
    } else {
      blockers.add('REPRODUCTION_NOT_ESTABLISHED');
    }
  }
  requireSetEquals(unionCandidates, expectedCandidates, 'REPRODUCTION_SUBJECT_OMISSION', 'reproduction report candidate union');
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
  for (let index = 0; index < testDocuments.length; index += 1) {
    const evidence = testDocuments[index];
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
 * candidate schemas define. It deliberately does not derive package-object or
 * build-artifact identities: those preimages remain proposed, not accepted.
 * Therefore a structurally valid report still carries explicit hard blockers
 * and cannot be interpreted as release eligibility or G0 acceptance.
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
    'BUILD_ARTIFACT_IDENTITY_DERIVATION_UNAVAILABLE',
    'PACKAGE_OBJECT_IDENTITY_DERIVATION_UNAVAILABLE',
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
    const providerRefs = manifest.cryptoProviders.map((provider) => provider.qualificationReportRef);
    requireSetEquals(referenceKeySet(audit.runtimeProviderRefs, `audit[${index}].runtimeProviderRefs`), referenceKeySet(providerRefs, 'manifest provider qualification refs', { sorted: false }), 'AUDIT_SCOPE_TUPLE_MISMATCH', `audit ${index} provider scope`);
    const reproductionKey = v3ReleaseReferenceKey(audit.reproductionReportRef);
    requireCondition(reproductionRefKeys.has(reproductionKey), 'AUDIT_SCOPE_REPRODUCTION_MISMATCH', `audit ${index} references a reproduction outside the snapshot`);
    auditedReproductionKeys.add(reproductionKey);
    assertPortablePathCollection([...audit.includedPaths, ...audit.excludedPaths], `audit[${index}] path scope`);
  }
  requireSetEquals(auditedReproductionKeys, reproductionRefKeys, 'AUDIT_SCOPE_REPRODUCTION_OMISSION', 'audited reproduction reports');

  const expectedMaterials = manifestInputKeys;
  for (const [index, provenance] of provenances.entries()) {
    requireSetEquals(referenceKeySet(provenance.materialRefs, `provenance[${index}].materialRefs`), expectedMaterials, 'PROVENANCE_MATERIAL_MISMATCH', `provenance ${index} materials`);
    const providerRefs = manifest.cryptoProviders.map((provider) => provider.qualificationReportRef);
    requireSetEquals(referenceKeySet(provenance.providerReportRefs, `provenance[${index}].providerReportRefs`), referenceKeySet(providerRefs, 'manifest provider qualification refs', { sorted: false }), 'PROVENANCE_PROVIDER_MISMATCH', `provenance ${index} provider reports`);
  }
  verifySubjectCoverage(provenances, 'subjectRefs', outputKeys, 'provenance');
  verifySubjectCoverage(sboms, 'subjectRefs', outputKeys, 'SBOM envelopes');
  verifyTestEvidence(tests, archiveIndex, blockers);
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
    identityDerivation: 'unavailable-proposed-profile',
    ready: blockerList.length === 0,
    relationshipsValid: true,
    rootKey,
  };
}
