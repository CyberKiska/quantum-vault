import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createSchemaRegistry } from './json-schema-lite.mjs';
import { parseJsonBytesStrict } from './strict-json.mjs';
import {
  V3ReleaseEvidenceGraphError,
  V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES,
  V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES,
  verifyV3ReleaseEvidenceGraph,
  v3ReleaseReferenceKey,
} from './v3-release-evidence-graph.mjs';

const MAGIC = Buffer.from('QVRE', 'ascii');
const PREFIX_BYTES = 24;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_ENTRY_COUNT = 69631;
const MAX_TOTAL_PAYLOAD_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_CARRIER_BYTES = PREFIX_BYTES + MAX_MANIFEST_BYTES + MAX_TOTAL_PAYLOAD_BYTES;
const CARRIER_SCHEMA_NAME = 'carrier-manifest.schema.json';
const COMMON_SCHEMA_NAME = 'common.schema.json';
const CARRIER_SCHEMA_SHA3_512 = 'a93ee81ca7c1cea346f1372101ebea84978312ef60092b66d40809aa594200a36bc0c2a6c0da60328ac659ad57e27767b454d2fc649c808530509c3e01fa91d0';
const PORTABLE_PATH = /^(?!.*(?:^|\/)\.{1,2}(?:\/|$))(?!.*(?:^|\/)[^/]*\.(?:\/|$))(?!.*(?:^|\/)(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][1-9]|[Ll][Pp][Tt][1-9])(?:\.[^/]*)?(?:\/|$))[A-Za-z0-9_@+.-]+(?:\/[A-Za-z0-9_@+.-]+)*$/;

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function fail(code, message) {
  throw new V3ReleaseEvidenceGraphError(code, message);
}

function requireCondition(condition, code, message) {
  if (!condition) fail(code, message);
}

function snapshotBytes(bytes, maximumBytes = Number.MAX_SAFE_INTEGER) {
  requireCondition(bytes instanceof Uint8Array, 'INVALID_RELEASE_CARRIER_INPUT', 'carrier input must be bytes');
  requireCondition(typeof SharedArrayBuffer === 'undefined' || !(bytes.buffer instanceof SharedArrayBuffer), 'SHARED_RELEASE_BYTES_FORBIDDEN', 'carrier input must not use SharedArrayBuffer');
  requireCondition(bytes.byteLength <= maximumBytes, 'RELEASE_GRAPH_RESOURCE_LIMIT', `carrier input exceeds ${maximumBytes} bytes`);
  return Buffer.from(bytes);
}

function validateCarrierManifest(schemaRegistry, schema, manifest) {
  try {
    schemaRegistry.validate(schema.$id, manifest);
  } catch (error) {
    fail('INVALID_RELEASE_CARRIER_MANIFEST', `carrier manifest schema validation failed: ${error?.message || error}`);
  }
}

function digestCanonical(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function createCarrierSchemaRegistry(schemas) {
  const carrier = schemas?.[CARRIER_SCHEMA_NAME];
  const common = schemas?.[COMMON_SCHEMA_NAME];
  requireCondition(carrier && common, 'INVALID_RELEASE_CARRIER_SCHEMA_SET', 'carrier and common schemas are required');
  requireCondition(digestCanonical(carrier) === CARRIER_SCHEMA_SHA3_512, 'RELEASE_CARRIER_SCHEMA_DIGEST_MISMATCH', 'carrier manifest schema differs from its proposed-disabled contract');
  return createSchemaRegistry([
    { uri: common.$id, schema: common },
    { uri: carrier.$id, schema: carrier },
  ]);
}

function verifyManifestSemantics(manifest) {
  let previousPath = null;
  const paths = new Set();
  const foldedPaths = new Set();
  const references = new Set();
  let payloadBytes = 0;
  for (const [index, entry] of manifest.entries.entries()) {
    requireCondition(PORTABLE_PATH.test(entry.path), 'INVALID_RELEASE_CARRIER_PATH', `carrier entry ${index} path is not portable`);
    requireCondition(previousPath === null || compareText(previousPath, entry.path) < 0, 'NONCANONICAL_RELEASE_CARRIER_ORDER', 'carrier entries must be strictly path-sorted');
    requireCondition(!paths.has(entry.path) && !foldedPaths.has(entry.path.toLowerCase()), 'RELEASE_CARRIER_PATH_ALIAS', `carrier path aliases another entry: ${entry.path}`);
    paths.add(entry.path);
    foldedPaths.add(entry.path.toLowerCase());
    previousPath = entry.path;
    const referenceKey = v3ReleaseReferenceKey(entry.reference);
    requireCondition(!references.has(referenceKey), 'DUPLICATE_TYPED_REFERENCE', `carrier repeats ${referenceKey}`);
    references.add(referenceKey);
    requireCondition((entry.kind === 'resource') === (entry.reference.objectType === 'build-artifact'), 'RELEASE_CARRIER_KIND_MISMATCH', `carrier entry ${entry.path} kind differs from its typed reference`);
    const requiredMediaType = entry.kind === 'object' ? 'application/json' : 'application/octet-stream';
    requireCondition(entry.mediaType === requiredMediaType, 'RELEASE_CARRIER_MEDIA_TYPE_MISMATCH', `carrier entry ${entry.path} must use ${requiredMediaType}`);
    const perEntryLimit = entry.kind === 'resource' ? V3_RELEASE_BUILD_ARTIFACT_MAX_BYTES : V3_RELEASE_PACKAGE_OBJECT_MAX_BYTES;
    requireCondition(entry.byteLength <= perEntryLimit, 'RELEASE_GRAPH_RESOURCE_LIMIT', `carrier entry ${entry.path} exceeds its role limit`);
    payloadBytes += entry.byteLength;
    requireCondition(Number.isSafeInteger(payloadBytes) && payloadBytes <= MAX_TOTAL_PAYLOAD_BYTES, 'RELEASE_GRAPH_RESOURCE_LIMIT', 'carrier payload exceeds the aggregate limit');
  }
  requireCondition(manifest.entries.length <= MAX_ENTRY_COUNT, 'RELEASE_GRAPH_RESOURCE_LIMIT', 'carrier entry count exceeds the limit');
  requireCondition(references.has(v3ReleaseReferenceKey(manifest.rootReference)), 'MISSING_RELEASE_GRAPH_ROOT', 'carrier does not carry its declared root snapshot');
  return payloadBytes;
}

function graphSchemas(schemas) {
  return Object.fromEntries(Object.entries(schemas).filter(([name]) => (
    name !== CARRIER_SCHEMA_NAME && name !== 'local-capability-report.schema.json'
  )));
}

export function encodeV3ReleaseEvidenceCarrier({ rootReference, objectRecords, resourceRecords, schemas }) {
  const schemaRegistry = createCarrierSchemaRegistry(schemas);
  const records = [
    ...objectRecords.map((record) => ({ ...record, kind: 'object' })),
    ...resourceRecords.map((record) => ({ ...record, kind: 'resource' })),
  ].map((record) => ({ ...record, bytes: snapshotBytes(record.bytes) }))
    .sort((left, right) => compareText(left.path, right.path));
  const manifest = {
    carrierProfile: 'QV-RELEASE-EVIDENCE-CARRIER-v1',
    entries: records.map((record) => ({
      byteLength: record.bytes.byteLength,
      kind: record.kind,
      mediaType: record.mediaType,
      path: record.path,
      reference: record.reference,
    })),
    format: 'quantum-vault-v3-release-evidence-carrier-manifest/v1',
    generation: 3,
    rootReference,
  };
  validateCarrierManifest(schemaRegistry, schemas[CARRIER_SCHEMA_NAME], manifest);
  const payloadBytes = verifyManifestSemantics(manifest);
  const manifestBytes = Buffer.from(canonicalizeJsonToBytes(manifest));
  requireCondition(manifestBytes.byteLength <= MAX_MANIFEST_BYTES, 'RELEASE_GRAPH_RESOURCE_LIMIT', 'carrier manifest exceeds its byte limit');
  const prefix = Buffer.alloc(PREFIX_BYTES);
  MAGIC.copy(prefix);
  prefix.writeUInt16BE(1, 4);
  prefix.writeUInt16BE(0, 6);
  prefix.writeUInt32BE(manifestBytes.byteLength, 8);
  prefix.writeUInt32BE(records.length, 12);
  prefix.writeBigUInt64BE(BigInt(payloadBytes), 16);
  return Buffer.concat([prefix, manifestBytes, ...records.map((record) => record.bytes)]);
}

export function parseV3ReleaseEvidenceCarrier({ bytes, schemas }) {
  const input = snapshotBytes(bytes, MAX_TOTAL_CARRIER_BYTES);
  requireCondition(input.byteLength >= PREFIX_BYTES, 'TRUNCATED_RELEASE_CARRIER', 'carrier prefix is truncated');
  requireCondition(input.subarray(0, 4).equals(MAGIC), 'INVALID_RELEASE_CARRIER_MAGIC', 'carrier magic is invalid');
  requireCondition(input.readUInt16BE(4) === 1 && input.readUInt16BE(6) === 0, 'INVALID_RELEASE_CARRIER_VERSION', 'carrier version or reserved flags are invalid');
  const manifestLength = input.readUInt32BE(8);
  const entryCount = input.readUInt32BE(12);
  const payloadLengthBig = input.readBigUInt64BE(16);
  requireCondition(manifestLength > 0 && manifestLength <= MAX_MANIFEST_BYTES && entryCount >= 1 && entryCount <= MAX_ENTRY_COUNT
    && payloadLengthBig <= BigInt(MAX_TOTAL_PAYLOAD_BYTES), 'RELEASE_GRAPH_RESOURCE_LIMIT', 'carrier declares an out-of-profile size');
  requireCondition(payloadLengthBig <= BigInt(Number.MAX_SAFE_INTEGER), 'RELEASE_GRAPH_RESOURCE_LIMIT', 'carrier payload length cannot be represented safely');
  const payloadLength = Number(payloadLengthBig);
  const payloadOffset = PREFIX_BYTES + manifestLength;
  requireCondition(payloadOffset <= input.byteLength && input.byteLength === payloadOffset + payloadLength, 'TRUNCATED_RELEASE_CARRIER', 'carrier length is inconsistent or has trailing bytes');
  const manifestBytes = input.subarray(PREFIX_BYTES, payloadOffset);
  let manifest;
  try {
    manifest = parseJsonBytesStrict(manifestBytes, { source: 'release-evidence carrier manifest', maxBytes: MAX_MANIFEST_BYTES, maxDepth: 24 });
  } catch (error) {
    fail('INVALID_RELEASE_CARRIER_MANIFEST', `carrier manifest parsing failed: ${error?.message || error}`);
  }
  let canonicalManifestBytes;
  try {
    canonicalManifestBytes = Buffer.from(canonicalizeJsonToBytes(manifest));
  } catch (error) {
    fail('INVALID_RELEASE_CARRIER_MANIFEST', `carrier manifest canonicalization failed: ${error?.message || error}`);
  }
  requireCondition(canonicalManifestBytes.equals(manifestBytes), 'NONCANONICAL_RELEASE_CARRIER_MANIFEST', 'carrier manifest is not exact RFC 8785 bytes');
  const schemaRegistry = createCarrierSchemaRegistry(schemas);
  validateCarrierManifest(schemaRegistry, schemas[CARRIER_SCHEMA_NAME], manifest);
  requireCondition(manifest.entries.length === entryCount, 'RELEASE_CARRIER_ENTRY_COUNT_MISMATCH', 'carrier entry count differs from its manifest');
  requireCondition(verifyManifestSemantics(manifest) === payloadLength, 'RELEASE_CARRIER_PAYLOAD_LENGTH_MISMATCH', 'carrier payload length differs from its manifest');
  const objectRecords = [];
  const resourceRecords = [];
  let offset = payloadOffset;
  for (const entry of manifest.entries) {
    const end = offset + entry.byteLength;
    requireCondition(end <= input.byteLength, 'TRUNCATED_RELEASE_CARRIER', `carrier entry ${entry.path} is truncated`);
    const record = {
      bytes: Buffer.from(input.subarray(offset, end)),
      mediaType: entry.mediaType,
      path: entry.path,
      reference: entry.reference,
    };
    (entry.kind === 'object' ? objectRecords : resourceRecords).push(record);
    offset = end;
  }
  requireCondition(offset === input.byteLength, 'TRUNCATED_RELEASE_CARRIER', 'carrier has trailing bytes');
  return { manifest, objectRecords, resourceRecords, rootReference: manifest.rootReference };
}

export function verifyV3ReleaseEvidenceCarrier({ bytes, schemas, ...graphOptions }) {
  const parsed = parseV3ReleaseEvidenceCarrier({ bytes, schemas });
  const graph = verifyV3ReleaseEvidenceGraph({
    ...graphOptions,
    objectRecords: parsed.objectRecords.map(({ bytes: recordBytes, reference }) => ({ bytes: recordBytes, reference })),
    resourceRecords: parsed.resourceRecords.map(({ bytes: recordBytes, reference }) => ({ bytes: recordBytes, reference })),
    rootReference: parsed.rootReference,
    schemas: graphSchemas(schemas),
  });
  return {
    carrierBytes: bytes.byteLength,
    entries: parsed.manifest.entries.length,
    graph,
    manifest: parsed.manifest,
    status: 'verified-proposed-disabled-carrier-and-transitive-resource-closure',
  };
}

export const V3_RELEASE_EVIDENCE_CARRIER_CONSTANTS = Object.freeze({
  manifestMaximumBytes: MAX_MANIFEST_BYTES,
  payloadMaximumBytes: MAX_TOTAL_PAYLOAD_BYTES,
  prefixBytes: PREFIX_BYTES,
  totalMaximumBytes: MAX_TOTAL_CARRIER_BYTES,
});
