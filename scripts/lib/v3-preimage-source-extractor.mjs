import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createSchemaRegistry } from './json-schema-lite.mjs';
import { encodeV3PreimageKatFrame } from './v3-preimage-kat.mjs';
import { parseJsonBytesStrict } from './strict-json.mjs';
import { validateV3MlKem1024RawEncapsulationKey } from './v3-ml-kem-key-profile.mjs';
import {
  parseV3CandidateEnvelopeFrame,
  parseV3CandidatePayloadFrame,
} from './v3-crypto-suite-composition.mjs';

const SOURCE_REGISTRY_PATH = 'docs/schema/v3/preimage-sources/registry.json';
const PREIMAGE_REGISTRY_PATH = 'docs/schema/v3/registry/preimages.json';
const OBJECT_TYPE_REGISTRY_PATH = 'docs/schema/v3/registry/object-types.json';
const CONTROL_REGISTRY_MAX_BYTES = 1024 * 1024;
const SOURCE_SCHEMA_MAX_BYTES = 16 * 1024 * 1024;
const GROUNDWORK_ARTIFACT_COPY_MAX_BYTES = 16 * 1024 * 1024;
const SOURCE_REGISTRY_TRANSITION_SHA3_512 = '0af14fb2d3142c606d3e6dd6d27a234275e4a1b74f647c4b1b438e3ee6b5676ed3d1224b5af8ec073ea21106b80e1589abd0756fff543442ea26465f69c8d729';
const SOURCE_PATH = /^docs\/schema\/v3\/[A-Za-z0-9._/-]+\.schema\.json$/;
const CONTROL_PATH = /^docs\/schema\/v3\/[A-Za-z0-9._/-]+\.json$/;
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const WHOLE_HEX = /^(?:[0-9a-f]{2})*$/;
const MAX_STREAMED_PREIMAGE_BYTES = 64 * 1024 * 1024 * 1024;
const EXPECTED_G0_PREIMAGES = Object.freeze([
  'buildArtifactId',
  'ceremonyResultId',
  'closureCommitment',
  'cohortId',
  'envelopeId',
  'fragmentCommitment',
  'merkleLeafHash',
  'merkleNodeHash',
  'merkleRoot',
  'packageObjectId',
  'packageSnapshotId',
  'participantSetId',
  'payloadId',
  'publicDescriptionRef',
  'publicKeyRef',
  'recoveryRouteId',
  'representationEntryId',
  'representationManifestRef',
  'shareCommitment',
  'signatureRequestMatchingDigest',
  'stateId',
]);
const EXPECTED_PACKAGE_OBJECT_TYPES = Object.freeze([
  'audit-scope',
  'implementation-manifest',
  'offline-input-archive',
  'provenance',
  'release-evidence-snapshot',
  'release-preservation-inventory',
  'reproduction',
  'sbom-envelope',
  'test-evidence',
  'vulnerability-snapshot',
]);
const VERIFIED_CONTRACT_STATE = new WeakMap();

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function deepFreezeJson(value) {
  if (value === null || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const key of Object.keys(value)) deepFreezeJson(value[key]);
  return Object.freeze(value);
}

function isEscapingRelativePath(path) {
  return path === '..' || path.startsWith(`..${sep}`) || isAbsolute(path);
}

function assertControlPath(path, label, { schemaOnly = false } = {}) {
  const pattern = schemaOnly ? SOURCE_PATH : CONTROL_PATH;
  assert(typeof path === 'string' && pattern.test(path), `${label} is invalid`);
  const segments = path.split('/');
  assert(!segments.includes('') && !segments.includes('.') && !segments.includes('..'), `${label} is invalid`);
}

function fileSnapshot(info) {
  return {
    ctimeNs: info.ctimeNs,
    dev: info.dev,
    ino: info.ino,
    mode: info.mode,
    mtimeNs: info.mtimeNs,
    size: info.size,
  };
}

function sameFileSnapshot(left, right) {
  return ['ctimeNs', 'dev', 'ino', 'mode', 'mtimeNs', 'size'].every((field) => left[field] === right[field]);
}

async function snapshotContainedRegularPath(rootDir, repositoryPath, label) {
  assertControlPath(repositoryPath, label);
  const resolvedRoot = resolve(rootDir);
  const resolvedPath = resolve(resolvedRoot, repositoryPath);
  const lexicalRelative = relative(resolvedRoot, resolvedPath);
  assert(!isEscapingRelativePath(lexicalRelative), `${label} escapes the repository root`);
  const segments = lexicalRelative.split(sep);
  const componentPaths = [resolvedRoot];
  for (let index = 0; index < segments.length; index += 1) {
    componentPaths.push(join(resolvedRoot, ...segments.slice(0, index + 1)));
  }
  const components = [];
  for (const [index, componentPath] of componentPaths.entries()) {
    const info = await lstat(componentPath, { bigint: true });
    const isFinal = index === componentPaths.length - 1;
    assert(!info.isSymbolicLink(), `${label} path components must not be symbolic links`);
    if (isFinal) assert(info.isFile(), `${label} must be a regular file`);
    else assert(info.isDirectory(), `${label} parent must be a directory`);
    components.push({ path: componentPath, snapshot: fileSnapshot(info) });
  }
  const canonicalRoot = await realpath(resolvedRoot);
  const canonicalPath = await realpath(resolvedPath);
  const canonicalRelative = relative(canonicalRoot, canonicalPath);
  assert(!isEscapingRelativePath(canonicalRelative), `${label} real path escapes the repository root`);
  return { canonicalPath, canonicalRoot, components, resolvedPath };
}

async function assertPathSnapshotUnchanged(rootDir, repositoryPath, before, label) {
  const after = await snapshotContainedRegularPath(rootDir, repositoryPath, label);
  assert(after.canonicalRoot === before.canonicalRoot && after.canonicalPath === before.canonicalPath, `${label} path changed while being read`);
  assert(after.components.length === before.components.length, `${label} path changed while being read`);
  for (let index = 0; index < before.components.length; index += 1) {
    assert(after.components[index].path === before.components[index].path
      && sameFileSnapshot(after.components[index].snapshot, before.components[index].snapshot), `${label} path changed while being read`);
  }
}

async function readStableBoundedRegularFile(rootDir, repositoryPath, maxBytes, label = repositoryPath) {
  assert(Number.isSafeInteger(maxBytes) && maxBytes >= 1, `${label} byte limit is invalid`);
  const before = await snapshotContainedRegularPath(rootDir, repositoryPath, label);
  const finalBefore = before.components.at(-1).snapshot;
  assert(finalBefore.size <= BigInt(maxBytes), `${label} exceeds ${maxBytes} bytes`);
  assert(Number.isInteger(fsConstants.O_NOFOLLOW), 'preimage source loading requires O_NOFOLLOW support');
  const handle = await open(before.resolvedPath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const opened = await handle.stat({ bigint: true });
    assert(opened.isFile(), `${label} must be a regular file`);
    assert(opened.dev === finalBefore.dev && opened.ino === finalBefore.ino, `${label} changed before open`);
    assert(opened.size <= BigInt(maxBytes), `${label} exceeds ${maxBytes} bytes`);
    const expectedSize = Number(opened.size);
    const bytes = Buffer.alloc(expectedSize + 1);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    assert(sameFileSnapshot(fileSnapshot(after), fileSnapshot(opened)), `${label} changed while being read`);
    assert(offset === expectedSize && offset <= maxBytes, `${label} changed while being read`);
    await assertPathSnapshotUnchanged(rootDir, repositoryPath, before, label);
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertExactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} has an invalid member set`);
}

function digestCanonicalJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function transitionProjection(registry) {
  const projection = structuredClone(registry);
  projection.status = 'phase-transition-status';
  return projection;
}

function assertSortedUnique(entries, keyFor, label) {
  assert(Array.isArray(entries), `${label} must be an array`);
  const keys = entries.map(keyFor);
  assert(keys.every((key) => typeof key === 'string' && key.length > 0), `${label} has an invalid key`);
  assert(new Set(keys).size === keys.length, `${label} has duplicate keys`);
  assert(sameJson(keys, [...keys].sort(compareText)), `${label} must be sorted`);
}

function assertSchemaRecord(record, label) {
  assertExactKeys(record, ['bundlePath', 'sha3_512'], label);
  assertControlPath(record.bundlePath, `${label}.bundlePath`, { schemaOnly: true });
  assert(SHA3_512_HEX.test(record.sha3_512), `${label}.sha3_512 is invalid`);
}

function validateFixedSourceDescriptor(source, label) {
  assertExactKeys(source, ['kind', 'maximumJsonBytes', 'schemaBundlePath', 'schemaSha3_512'], label);
  assert(source.kind === 'fixed-schema', `${label}.kind must be fixed-schema`);
  assert(Number.isSafeInteger(source.maximumJsonBytes) && source.maximumJsonBytes >= 1 && source.maximumJsonBytes <= 16 * 1024 * 1024, `${label}.maximumJsonBytes is invalid`);
  assertControlPath(source.schemaBundlePath, `${label}.schemaBundlePath`, { schemaOnly: true });
  assert(SHA3_512_HEX.test(source.schemaSha3_512), `${label}.schemaSha3_512 is invalid`);
}

function validateDispatchSourceDescriptor(source, label) {
  assertExactKeys(source, ['discriminatorMember', 'kind', 'maximumJsonBytes', 'schemas'], label);
  assert(source.kind === 'object-type-dispatch', `${label}.kind must be object-type-dispatch`);
  assert(source.discriminatorMember === 'objectType', `${label}.discriminatorMember must be objectType`);
  assert(Number.isSafeInteger(source.maximumJsonBytes) && source.maximumJsonBytes >= 1 && source.maximumJsonBytes <= 16 * 1024 * 1024, `${label}.maximumJsonBytes is invalid`);
  assertSortedUnique(source.schemas, (record) => record?.objectType, `${label}.schemas`);
  assert(source.schemas.length > 0, `${label}.schemas must be nonempty`);
  for (const [index, record] of source.schemas.entries()) {
    assertExactKeys(record, ['objectType', 'schemaBundlePath', 'schemaSha3_512'], `${label}.schemas[${index}]`);
    assert(ASCII_ID.test(record.objectType), `${label}.schemas[${index}].objectType is invalid`);
    assertControlPath(record.schemaBundlePath, `${label}.schemas[${index}].schemaBundlePath`, { schemaOnly: true });
    assert(SHA3_512_HEX.test(record.schemaSha3_512), `${label}.schemas[${index}].schemaSha3_512 is invalid`);
  }
}

function validateFieldSource(field, label) {
  assertExactKeys(field, ['id', 'source', 'type'], label);
  assert(Number.isSafeInteger(field.id) && field.id >= 1 && field.id <= 64, `${label}.id is invalid`);
  assert(['ASCII_ID', 'CANONICAL_JCS', 'OCTETS', 'UINT64'].includes(field.type), `${label}.type is unsupported`);
  const source = field.source;
  assert(source && typeof source === 'object' && !Array.isArray(source), `${label}.source must be an object`);
  if (source.kind === 'canonical-source-object') {
    assertExactKeys(source, ['kind'], `${label}.source`);
    assert(field.type === 'CANONICAL_JCS', `${label} canonical source must use CANONICAL_JCS`);
  } else if (source.kind === 'literal-ascii') {
    assertExactKeys(source, ['kind', 'value'], `${label}.source`);
    assert(field.type === 'ASCII_ID' && typeof source.value === 'string' && ASCII_ID.test(source.value), `${label} literal ASCII source is invalid`);
  } else if (source.kind === 'literal-hex') {
    assertExactKeys(source, ['hex', 'kind'], `${label}.source`);
    assert(field.type === 'OCTETS' && typeof source.hex === 'string' && WHOLE_HEX.test(source.hex), `${label} literal hexadecimal source is invalid`);
  } else if (source.kind === 'member-ascii' || source.kind === 'member-hex-octets' || source.kind === 'member-uint64') {
    assertExactKeys(source, ['kind', 'member'], `${label}.source`);
    assert(/^[A-Za-z][A-Za-z0-9]{0,127}$/.test(source.member), `${label}.source.member is invalid`);
    assert(
      (source.kind === 'member-ascii' && field.type === 'ASCII_ID')
      || (source.kind === 'member-hex-octets' && field.type === 'OCTETS')
      || (source.kind === 'member-uint64' && field.type === 'UINT64'),
      `${label}.source kind and field type disagree`,
    );
  } else if (source.kind === 'external-artifact-bytes') {
    assertExactKeys(source, ['kind', 'maximumBytes', 'minimumBytes'], `${label}.source`);
    assert(field.type === 'OCTETS', `${label} artifact source must use OCTETS`);
    assert(Number.isSafeInteger(source.minimumBytes) && source.minimumBytes >= 0, `${label}.source.minimumBytes is invalid`);
    assert(Number.isSafeInteger(source.maximumBytes) && source.maximumBytes >= source.minimumBytes && source.maximumBytes <= MAX_STREAMED_PREIMAGE_BYTES, `${label}.source.maximumBytes is invalid`);
  } else {
    throw new Error(`${label}.source.kind is unsupported`);
  }
}

function validateEntry(entry, index) {
  const label = `preimage source entry ${entry?.preimageId ?? index}`;
  assertExactKeys(entry, ['fields', 'objectType', 'preimageId', 'purpose', 'semanticValidator', 'source'], label);
  assert(typeof entry.preimageId === 'string' && entry.preimageId.length > 0, `${label}.preimageId is invalid`);
  assert(ASCII_ID.test(entry.objectType) && ASCII_ID.test(entry.purpose), `${label} objectType or purpose is invalid`);
  assert([
    'none',
    'ceremony-result-v1',
    'cohort-merkle-leaf-v1',
    'custody-cohort-v1',
    'envelope-frame-v1',
    'ml-kem-1024-public-key-v1',
    'package-snapshot-v1',
    'participant-set-v1',
    'payload-fragment-v1',
    'payload-frame-v1',
    'recovery-closure-v2',
    'recovery-share-v1',
    'representation-entry-v1',
    'representation-manifest-v1',
    'signature-input-v1',
  ].includes(entry.semanticValidator), `${label}.semanticValidator is unsupported`);
  if (entry.source?.kind === 'fixed-schema') validateFixedSourceDescriptor(entry.source, `${label}.source`);
  else validateDispatchSourceDescriptor(entry.source, `${label}.source`);
  if (entry.preimageId === 'packageObjectId') {
    assert(entry.source.kind === 'object-type-dispatch', `${label} must use object-type dispatch`);
    assert(sameJson(
      entry.source.schemas.map((record) => record.objectType),
      EXPECTED_PACKAGE_OBJECT_TYPES,
    ), `${label} must dispatch exactly the ten release-evidence object types`);
  } else {
    assert(entry.source.kind === 'fixed-schema', `${label} must use one fixed source schema`);
  }
  assert(Array.isArray(entry.fields) && entry.fields.length > 0 && entry.fields.length <= 64, `${label}.fields is invalid`);
  entry.fields.forEach((field, fieldIndex) => {
    validateFieldSource(field, `${label}.fields[${fieldIndex}]`);
    assert(field.id === fieldIndex + 1, `${label} field IDs must be contiguous from one`);
  });
  const artifactFields = entry.fields.filter((field) => field.source.kind === 'external-artifact-bytes');
  assert(artifactFields.length <= 1, `${label} has more than one external artifact source`);
}

function validateResidual(residual, index) {
  const label = `preimage source residual ${residual?.preimageId ?? index}`;
  assertExactKeys(residual, ['blockingDecisions', 'ownerAdr', 'preimageId'], label);
  assert(typeof residual.preimageId === 'string' && residual.preimageId.length > 0, `${label}.preimageId is invalid`);
  assert(/^\d{3}$/.test(residual.ownerAdr), `${label}.ownerAdr is invalid`);
  assert(Array.isArray(residual.blockingDecisions) && residual.blockingDecisions.length > 0, `${label}.blockingDecisions must be nonempty`);
  assert(new Set(residual.blockingDecisions).size === residual.blockingDecisions.length, `${label}.blockingDecisions contains duplicates`);
  assert(residual.blockingDecisions.every((decision) => typeof decision === 'string' && decision.length >= 8 && decision.length <= 256), `${label}.blockingDecisions is invalid`);
}

function assertClosedSchema(schema, path) {
  assert(schema?.$schema === 'https://json-schema.org/draft/2020-12/schema', `${path} does not identify draft 2020-12`);
  assert(typeof schema.$id === 'string' && schema.$id.startsWith('https://quantum-vault.local/schema/v3/'), `${path} has an invalid schema ID`);
  assert(schema.type === 'object' && schema.additionalProperties === false, `${path} is not a closed object schema`);
  assert(schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties), `${path} has no property map`);
  assert(Array.isArray(schema.required), `${path} has no required-member set`);
  assert(sameJson([...schema.required].sort(compareText), Object.keys(schema.properties).sort(compareText)), `${path} does not require its exact top-level member set`);
}

function preflightRegistryDirectedPaths(registry) {
  assert(registry && typeof registry === 'object' && !Array.isArray(registry), 'preimage source registry must be an object');
  assert(Array.isArray(registry.supportSchemas), 'preimage source support schemas must be an array');
  for (const [index, record] of registry.supportSchemas.entries()) {
    assertControlPath(record?.bundlePath, `preimage source supportSchemas[${index}].bundlePath`, { schemaOnly: true });
  }
  assert(Array.isArray(registry.entries), 'preimage source entries must be an array');
  for (const [index, entry] of registry.entries.entries()) {
    const source = entry?.source;
    if (source?.kind === 'fixed-schema') {
      assertControlPath(source.schemaBundlePath, `preimage source entries[${index}].source.schemaBundlePath`, { schemaOnly: true });
    } else if (source?.kind === 'object-type-dispatch') {
      assert(Array.isArray(source.schemas), `preimage source entries[${index}].source.schemas must be an array`);
      for (const [schemaIndex, record] of source.schemas.entries()) {
        assertControlPath(record?.schemaBundlePath, `preimage source entries[${index}].source.schemas[${schemaIndex}].schemaBundlePath`, { schemaOnly: true });
      }
    }
  }
}

function validateSourceRegistryDocument(registry) {
  preflightRegistryDirectedPaths(registry);
  assertExactKeys(registry, ['digestAlgorithm', 'entries', 'format', 'preimageProfile', 'residuals', 'status', 'supportSchemas'], 'preimage source registry');
  assert(registry.format === 'quantum-vault-v3-preimage-source-registry/v1', 'preimage source registry format mismatch');
  assert(['proposed-disabled', 'accepted-disabled'].includes(registry.status), 'preimage source registry status is invalid');
  assert(registry.digestAlgorithm === 'QV-DIGEST-SHA3-512-v1', 'preimage source registry digest algorithm mismatch');
  assert(registry.preimageProfile === 'qv-hash-frame-v1', 'preimage source registry profile mismatch');
  assertSortedUnique(registry.supportSchemas, (record) => record?.bundlePath, 'preimage source support schemas');
  registry.supportSchemas.forEach((record, index) => assertSchemaRecord(record, `preimage source supportSchemas[${index}]`));
  assertSortedUnique(registry.entries, (entry) => entry?.preimageId, 'preimage source entries');
  assertSortedUnique(registry.residuals, (entry) => entry?.preimageId, 'preimage source residuals');
  registry.entries.forEach(validateEntry);
  registry.residuals.forEach(validateResidual);
  const classified = [...registry.entries.map((entry) => entry.preimageId), ...registry.residuals.map((entry) => entry.preimageId)].sort(compareText);
  assert(sameJson(classified, EXPECTED_G0_PREIMAGES), 'preimage source registry must classify every required G0 preimage exactly once');
  assert(digestCanonicalJson(transitionProjection(registry)) === SOURCE_REGISTRY_TRANSITION_SHA3_512, 'preimage source transition-invariant registry contract digest mismatch');
}

function sourceSchemaRecords(registry) {
  const records = [...registry.supportSchemas];
  for (const entry of registry.entries) {
    if (entry.source.kind === 'fixed-schema') {
      records.push({ bundlePath: entry.source.schemaBundlePath, sha3_512: entry.source.schemaSha3_512 });
    } else {
      for (const record of entry.source.schemas) {
        records.push({ bundlePath: record.schemaBundlePath, sha3_512: record.schemaSha3_512 });
      }
    }
  }
  return records;
}

function schemaValueFor(schemaDocumentsByPath, path) {
  const record = schemaDocumentsByPath.get(path);
  assert(record, `preimage source schema is missing: ${path}`);
  return record.value ?? record;
}

function validateCoreRegistryDocuments(preimages, objectTypes, sourceStatus) {
  assert(preimages && typeof preimages === 'object' && !Array.isArray(preimages), 'core preimage registry must be an object');
  assert(objectTypes && typeof objectTypes === 'object' && !Array.isArray(objectTypes), 'core object-type registry must be an object');
  assert(preimages.format === 'quantum-vault-v3-preimage-registry/v1', 'core preimage registry format mismatch');
  assert(objectTypes.format === 'quantum-vault-v3-object-type-registry/v1', 'core object-type registry format mismatch');
  const expectedStatus = sourceStatus === 'accepted-disabled' ? 'accepted-disabled' : 'proposed';
  assert(preimages.status === expectedStatus, `core preimage registry status must be ${expectedStatus}`);
  assert(objectTypes.status === expectedStatus, `core object-type registry status must be ${expectedStatus}`);
  assertSortedUnique(preimages.entries, (entry) => entry?.id, 'core preimage registry entries');
  assertSortedUnique(objectTypes.objectTypes, (entry) => entry?.id, 'core object-type registry entries');
  return {
    objectTypesById: new Map(objectTypes.objectTypes.map((entry) => [entry.id, entry])),
    preimagesById: new Map(preimages.entries.map((entry) => [entry.id, entry])),
  };
}

export function verifyV3PreimageSourceContract({ registry, schemaDocumentsByPath, preimages, objectTypes }) {
  const registrySnapshot = structuredClone(registry);
  const preimagesSnapshot = structuredClone(preimages);
  const objectTypesSnapshot = structuredClone(objectTypes);
  validateSourceRegistryDocument(registrySnapshot);
  const { preimagesById, objectTypesById } = validateCoreRegistryDocuments(preimagesSnapshot, objectTypesSnapshot, registrySnapshot.status);
  for (const entry of registrySnapshot.entries) {
    const preimage = preimagesById.get(entry.preimageId);
    assert(preimage, `preimage source ${entry.preimageId} is not registered`);
    assert(preimage.objectType === entry.objectType && preimage.purpose === entry.purpose, `preimage source ${entry.preimageId} identity differs from the core registry`);
    assert(Array.isArray(preimage.fields) && sameJson(
      preimage.fields.map(({ id, type }) => ({ id, type })),
      entry.fields.map(({ id, type }) => ({ id, type })),
    ), `preimage source ${entry.preimageId} field table differs from the core registry`);
    const objectType = objectTypesById.get(entry.objectType);
    assert(objectType, `preimage source ${entry.preimageId} object type is unregistered`);
    assert(objectType.identityPurpose === entry.purpose, `preimage source ${entry.preimageId} object-type identity purpose mismatch`);
    if (entry.source.kind === 'object-type-dispatch') {
      for (const dispatch of entry.source.schemas) {
        const dispatchedType = objectTypesById.get(dispatch.objectType);
        assert(dispatchedType?.identityFamily === entry.objectType && dispatchedType.identityPurpose === entry.purpose, `preimage source ${entry.preimageId} dispatch type ${dispatch.objectType} is outside its identity family`);
      }
    }
  }
  for (const residual of registrySnapshot.residuals) {
    const preimage = preimagesById.get(residual.preimageId);
    assert(preimage?.ownerAdr === residual.ownerAdr, `preimage source residual ${residual.preimageId} owner differs from the core registry`);
    assert(preimage.fields === null, `preimage source residual ${residual.preimageId} now has a field table and must not remain residual`);
  }

  const uniqueSchemaDigests = new Map();
  assert(schemaDocumentsByPath instanceof Map, 'preimage source schema documents must be a Map');
  const schemaSnapshotByPath = new Map();
  for (const record of sourceSchemaRecords(registrySnapshot)) {
    if (!schemaSnapshotByPath.has(record.bundlePath)) {
      schemaSnapshotByPath.set(record.bundlePath, Object.freeze({
        value: deepFreezeJson(structuredClone(schemaValueFor(schemaDocumentsByPath, record.bundlePath))),
      }));
    }
  }
  for (const record of sourceSchemaRecords(registrySnapshot)) {
    const prior = uniqueSchemaDigests.get(record.bundlePath);
    assert(prior == null || prior === record.sha3_512, `preimage source schema ${record.bundlePath} has conflicting digest pins`);
    uniqueSchemaDigests.set(record.bundlePath, record.sha3_512);
  }
  const supportPaths = new Set(registrySnapshot.supportSchemas.map((record) => record.bundlePath));
  const schemaEntries = [];
  for (const [path, expectedDigest] of [...uniqueSchemaDigests].sort(([left], [right]) => compareText(left, right))) {
    const value = schemaValueFor(schemaSnapshotByPath, path);
    assert(digestCanonicalJson(value) === expectedDigest, `preimage source schema semantic digest mismatch: ${path}`);
    if (supportPaths.has(path)) {
      assert(value?.$schema === 'https://json-schema.org/draft/2020-12/schema', `${path} does not identify draft 2020-12`);
      assert(typeof value.$id === 'string' && value.$id.startsWith('https://quantum-vault.local/schema/v3/'), `${path} has an invalid schema ID`);
    } else {
      assertClosedSchema(value, path);
    }
    schemaEntries.push({ uri: value.$id, schema: value });
  }
  const schemaRegistry = Object.freeze(createSchemaRegistry(schemaEntries));
  deepFreezeJson(registrySnapshot);
  const entriesById = new Map(registrySnapshot.entries.map((entry) => [entry.preimageId, entry]));
  const residualsById = new Map(registrySnapshot.residuals.map((entry) => [entry.preimageId, entry]));
  const contract = Object.freeze({
    entriesById: new Map(entriesById),
    registry: registrySnapshot,
    residualsById: new Map(residualsById),
    schemaDocumentsByPath: new Map(schemaSnapshotByPath),
    schemaRegistry,
  });
  VERIFIED_CONTRACT_STATE.set(contract, Object.freeze({
    entriesById,
    residualsById,
    schemaDocumentsByPath: schemaSnapshotByPath,
    schemaRegistry,
  }));
  return contract;
}

export async function loadV3PreimageSourceContract({ rootDir = process.cwd() } = {}) {
  const resolvedRoot = resolve(rootDir);
  const registryBytes = await readStableBoundedRegularFile(resolvedRoot, SOURCE_REGISTRY_PATH, CONTROL_REGISTRY_MAX_BYTES);
  const registry = parseJsonBytesStrict(registryBytes, { source: SOURCE_REGISTRY_PATH, maxBytes: CONTROL_REGISTRY_MAX_BYTES, maxDepth: 64 });
  validateSourceRegistryDocument(registry);
  const paths = new Set(sourceSchemaRecords(registry).map((record) => record.bundlePath));
  const schemaDocumentsByPath = new Map();
  for (const path of [...paths].sort(compareText)) {
    assertControlPath(path, `preimage source schema path ${path}`, { schemaOnly: true });
    const bytes = await readStableBoundedRegularFile(resolvedRoot, path, SOURCE_SCHEMA_MAX_BYTES);
    schemaDocumentsByPath.set(path, {
      bytes,
      value: parseJsonBytesStrict(bytes, { source: path, maxBytes: SOURCE_SCHEMA_MAX_BYTES, maxDepth: 256 }),
    });
  }
  const preimagesBytes = await readStableBoundedRegularFile(resolvedRoot, PREIMAGE_REGISTRY_PATH, CONTROL_REGISTRY_MAX_BYTES);
  const objectTypesBytes = await readStableBoundedRegularFile(resolvedRoot, OBJECT_TYPE_REGISTRY_PATH, CONTROL_REGISTRY_MAX_BYTES);
  const preimages = parseJsonBytesStrict(preimagesBytes, { source: PREIMAGE_REGISTRY_PATH, maxBytes: CONTROL_REGISTRY_MAX_BYTES, maxDepth: 64 });
  const objectTypes = parseJsonBytesStrict(objectTypesBytes, { source: OBJECT_TYPE_REGISTRY_PATH, maxBytes: CONTROL_REGISTRY_MAX_BYTES, maxDepth: 64 });
  return verifyV3PreimageSourceContract({ registry, schemaDocumentsByPath, preimages, objectTypes });
}

function assertCanonicalSize(value, maximumBytes, label) {
  const bytes = Buffer.from(canonicalizeJsonToBytes(value));
  assert(bytes.byteLength <= maximumBytes, `${label} canonical source exceeds ${maximumBytes} bytes`);
  return bytes;
}

function validateParticipantSet(source) {
  const participantIds = new Set();
  const authenticationKeys = new Set();
  let previous = null;
  for (const participant of source.participants) {
    const id = Buffer.from(participant.participantId, 'hex');
    assert(previous == null || Buffer.compare(previous, id) < 0, 'ParticipantSet participant IDs must be strictly unsigned-byte sorted');
    assert(!participantIds.has(participant.participantId), 'ParticipantSet participant IDs must be unique');
    participantIds.add(participant.participantId);
    const key = `${participant.authenticationKeyRef.digestAlgorithm}\0${participant.authenticationKeyRef.objectType}\0${participant.authenticationKeyRef.digestValue}`;
    assert(!authenticationKeys.has(key), 'ParticipantSet authentication key references must be unique');
    authenticationKeys.add(key);
    previous = id;
  }
}

function validateCeremonyResult(source) {
  assert(source.distributionNonce !== source.sessionNonce, 'CeremonyResult distribution and session nonces must differ');
  assert(source.shareCount === source.fragmentCount
    && source.shareCount === source.outputCardinality
    && source.shareCount === source.rootDescriptor.leafCount, 'CeremonyResult count and root cardinalities must agree');
  assert(source.shareThreshold < source.shareCount, 'CeremonyResult share threshold must be less than share count');
  assert(source.fragmentRecoveryCount < source.fragmentCount, 'CeremonyResult fragment recovery count must be less than fragment count');
  if (source.ceremonyKind === 'state-rebind') {
    assert(source.shareEpoch === source.predecessorShareEpoch, 'CeremonyResult state-rebind epoch must equal the predecessor epoch');
  }
}

function validateCustodyCohort(source) {
  assert(source.shareCount === source.fragmentCount
    && source.shareCount === source.outputCardinality
    && source.shareCount === source.rootDescriptor.leafCount, 'CustodyCohort count and root cardinalities must agree');
  assert(source.shareThreshold < source.shareCount, 'CustodyCohort share threshold must be less than share count');
  assert(source.fragmentRecoveryCount < source.fragmentCount, 'CustodyCohort fragment recovery count must be less than fragment count');
}

function validateMerkleLeaf(source) {
  assert(source.shareCoordinate === source.capsuleIndex + 1, 'Merkle leaf share coordinate must equal capsule index plus one');
  assert(source.fragmentIndex === source.capsuleIndex, 'Merkle leaf fragment index must equal capsule index');
}

function validateMlKem1024PublicKey(source) {
  assert(source.keyObjectGeneration === 'QV-KEY-OBJECT-GENERATION-1'
    && source.publicKeySuiteId === 'ML-KEM-1024-FIPS203-v1'
    && source.publicKeyEncodingId === 'ML-KEM-1024-RAW-EK-v1', 'public-key reference source is outside the registered ADR 005 tuple');
  validateV3MlKem1024RawEncapsulationKey(Buffer.from(source.canonicalPublicKeyBytes, 'hex'));
}

function typedReferenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function assertStrictlySortedUnique(values, keyFor, label) {
  let previous = null;
  const seen = new Set();
  for (const value of values) {
    const key = keyFor(value);
    assert(!seen.has(key), `${label} contains a duplicate`);
    assert(previous === null || compareText(previous, key) < 0, `${label} must be strictly sorted`);
    seen.add(key);
    previous = key;
  }
}

function validateRecoveryClosure(source) {
  assertStrictlySortedUnique(source.dependencies, typedReferenceKey, 'RecoveryClosure dependencies');
  assertStrictlySortedUnique(source.requiredRoots, (root) => root.role, 'RecoveryClosure required roots');
  const expectedTypes = new Map([
    ['cohort', 'custody-cohort'],
    ['envelope', 'envelope'],
    ['recovery-route', 'recovery-route'],
    ['state', 'archive-state'],
  ]);
  assert(source.requiredRoots.length === expectedTypes.size, 'RecoveryClosure must contain the exact four required roots');
  const dependencyKeys = new Set(source.dependencies.map(typedReferenceKey));
  for (const root of source.requiredRoots) {
    assert(expectedTypes.get(root.role) === root.reference.objectType, `RecoveryClosure root ${root.role} has the wrong object type`);
    assert(dependencyKeys.has(typedReferenceKey(root.reference)), `RecoveryClosure root ${root.role} is absent from dependencies`);
  }
  assert(source.dependencies.every((reference) => ![
    'archive-package-snapshot', 'recovery-closure', 'representation-manifest', 'representation-entry',
  ].includes(reference.objectType)), 'RecoveryClosure cannot inventory control descendants or private representation objects');
}

function validatePackageSnapshot(source) {
  assertStrictlySortedUnique(source.inventory, typedReferenceKey, 'ArchivePackageSnapshot inventory');
  assertStrictlySortedUnique(source.criticalRoots, (root) => root.role, 'ArchivePackageSnapshot critical roots');
  const inventory = new Set(source.inventory.map(typedReferenceKey));
  for (const root of source.criticalRoots) {
    assert(inventory.has(typedReferenceKey(root.reference)), `ArchivePackageSnapshot critical root ${root.role} is absent from inventory`);
  }
  const profiles = new Map([
    ['evidence-renewal', 'QV-PACKAGE-SNAPSHOT-EVIDENCE-RENEWAL-v1'],
    ['post-acceptance', 'QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1'],
    ['pre-acceptance', 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1'],
  ]);
  assert(profiles.get(source.snapshotStage) === source.snapshotProfileId, 'ArchivePackageSnapshot stage/profile pair is unregistered');
  if (source.snapshotStage === 'pre-acceptance') {
    assert(source.predecessorSnapshotRef === null, 'pre-acceptance snapshot predecessor must be null');
  } else {
    assert(source.predecessorSnapshotRef?.objectType === 'archive-package-snapshot', 'successor snapshot requires an archive-package-snapshot predecessor');
  }
}

function validateRepresentationManifest(source, context) {
  assert(context.canonicalSourceBytes instanceof Uint8Array
    && context.canonicalSourceBytes.byteLength <= 1048552,
  'representation canonical manifest exceeds the QVRP control-region limit');
  let previous = null;
  const names = new Set();
  const foldedNames = new Set();
  let aggregate = 0n;
  const segmentPattern = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
  const windowsDeviceNames = new Set([
    'AUX', 'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
    'CON', 'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9',
    'NUL', 'PRN',
  ]);
  for (const entry of source.entries) {
    const nameBytes = Buffer.from(entry.logicalName, 'ascii');
    assert(nameBytes.byteLength <= 1024
      && nameBytes.every((byte) => byte >= 0x20 && byte <= 0x7e)
      && nameBytes.toString('ascii') === entry.logicalName,
    'representation logical name must be at most 1024 printable ASCII bytes');
    const segments = entry.logicalName.split('/');
    assert(segments.length >= 1 && segments.length <= 32
      && segments.every((segment) => segmentPattern.test(segment)),
    'representation logical name contains a forbidden path segment');
    assert(segments.every((segment) => !windowsDeviceNames.has(segment.split('.')[0].toUpperCase())),
      'representation logical name contains a reserved device basename');
    assert(!names.has(entry.logicalName), 'representation logical names must be unique');
    const foldedName = entry.logicalName.toUpperCase();
    assert(!foldedNames.has(foldedName), 'representation logical names must be unique under ASCII case folding');
    assert(previous === null || Buffer.compare(previous, nameBytes) < 0, 'representation logical names must be strictly unsigned-byte sorted');
    names.add(entry.logicalName);
    foldedNames.add(foldedName);
    previous = nameBytes;
    aggregate += BigInt(entry.length);
    assert(aggregate <= 17179869184n, 'representation aggregate length exceeds the payload profile');
  }
  const qvrpLength = 24n
    + BigInt(context.canonicalSourceBytes.byteLength)
    + (8n * BigInt(source.entries.length))
    + aggregate;
  assert(qvrpLength <= 17179869184n, 'representation stream framing exceeds the payload profile');
}

function validateRepresentationEntry(source, context) {
  assert(
    context.artifactBytes instanceof Uint8Array
      && context.artifactBytes.byteLength === source.encodedLength,
    'representation-entry encoded length differs from exact entry bytes',
  );
}

function validateShare(source, context) {
  const bytes = context.artifactBytes;
  assert(bytes instanceof Uint8Array && bytes.byteLength === source.encodedLength, 'recovery-share encoded length differs from exact share bytes');
  assert(Buffer.from(bytes.subarray(0, 4)).equals(Buffer.from('QVSH', 'ascii'))
    && bytes[4] === 0 && bytes[5] === 1
    && bytes[6] === 0 && bytes[7] === 0, 'recovery-share magic, version, or reserved flags are invalid');
  assert(bytes[8] === source.shareCoordinate, 'recovery-share body coordinate differs from commitment source');
}

function validateFragment(source, context) {
  const bytes = context.artifactBytes;
  assert(bytes instanceof Uint8Array && bytes.byteLength === source.encodedLength, 'payload-fragment encoded length differs from exact fragment bytes');
  assert(Buffer.from(bytes.subarray(0, 4)).equals(Buffer.from('QVFR', 'ascii')),
    'payload-fragment QVFR magic is invalid');
  assert(bytes[4] === 0 && bytes[5] === 1 && bytes[6] === 0 && bytes[7] === 0,
    'payload-fragment QVFR version or flags are invalid');
  assert(bytes[8] === 0 && bytes[9] === 1 && bytes[13] === 8
    && bytes[14] === 0 && bytes[15] === 0,
  'payload-fragment QVFR codec, field width, or reserved bytes are invalid');
  assert(bytes[10] === source.fragmentIndex, 'payload-fragment QVFR index differs from commitment source');
  const recoveryCount = bytes[11];
  const fragmentCount = bytes[12];
  assert(recoveryCount >= 2 && recoveryCount < fragmentCount && fragmentCount <= 255
    && source.fragmentIndex < fragmentCount,
  'payload-fragment QVFR recovery geometry is invalid');
  assert(Buffer.from(bytes.buffer, bytes.byteOffset + 16, 4).readUInt32BE() === 4096,
    'payload-fragment QVFR symbol size is invalid');
  const originalLength = Buffer.from(bytes.buffer, bytes.byteOffset + 20, 8).readBigUInt64BE();
  const blockCount = Buffer.from(bytes.buffer, bytes.byteOffset + 28, 8).readBigUInt64BE();
  assert(originalLength >= 1n && originalLength <= 17181311000n,
    'payload-fragment QVFR original length is invalid');
  const expectedBlockCount = (originalLength + (BigInt(recoveryCount) * 4096n) - 1n)
    / (BigInt(recoveryCount) * 4096n);
  assert(blockCount === expectedBlockCount
    && BigInt(bytes.byteLength) === 36n + (blockCount * 4096n),
  'payload-fragment QVFR block count or total geometry is invalid');
}

function supportSchema(context, path) {
  return schemaValueFor(context.schemaDocumentsByPath, path);
}

function validatePayloadFrame(_source, context) {
  assert(context.artifactBytes instanceof Uint8Array, 'payload identity requires exact frame bytes');
  parseV3CandidatePayloadFrame({
    bytes: context.artifactBytes,
    payloadSchema: supportSchema(context, 'docs/schema/v3/crypto-suite/payload-header.schema.json'),
    schemaRegistry: context.schemaRegistry,
  });
}

function validateEnvelopeFrame(_source, context) {
  assert(context.artifactBytes instanceof Uint8Array, 'envelope identity requires exact frame bytes');
  parseV3CandidateEnvelopeFrame({
    bytes: context.artifactBytes,
    envelopeSchema: supportSchema(context, 'docs/schema/v3/crypto-suite/envelope.schema.json'),
    schemaRegistry: context.schemaRegistry,
  });
}

function validateSignatureInput(source) {
  assert(source.signerKeyRef.objectType === 'public-key', 'SignatureInput signerKeyRef must identify a public key');
  assert(typedReferenceKey(source.signerKeyRef) !== typedReferenceKey(source.target), 'SignatureInput signer and target references must be role-distinct');
}

const SEMANTIC_VALIDATORS = Object.freeze({
  'none': () => {},
  'ceremony-result-v1': validateCeremonyResult,
  'cohort-merkle-leaf-v1': validateMerkleLeaf,
  'custody-cohort-v1': validateCustodyCohort,
  'envelope-frame-v1': validateEnvelopeFrame,
  'ml-kem-1024-public-key-v1': validateMlKem1024PublicKey,
  'package-snapshot-v1': validatePackageSnapshot,
  'participant-set-v1': validateParticipantSet,
  'payload-fragment-v1': validateFragment,
  'payload-frame-v1': validatePayloadFrame,
  'recovery-closure-v2': validateRecoveryClosure,
  'recovery-share-v1': validateShare,
  'representation-entry-v1': validateRepresentationEntry,
  'representation-manifest-v1': validateRepresentationManifest,
  'signature-input-v1': validateSignatureInput,
});

function selectSourceSchema(contract, entry, source) {
  if (entry.source.kind === 'fixed-schema') return entry.source.schemaBundlePath;
  assert(source && typeof source === 'object' && !Array.isArray(source), `preimage ${entry.preimageId} source must be an object`);
  const discriminator = source[entry.source.discriminatorMember];
  assert(typeof discriminator === 'string' && ASCII_ID.test(discriminator), `preimage ${entry.preimageId} source discriminator is invalid`);
  const selected = entry.source.schemas.find((record) => record.objectType === discriminator);
  assert(selected, `preimage ${entry.preimageId} source object type is unsupported: ${discriminator}`);
  return selected.schemaBundlePath;
}

function uint64Bytes(value, label) {
  assert(Number.isSafeInteger(value) && value >= 0, `${label} must be a nonnegative safe integer`);
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function deriveField(field, source, canonicalSourceBytes, artifactBytes) {
  const descriptor = field.source;
  let bytes;
  if (descriptor.kind === 'canonical-source-object') {
    bytes = canonicalSourceBytes;
  } else if (descriptor.kind === 'literal-ascii') {
    bytes = Buffer.from(descriptor.value, 'ascii');
  } else if (descriptor.kind === 'literal-hex') {
    bytes = Buffer.from(descriptor.hex, 'hex');
  } else if (descriptor.kind === 'member-ascii') {
    const value = source[descriptor.member];
    assert(typeof value === 'string' && ASCII_ID.test(value), `preimage field ${field.id} ASCII source is invalid`);
    bytes = Buffer.from(value, 'ascii');
  } else if (descriptor.kind === 'member-hex-octets') {
    const value = source[descriptor.member];
    assert(typeof value === 'string' && WHOLE_HEX.test(value), `preimage field ${field.id} hexadecimal source is invalid`);
    bytes = Buffer.from(value, 'hex');
  } else if (descriptor.kind === 'member-uint64') {
    bytes = uint64Bytes(source[descriptor.member], `preimage field ${field.id}`);
  } else if (descriptor.kind === 'external-artifact-bytes') {
    assert(artifactBytes instanceof Uint8Array, `preimage field ${field.id} requires artifact bytes`);
    assert(artifactBytes.byteLength >= descriptor.minimumBytes && artifactBytes.byteLength <= descriptor.maximumBytes, `preimage field ${field.id} artifact byte length is outside the implementation bound`);
    bytes = Buffer.from(artifactBytes);
  } else {
    throw new Error(`preimage field ${field.id} has an unsupported source kind`);
  }
  return { encodedValueHex: bytes.toString('hex'), id: field.id, type: field.type };
}

function assertUnsharedBytes(bytes, label) {
  assert(bytes instanceof Uint8Array, `${label} must be bytes`);
  const shared = typeof SharedArrayBuffer === 'function'
    && bytes.buffer instanceof SharedArrayBuffer;
  assert(!shared, `${label} must not be backed by SharedArrayBuffer`);
}

function snapshotUnsharedBytes(bytes, label, maximumBytes) {
  assertUnsharedBytes(bytes, label);
  assert(Number.isSafeInteger(maximumBytes) && maximumBytes >= 0, `${label} copy limit is invalid`);
  assert(bytes.byteLength <= maximumBytes,
    `${label} exceeds the ${maximumBytes}-byte groundwork-only copy limit`);
  return Buffer.from(bytes);
}

export function extractV3PreimageSource({ contract, preimageId, sourceBytes, artifactBytes }) {
  const verified = VERIFIED_CONTRACT_STATE.get(contract);
  assert(verified, 'preimage extraction requires a verified source contract');
  assert(typeof preimageId === 'string' && preimageId.length > 0, 'preimageId is required');
  const residual = verified.residualsById.get(preimageId);
  if (residual) throw new Error(`preimage ${preimageId} is unresolved: ${residual.blockingDecisions.join('; ')}`);
  const entry = verified.entriesById.get(preimageId);
  assert(entry, `unknown v3 preimage source ${preimageId}`);
  const externalArtifactFields = entry.fields
    .filter((field) => field.source.kind === 'external-artifact-bytes');
  const needsArtifact = externalArtifactFields.length > 0;
  assert(needsArtifact || artifactBytes === undefined,
    `preimage ${preimageId} forbids hand-injected artifact bytes`);
  const sourceSnapshot = snapshotUnsharedBytes(
    sourceBytes,
    `preimage ${preimageId} source`,
    entry.source.maximumJsonBytes,
  );
  let artifactSnapshot;
  if (artifactBytes !== undefined) {
    assertUnsharedBytes(artifactBytes, `preimage ${preimageId} artifact`);
    for (const field of externalArtifactFields) {
      assert(artifactBytes.byteLength >= field.source.minimumBytes
        && artifactBytes.byteLength <= field.source.maximumBytes,
      `preimage field ${field.id} artifact byte length is outside the implementation bound`);
    }
    artifactSnapshot = snapshotUnsharedBytes(
      artifactBytes,
      `preimage ${preimageId} artifact`,
      GROUNDWORK_ARTIFACT_COPY_MAX_BYTES,
    );
  }
  const source = parseJsonBytesStrict(sourceSnapshot, {
    source: `preimage source ${preimageId}`,
    maxBytes: entry.source.maximumJsonBytes,
    maxDepth: 64,
  });
  const selectedSchemaPath = selectSourceSchema(verified, entry, source);
  const selectedSchema = schemaValueFor(verified.schemaDocumentsByPath, selectedSchemaPath);
  verified.schemaRegistry.validate(selectedSchema.$id, source);
  const canonicalSourceBytes = assertCanonicalSize(source, entry.source.maximumJsonBytes, `preimage ${preimageId}`);
  SEMANTIC_VALIDATORS[entry.semanticValidator](source, {
    artifactBytes: artifactSnapshot,
    canonicalSourceBytes,
    schemaDocumentsByPath: verified.schemaDocumentsByPath,
    schemaRegistry: verified.schemaRegistry,
  });
  const fields = entry.fields.map((field) => deriveField(field, source, canonicalSourceBytes, artifactSnapshot));
  const frameBytes = encodeV3PreimageKatFrame({ purpose: entry.purpose, fields });
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: createHash('sha3-512').update(frameBytes).digest('hex'),
    fields,
    frameBytes,
    objectType: entry.objectType,
    preimageId: entry.preimageId,
    purpose: entry.purpose,
    sourceSchemaBundlePath: selectedSchemaPath,
  };
}

export function summarizeV3PreimageSourceContract(contract) {
  const verified = VERIFIED_CONTRACT_STATE.get(contract);
  assert(verified, 'preimage source summary requires a verified contract');
  return {
    extractablePreimages: [...verified.entriesById.keys()],
    residuals: [...verified.residualsById.values()].map((entry) => structuredClone(entry)),
    sourceRegistryTransitionSha3_512: SOURCE_REGISTRY_TRANSITION_SHA3_512,
  };
}
