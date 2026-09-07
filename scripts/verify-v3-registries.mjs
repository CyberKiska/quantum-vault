import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase, validationModeForV3Phase } from './lib/v3-phase.mjs';

const ENTRY_ELIGIBILITY_BY_MODE = Object.freeze({
  groundwork: new Set(['proposed-disabled', 'reserved-disabled']),
  progress: new Set(['accepted-disabled', 'proposed-disabled', 'reserved-disabled']),
  'accepted-disabled': new Set(['accepted-disabled', 'reserved-disabled']),
});
const VALUE_TYPES = new Set(['ASCII_ID', 'BOOLEAN', 'CANONICAL_JCS', 'NULL', 'OCTETS', 'UINT64']);
const OWNER_ADR = /^\d{3}$/;
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const PREIMAGE_VECTOR_PATH = /^docs\/schema\/corpus\/v3\/preimages\/[A-Za-z0-9._-]+\.json$/;
const PREIMAGE_SOURCE_REGISTRY_PATH = 'docs/schema/v3/preimage-sources/registry.json';
const PREIMAGE_SOURCE_REGISTRY_FORMAT = 'quantum-vault-v3-preimage-source-registry/v1';
const MAX_STREAMED_PREIMAGE_BYTES = 64 * 1024 * 1024 * 1024;
const MAX_PAYLOAD_PLAINTEXT_BYTES = 16 * 1024 * 1024 * 1024;
const MAX_PAYLOAD_RECORD_COUNT = 16_384;
const PAYLOAD_RECORD_OVERHEAD_BYTES = 8 + 16;
const MAX_PAYLOAD_HEADER_BYTES = 1024 * 1024;
const PAYLOAD_FRAME_PREFIX_BYTES = 24;
const MAX_PAYLOAD_FRAME_BYTES = MAX_PAYLOAD_PLAINTEXT_BYTES
  + (MAX_PAYLOAD_RECORD_COUNT * PAYLOAD_RECORD_OVERHEAD_BYTES)
  + MAX_PAYLOAD_HEADER_BYTES
  + PAYLOAD_FRAME_PREFIX_BYTES;
const MAX_FRAGMENT_FRAME_BYTES = 8_590_659_620;
const AUTHORITATIVE_CONTROL_SCHEMA_SHA3_512 = Object.freeze({
  archiveState: '46e113f412e2d2dec469524461b268afdc5729aedeb473dfef04399d8321bf4d67f4f2fb975ca68e1b274542dc61c2015cf5010c587c0c489162d066f27772a5',
  commonTypes: 'd4f76d1348249ade2cf2396cbe300d1c2ad4877471307b420f3a5fc605713af6d1a3640fd7b79c4a24dd3a2dd9c22e539912a6ad8254eb63cf54177854d60994',
  custodyCohort: '28d778c01b1e48cc180a4eabe1efa0caca8e6c2b4c8fd68a0a9fb5948248c5d9bb454088196d21143a1b74e9c5c83278a19e474256d705cd7c3529665e52f48b',
});
const AUTHORITATIVE_REGISTRY_TRANSITION_SHA3_512 = Object.freeze({
  algorithms: '68ed68dc10198b7cdd946530a1d95f207d59de4c30a5c1d9e326e8c2ac6e64062079fc6df47aef51a57162d6a16d6b493f95342c5d9c87ca3c7a50850984a696',
  errorCodes: '2634355677b0af5d3623a793ab0a26d9bd2937cc1d8207f1004549d415304c9bd4a578ec4c1a42517ee0d7f207f1857441742524c0dc33e87200f91c384a7c52',
  objectTypes: 'cf82d459ef12161093aba60ab61b3953ad95439659546591b43a2ce795cb4b17c4d36e28b881f48ea639de6e24ebad7983b5b737ff4ebb585c20c2173f144008',
  preimages: 'dfe659197f4a1b74ae6b0ad28dc1f84b39b39e7dde3a135c7fb5c54dced6701daeecd4374f069434b2735f7c3bdb6ed11ae183299b131a14561ceae8e163cb52',
  signaturePurposes: 'ea760240d5324b21ff7bea0dc204c30e090758700dd40de785bb889a63bbfe06de46b84b2e293e4712b90ce825740a0ecbe2f88a52a6a0e334500c09dd49ce6e',
});

const REGISTRY_ELIGIBILITY_ARRAYS = Object.freeze({
  algorithms: Object.freeze(['algorithms', 'profiles']),
  errorCodes: Object.freeze([]),
  objectTypes: Object.freeze(['objectTypes']),
  preimages: Object.freeze(['entries']),
  signaturePurposes: Object.freeze(['purposes']),
});

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function registryTransitionProjection(registryName, document) {
  const projection = structuredClone(document);
  // These are the only phase-controlled fields excluded from the semantic pin.
  // Reserved rows remain distinct: only candidate proposed -> accepted promotion
  // is transition-invariant.
  projection.status = 'phase-transition-status';
  for (const arrayName of REGISTRY_ELIGIBILITY_ARRAYS[registryName]) {
    for (const entry of projection[arrayName]) {
      if (entry.eligibility === 'proposed-disabled' || entry.eligibility === 'accepted-disabled') {
        entry.eligibility = 'candidate-disabled';
      }
    }
  }
  return projection;
}

function assertAuthoritativeRegistryTransitionContracts(documents) {
  for (const [registryName, expectedDigest] of Object.entries(AUTHORITATIVE_REGISTRY_TRANSITION_SHA3_512)) {
    const projection = registryTransitionProjection(registryName, documents[registryName]);
    const actualDigest = createHash('sha3-512')
      .update(canonicalizeJsonToBytes(projection))
      .digest('hex');
    assert(actualDigest === expectedDigest, `${registryName} transition-invariant registry contract digest mismatch`);
  }
}

function indexUniqueSorted(entries, keyFor, label) {
  assert(Array.isArray(entries), `${label} must be an array`);
  const keys = entries.map(keyFor);
  assert(keys.every((key) => typeof key === 'string' && key.length > 0), `${label} contains an invalid key`);
  assert(new Set(keys).size === keys.length, `${label} contains duplicate keys`);
  assert(sameJson(keys, [...keys].sort(compareText)), `${label} must be sorted by key`);
  return new Map(entries.map((entry, index) => [keys[index], entry]));
}

function validateOwnedEntries(entries, label, allowedEligibility) {
  for (const entry of entries) {
    assert(OWNER_ADR.test(entry.ownerAdr), `${label} ${entry.id || entry.purpose} has invalid ownerAdr`);
    assert(allowedEligibility.has(entry.eligibility), `${label} ${entry.id || entry.purpose} has invalid eligibility for the review phase`);
  }
}

function validateClosedMembers(entry, label) {
  if (entry.requiredMembers == null) return;
  assert(Array.isArray(entry.requiredMembers) && entry.requiredMembers.length > 0, `${label} requiredMembers must be nonempty`);
  assert(new Set(entry.requiredMembers).size === entry.requiredMembers.length, `${label} requiredMembers contain duplicates`);
  assert(sameJson(entry.requiredMembers, [...entry.requiredMembers].sort(compareText)), `${label} requiredMembers must use canonical JCS order`);
}

function assertExactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} has an invalid member set`);
}

function assertExactTypedReferenceDefinition(definition, expectedObjectType, label) {
  assertExactKeys(definition, ['allOf'], label);
  assert(Array.isArray(definition.allOf) && definition.allOf.length === 2, `${label} must contain exactly two allOf branches`);
  assertExactKeys(definition.allOf[0], ['$ref'], `${label}.allOf[0]`);
  assert(definition.allOf[0].$ref === 'common-types.schema.json#/$defs/typedReference', `${label} must compose the canonical TypedReference schema`);
  assertExactKeys(definition.allOf[1], ['properties'], `${label}.allOf[1]`);
  assertExactKeys(definition.allOf[1].properties, ['objectType'], `${label}.allOf[1].properties`);
  assertExactKeys(definition.allOf[1].properties.objectType, ['const'], `${label}.allOf[1].properties.objectType`);
  assert(definition.allOf[1].properties.objectType.const === expectedObjectType, `${label} must constrain objectType to ${expectedObjectType}`);
}

function assertExactNullableReference(property, expectedReference, label) {
  assertExactKeys(property, ['oneOf'], label);
  assert(Array.isArray(property.oneOf) && property.oneOf.length === 2, `${label} must contain exactly null and typed-reference branches`);
  assertExactKeys(property.oneOf[0], ['type'], `${label}.oneOf[0]`);
  assert(property.oneOf[0].type === 'null', `${label}.oneOf[0] must be null`);
  assertExactKeys(property.oneOf[1], ['$ref'], `${label}.oneOf[1]`);
  assert(property.oneOf[1].$ref === expectedReference, `${label}.oneOf[1] must use ${expectedReference}`);
}

function assertExactProfileBranch(branch, expectedProfile, expectedReferenceMode, label) {
  assertExactKeys(branch, ['properties', 'required'], label);
  assert(sameJson(branch.required, ['archiveApprovalPolicyRef', 'governanceRootRef', 'operatingProfileId']), `${label}.required mismatch`);
  assertExactKeys(branch.properties, ['archiveApprovalPolicyRef', 'governanceRootRef', 'operatingProfileId'], `${label}.properties`);
  if (expectedReferenceMode === 'null') {
    for (const field of ['archiveApprovalPolicyRef', 'governanceRootRef']) {
      assertExactKeys(branch.properties[field], ['type'], `${label}.properties.${field}`);
      assert(branch.properties[field].type === 'null', `${label}.properties.${field} must be null`);
    }
    assertExactKeys(branch.properties.operatingProfileId, ['const'], `${label}.properties.operatingProfileId`);
    assert(branch.properties.operatingProfileId.const === expectedProfile, `${label} operating profile mismatch`);
    return;
  }
  assertExactKeys(branch.properties.archiveApprovalPolicyRef, ['$ref'], `${label}.properties.archiveApprovalPolicyRef`);
  assert(branch.properties.archiveApprovalPolicyRef.$ref === '#/$defs/archiveApprovalPolicyRef', `${label} approval-policy reference mismatch`);
  assertExactKeys(branch.properties.governanceRootRef, ['$ref'], `${label}.properties.governanceRootRef`);
  assert(branch.properties.governanceRootRef.$ref === '#/$defs/governanceRootRef', `${label} governance-root reference mismatch`);
  assertExactKeys(branch.properties.operatingProfileId, ['enum'], `${label}.properties.operatingProfileId`);
  assert(sameJson(branch.properties.operatingProfileId.enum, expectedProfile), `${label} governed operating-profile set mismatch`);
}

function assertExactCohortReferenceBranch(branch, expectedReferenceMode, label) {
  assertExactKeys(branch, ['properties'], label);
  assertExactKeys(branch.properties, ['ceremonyResultRef', 'participantSetRef'], `${label}.properties`);
  for (const [field, reference] of [
    ['ceremonyResultRef', '#/$defs/ceremonyResultRef'],
    ['participantSetRef', '#/$defs/participantSetRef'],
  ]) {
    if (expectedReferenceMode === 'null') {
      assertExactKeys(branch.properties[field], ['type'], `${label}.properties.${field}`);
      assert(branch.properties[field].type === 'null', `${label}.properties.${field} must be null`);
    } else {
      assertExactKeys(branch.properties[field], ['$ref'], `${label}.properties.${field}`);
      assert(branch.properties[field].$ref === reference, `${label}.properties.${field} reference mismatch`);
    }
  }
}

function validateAcceptedPreimageField(field, label) {
  assertExactKeys(field, ['encoding', 'id', 'semantic', 'source', 'type'], label);
  assert(Number.isSafeInteger(field.id) && field.id > 0, `${label}.id must be a positive safe integer`);
  assert(VALUE_TYPES.has(field.type), `${label}.type is unknown`);
  assert(typeof field.semantic === 'string' && field.semantic.trim().length >= 8 && field.semantic.length <= 1024, `${label}.semantic must be exact and bounded`);
  const source = field.source;
  switch (field.type) {
    case 'ASCII_ID':
      assert(field.encoding === 'ASCII', `${label}.encoding must be ASCII`);
      if (source?.kind === 'literal-ascii') {
        assertExactKeys(source, ['kind', 'value'], `${label}.source`);
        assert(typeof source.value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(source.value), `${label}.source.value must be an exact ASCII_ID`);
      } else {
        assertExactKeys(source, ['kind', 'member', 'schemaBundlePath'], `${label}.source`);
        assert(source.kind === 'object-member', `${label}.source.kind is invalid`);
        assert(typeof source.member === 'string' && /^[A-Za-z][A-Za-z0-9]{0,127}$/.test(source.member), `${label}.source.member is invalid`);
        assert(/^docs\/schema\/v3\/[A-Za-z0-9._/-]+\.schema\.json$/.test(source.schemaBundlePath) && !source.schemaBundlePath.split('/').includes('..'), `${label}.source.schemaBundlePath is invalid`);
      }
      break;
    case 'CANONICAL_JCS':
      assert(field.encoding === 'RFC8785', `${label}.encoding must be RFC8785`);
      assertExactKeys(source, ['excludedMembers', 'kind', 'schemaBundlePath'], `${label}.source`);
      assert(source.kind === 'closed-schema-object', `${label}.source.kind must be closed-schema-object`);
      assert(/^docs\/schema\/v3\/[A-Za-z0-9._/-]+\.schema\.json$/.test(source.schemaBundlePath) && !source.schemaBundlePath.split('/').includes('..'), `${label}.source.schemaBundlePath is invalid`);
      assert(Array.isArray(source.excludedMembers), `${label}.source.excludedMembers must be an array`);
      assert(new Set(source.excludedMembers).size === source.excludedMembers.length, `${label}.source.excludedMembers contains duplicates`);
      assert(sameJson(source.excludedMembers, [...source.excludedMembers].sort(compareText)), `${label}.source.excludedMembers must be sorted`);
      assert(source.excludedMembers.every((member) => typeof member === 'string' && member.length > 0 && member.length <= 128), `${label}.source.excludedMembers is invalid`);
      break;
    case 'OCTETS':
      assert(field.encoding === 'RAW-OCTETS', `${label}.encoding must be RAW-OCTETS`);
      if (source?.kind === 'literal-hex') {
        assertExactKeys(source, ['hex', 'kind'], `${label}.source`);
        assert(typeof source.hex === 'string' && /^(?:[0-9a-f]{2})+$/.test(source.hex) && source.hex.length <= 8192, `${label}.source.hex must be nonempty lowercase whole octets`);
      } else if (source?.kind === 'object-member-bytes') {
        assertExactKeys(source, ['decoding', 'kind', 'maximumBytes', 'member', 'minimumBytes', 'schemaBundlePath'], `${label}.source`);
        assert(source.decoding === 'lowercase-base16', `${label}.source.decoding is invalid`);
        assert(Number.isSafeInteger(source.minimumBytes) && source.minimumBytes >= 0, `${label}.source.minimumBytes is invalid`);
        assert(Number.isSafeInteger(source.maximumBytes) && source.maximumBytes >= source.minimumBytes && source.maximumBytes <= 1073741824, `${label}.source.maximumBytes is invalid`);
        assert(typeof source.member === 'string' && /^[A-Za-z][A-Za-z0-9]{0,127}$/.test(source.member), `${label}.source.member is invalid`);
        assert(/^docs\/schema\/v3\/[A-Za-z0-9._/-]+\.schema\.json$/.test(source.schemaBundlePath) && !source.schemaBundlePath.split('/').includes('..'), `${label}.source.schemaBundlePath is invalid`);
      } else if (source?.kind === 'preimage-digest') {
        assertExactKeys(source, ['kind', 'outputBytes', 'preimageId'], `${label}.source`);
        assert(source.outputBytes === 64, `${label}.source.outputBytes must bind full SHA3-512 output`);
        assert(typeof source.preimageId === 'string' && source.preimageId.length > 0 && source.preimageId.length <= 128, `${label}.source.preimageId is invalid`);
      } else {
        assertExactKeys(source, ['kind', 'maximumBytes', 'objectType'], `${label}.source`);
        assert(source.kind === 'artifact-bytes', `${label}.source.kind is invalid`);
        assert(Number.isSafeInteger(source.maximumBytes) && source.maximumBytes > 0 && source.maximumBytes <= 1099511627776, `${label}.source.maximumBytes is invalid`);
        assert(typeof source.objectType === 'string' && source.objectType.length > 0 && source.objectType.length <= 128, `${label}.source.objectType is invalid`);
      }
      break;
    case 'UINT64': {
      assert(field.encoding === 'UINT64-BE', `${label}.encoding must be UINT64-BE`);
      assertExactKeys(source, ['kind', 'maximum', 'minimum', 'semanticSource'], `${label}.source`);
      assert(source.kind === 'bounded-unsigned-integer', `${label}.source.kind must be bounded-unsigned-integer`);
      assert(/^(?:0|[1-9][0-9]{0,19})$/.test(source.minimum) && /^(?:0|[1-9][0-9]{0,19})$/.test(source.maximum), `${label}.source bounds must be canonical decimal strings`);
      const minimum = BigInt(source.minimum);
      const maximum = BigInt(source.maximum);
      assert(minimum <= maximum && maximum <= 0xffffffffffffffffn, `${label}.source bounds exceed UINT64`);
      assert(typeof source.semanticSource === 'string' && source.semanticSource.length > 0 && source.semanticSource.length <= 256, `${label}.source.semanticSource is invalid`);
      break;
    }
    default:
      throw new Error(`${label}.type ${field.type} has no accepted-disabled descriptor contract`);
  }
}

function validateRegistryBoundPreimageField(field, label) {
  assertExactKeys(field, ['encoding', 'id', 'semantic', 'source', 'type'], label);
  assert(Number.isSafeInteger(field.id) && field.id >= 1 && field.id <= 64, `${label}.id is invalid`);
  assert(typeof field.semantic === 'string' && field.semantic.length > 0 && field.semantic.length <= 512, `${label}.semantic is invalid`);
  const source = field.source;
  assert(source && typeof source === 'object' && !Array.isArray(source), `${label}.source must be an object`);
  if (field.type === 'ASCII_ID') {
    assert(field.encoding === 'ASCII', `${label}.encoding must be ASCII`);
    if (source.kind === 'literal-ascii') {
      assertExactKeys(source, ['kind', 'value'], `${label}.source`);
      assert(typeof source.value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(source.value), `${label}.source.value must be an exact ASCII_ID`);
    } else {
      assertExactKeys(source, ['kind', 'member'], `${label}.source`);
      assert(source.kind === 'member-ascii', `${label}.source.kind is invalid`);
      assert(typeof source.member === 'string' && /^[A-Za-z][A-Za-z0-9]{0,127}$/.test(source.member), `${label}.source.member is invalid`);
    }
  } else if (field.type === 'CANONICAL_JCS') {
    assert(field.encoding === 'RFC8785', `${label}.encoding must be RFC8785`);
    assertExactKeys(source, ['kind'], `${label}.source`);
    assert(source.kind === 'canonical-source-object', `${label}.source.kind must be canonical-source-object`);
  } else if (field.type === 'OCTETS') {
    assert(field.encoding === 'RAW-OCTETS', `${label}.encoding must be RAW-OCTETS`);
    if (source.kind === 'literal-hex') {
      assertExactKeys(source, ['hex', 'kind'], `${label}.source`);
      assert(typeof source.hex === 'string' && /^(?:[0-9a-f]{2})+$/.test(source.hex) && source.hex.length <= 8192, `${label}.source.hex must be nonempty lowercase whole octets`);
    } else if (source.kind === 'member-hex-octets') {
      assertExactKeys(source, ['kind', 'member'], `${label}.source`);
      assert(typeof source.member === 'string' && /^[A-Za-z][A-Za-z0-9]{0,127}$/.test(source.member), `${label}.source.member is invalid`);
    } else {
      assertExactKeys(source, ['kind', 'maximumBytes', 'minimumBytes'], `${label}.source`);
      assert(source.kind === 'external-artifact-bytes', `${label}.source.kind is invalid`);
      assert(Number.isSafeInteger(source.minimumBytes) && source.minimumBytes >= 0, `${label}.source.minimumBytes is invalid`);
      assert(Number.isSafeInteger(source.maximumBytes)
        && source.maximumBytes >= source.minimumBytes
        && source.maximumBytes <= MAX_STREAMED_PREIMAGE_BYTES, `${label}.source.maximumBytes is invalid`);
    }
  } else if (field.type === 'UINT64') {
    assert(field.encoding === 'UINT64-BE', `${label}.encoding must be UINT64-BE`);
    assertExactKeys(source, ['kind', 'member'], `${label}.source`);
    assert(source.kind === 'member-uint64', `${label}.source.kind must be member-uint64`);
    assert(typeof source.member === 'string' && /^[A-Za-z][A-Za-z0-9]{0,127}$/.test(source.member), `${label}.source.member is invalid`);
  } else {
    throw new Error(`${label}.type ${field.type} has no source-registry-bound descriptor contract`);
  }
}

export function verifyAcceptedV3PreimageVectorRecord(entry) {
  const label = `preimage ${entry.id}.conformanceVector`;
  assertExactKeys(entry.conformanceVector, [
    'bundlePath', 'bundleSha3_512', 'expectedDigestValue', 'vectorProfile',
  ], label);
  assert(entry.conformanceVector.vectorProfile === 'QV-PREIMAGE-KAT-v1', `${label}.vectorProfile mismatch`);
  assert(PREIMAGE_VECTOR_PATH.test(entry.conformanceVector.bundlePath)
    && !entry.conformanceVector.bundlePath.split('/').includes('..'), `${label}.bundlePath is invalid`);
  assert(SHA3_512_HEX.test(entry.conformanceVector.bundleSha3_512), `${label}.bundleSha3_512 is invalid`);
  assert(SHA3_512_HEX.test(entry.conformanceVector.expectedDigestValue), `${label}.expectedDigestValue is invalid`);
}

export function verifyDefinedV3PreimageGrammar(entry) {
  assert(Array.isArray(entry.fields) && entry.fields.length > 0, `preimage ${entry.id} must freeze a nonempty field grammar before M1`);
  const registryBound = entry.sourceContract != null;
  if (registryBound) {
    assertExactKeys(entry.sourceContract, ['bundlePath', 'entrySha3_512', 'format', 'preimageId'], `preimage ${entry.id}.sourceContract`);
    assert(entry.sourceContract.bundlePath === PREIMAGE_SOURCE_REGISTRY_PATH, `preimage ${entry.id}.sourceContract.bundlePath mismatch`);
    assert(SHA3_512_HEX.test(entry.sourceContract.entrySha3_512), `preimage ${entry.id}.sourceContract.entrySha3_512 is invalid`);
    assert(entry.sourceContract.format === PREIMAGE_SOURCE_REGISTRY_FORMAT, `preimage ${entry.id}.sourceContract.format mismatch`);
    assert(entry.sourceContract.preimageId === entry.id, `preimage ${entry.id}.sourceContract.preimageId mismatch`);
  }
  entry.fields.forEach((field, index) => {
    if (registryBound) validateRegistryBoundPreimageField(field, `preimage ${entry.id}.fields[${index}]`);
    else validateAcceptedPreimageField(field, `preimage ${entry.id}.fields[${index}]`);
    assert(field.id === index + 1, `preimage ${entry.id} field IDs must be contiguous from one`);
    if (field.source?.kind === 'preimage-digest') {
      assert(entry.dependsOn.includes(field.source.preimageId), `preimage ${entry.id} field ${field.id} cites an undeclared preimage dependency`);
    }
  });
  return true;
}

export function verifyAcceptedV3PreimageGrammar(entry) {
  assert(entry?.eligibility === 'accepted-disabled', `preimage ${entry?.id || '<unknown>'} must be accepted-disabled`);
  return verifyDefinedV3PreimageGrammar(entry);
}

export function verifyAcceptedV3PreimageEntry(entry) {
  verifyAcceptedV3PreimageGrammar(entry);
  verifyAcceptedV3PreimageVectorRecord(entry);
  return true;
}

function findCycle(entries) {
  const byId = new Map(entries.map((entry) => [entry.id, entry]));
  const states = new Map();
  const stack = [];

  function visit(id) {
    states.set(id, 'visiting');
    stack.push(id);
    for (const dependency of byId.get(id).dependsOn) {
      if (states.get(dependency) === 'visiting') {
        const start = stack.indexOf(dependency);
        return [...stack.slice(start), dependency];
      }
      if (states.get(dependency) !== 'visited') {
        const cycle = visit(dependency);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    states.set(id, 'visited');
    return null;
  }

  for (const id of [...byId.keys()].sort(compareText)) {
    if (!states.has(id)) {
      const cycle = visit(id);
      if (cycle) return cycle;
    }
  }
  return null;
}

export function verifyV3RegistryDocuments(
  { algorithms, objectTypes, preimages, errorCodes, signaturePurposes, schemas },
  { validationMode = 'groundwork' } = {},
) {
  const allowedEligibility = ENTRY_ELIGIBILITY_BY_MODE[validationMode];
  assert(allowedEligibility, `unknown registry validation mode ${validationMode}`);
  assert(algorithms.format === 'quantum-vault-v3-algorithm-registry/v1', 'algorithm registry format mismatch');
  assert(objectTypes.format === 'quantum-vault-v3-object-type-registry/v1', 'object-type registry format mismatch');
  assert(preimages.format === 'quantum-vault-v3-preimage-registry/v1', 'preimage registry format mismatch');
  assert(errorCodes.format === 'quantum-vault-v3-error-code-registry/v1', 'error-code registry format mismatch');
  assert(signaturePurposes.format === 'quantum-vault-v3-signature-purpose-registry/v1', 'signature-purpose registry format mismatch');
  const allowedDocumentStatuses = validationMode === 'groundwork'
    ? ['proposed']
    : validationMode === 'progress'
      ? ['accepted-disabled', 'proposed']
      : ['accepted-disabled'];
  for (const document of [algorithms, objectTypes, preimages, errorCodes, signaturePurposes]) {
    assert(allowedDocumentStatuses.includes(document.status), `${document.format} status is invalid for ${validationMode}`);
  }

  const algorithmIndex = indexUniqueSorted(algorithms.algorithms, (entry) => entry.id, 'algorithms');
  const profileIndex = indexUniqueSorted(algorithms.profiles, (entry) => entry.id, 'profiles');
  validateOwnedEntries(algorithms.algorithms, 'algorithm', allowedEligibility);
  validateOwnedEntries(algorithms.profiles, 'profile', allowedEligibility);
  for (const profile of algorithms.profiles) validateClosedMembers(profile, `profile ${profile.id}`);
  assert(algorithmIndex.get('QV-DIGEST-SHA3-512-v1')?.outputBytes === 64, 'core digest must be the exact 64-byte SHA3-512 profile');
  const sealedCarrierSuite = algorithmIndex.get('QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1');
  assert(sealedCarrierSuite?.kind === 'sealed-carrier-suite'
    && sealedCarrierSuite.ownerAdr === '004'
    && sealedCarrierSuite.suiteCode === 1
    && sealedCarrierSuite.carrierProfileId === 'QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1'
    && sealedCarrierSuite.sealingContextProfileId === 'QV-SEALED-CAPSULE-CONTEXT-v1'
    && sealedCarrierSuite.sealingContextCode === 1
    && sealedCarrierSuite.semanticRegistry === 'docs/schema/v3/m2/sealed-carrier-registry.json',
  'sealed-carrier suite registration mismatch');

  const mlKemSlot = profileIndex.get('ml-kem-recipient');
  assert(mlKemSlot, 'ml-kem-recipient slot profile is missing');
  assert(mlKemSlot.requiredMembers.includes('recipientKeyRef'), 'ML-KEM slot must bind recipientKeyRef');
  assert(mlKemSlot.requiredMembers.includes('recipientAcceptanceKeyRef'), 'ML-KEM slot must bind recipientAcceptanceKeyRef');
  assert(mlKemSlot.forbiddenMembers.includes('recoveryRouteRef'), 'ML-KEM slot must reject recoveryRouteRef');
  const thresholdSlot = profileIndex.get('threshold-recovery');
  assert(thresholdSlot?.requiredMembers.includes('recoveryRouteRef'), 'threshold slot must bind recoveryRouteRef');
  assert(thresholdSlot.forbiddenMembers.includes('recipientAcceptanceKeyRef'), 'threshold slot must reject recipientAcceptanceKeyRef');
  assert(profileIndex.get('QV-CONTIGUOUS-CAPSULE-INDEX-v1')?.ownerAdr === '006', 'index profile must have ADR 006 as its single owner');
  const merkleProfile = profileIndex.get('QV-STATIC-BINARY-MERKLE-SHA3-512-v1');
  assert(merkleProfile?.ownerAdr === '002', 'Merkle tree profile must have ADR 002 as its single owner');
  assert(merkleProfile?.digestAlgorithmId === 'QV-DIGEST-SHA3-512-v1', 'Merkle tree profile digest mismatch');
  assert(merkleProfile?.leafCountMinimum === 1 && merkleProfile?.leafCountMaximum === 255, 'Merkle tree leaf-count bounds mismatch');
  assert(merkleProfile?.maximumProofSiblings === 8 && merkleProfile?.singletonProofSiblingCount === 0, 'Merkle proof bounds mismatch');
  assert(merkleProfile?.emptyTreeAllowed === false && merkleProfile?.duplicateLastLeafAllowed === false, 'Merkle tree must reject empty and duplicate-last shapes');

  const objectTypeIndex = indexUniqueSorted(objectTypes.objectTypes, (entry) => entry.id, 'objectTypes');
  validateOwnedEntries(objectTypes.objectTypes, 'object type', allowedEligibility);
  for (const objectType of objectTypes.objectTypes) validateClosedMembers(objectType, `object type ${objectType.id}`);
  assert(objectTypes.objectBagPolicy?.isObjectType === false, 'ObjectBag must not be an object type');
  assert(objectTypes.objectBagPolicy?.identityPurpose === null, 'ObjectBag must have no identity purpose');
  assert(objectTypes.objectBagPolicy?.claimEligible === false, 'ObjectBag must be claim-ineligible');
  assert(objectTypes.objectBagPolicy?.ownerAdr === '006', 'ObjectBag policy must have ADR 006 as its single owner');
  assert(objectTypeIndex.get('archive-state')?.requiredMembers.length === 17, 'ArchiveState must have exactly 17 members');
  assert(objectTypeIndex.get('custody-cohort')?.requiredMembers.length === 20, 'CustodyCohort must have exactly 20 members');
  assert(objectTypeIndex.get('custody-cohort')?.fixedIndexProfileId === 'QV-CONTIGUOUS-CAPSULE-INDEX-v1', 'CustodyCohort must bind the fixed index profile');

  assert(schemas && typeof schemas === 'object', 'candidate control schemas are required');
  const stateSchema = schemas.archiveState;
  const cohortSchema = schemas.custodyCohort;
  const commonSchema = schemas.commonTypes;
  const typedReference = commonSchema?.$defs?.typedReference;
  assertExactKeys(typedReference, ['additionalProperties', 'properties', 'required', 'type'], 'TypedReference schema');
  assert(typedReference.type === 'object' && typedReference.additionalProperties === false, 'TypedReference schema must be a closed object');
  assert(sameJson(typedReference.required, ['digestAlgorithm', 'digestValue', 'objectType']), 'TypedReference must contain exactly three required members');
  assertExactKeys(typedReference.properties, ['digestAlgorithm', 'digestValue', 'objectType'], 'TypedReference properties');
  assertExactKeys(typedReference.properties.digestAlgorithm, ['const'], 'TypedReference.digestAlgorithm');
  assert(typedReference.properties.digestAlgorithm.const === 'QV-DIGEST-SHA3-512-v1', 'TypedReference must bind SHA3-512');
  assertExactKeys(typedReference.properties.digestValue, ['$ref'], 'TypedReference.digestValue');
  assert(typedReference.properties.digestValue.$ref === '#/$defs/hex64', 'TypedReference digestValue must use the 64-byte digest type');
  assertExactKeys(typedReference.properties.objectType, ['$ref'], 'TypedReference.objectType');
  assert(typedReference.properties.objectType.$ref === '#/$defs/asciiId', 'TypedReference objectType must use the canonical ASCII identifier type');
  for (const [schema, objectTypeId, label] of [
    [stateSchema, 'archive-state', 'ArchiveState'],
    [cohortSchema, 'custody-cohort', 'CustodyCohort'],
  ]) {
    const registryType = objectTypeIndex.get(objectTypeId);
    assert(schema?.additionalProperties === false, `${label} schema must be closed`);
    assert(sameJson(schema?.required, registryType.requiredMembers), `${label} schema required members differ from the registry`);
    assert(sameJson(Object.keys(schema?.properties || {}).sort(compareText), registryType.requiredMembers), `${label} schema properties differ from the registry`);
  }
  assert(stateSchema.properties.schema.const === 'quantum-vault-archive-state/v3', 'ArchiveState schema identifier mismatch');
  assert(stateSchema.properties.formatGeneration.const === 3 && stateSchema.properties.version.const === 3, 'ArchiveState generation/version must both be 3');
  assert(sameJson(stateSchema.properties.operatingProfileId.enum, [
    'QV-OPERATING-AUDITED-ARCHIVE-v1',
    'QV-OPERATING-LONG-TERM-ARCHIVE-v1',
    'QV-OPERATING-PERSONAL-BACKUP-v1',
  ]), 'ArchiveState must keep one syntactic base for the three operating profiles');
  for (const [definition, objectType] of [
    ['archiveApprovalPolicyRef', 'archive-approval-policy'],
    ['envelopeRef', 'envelope'],
    ['governanceRootRef', 'governance-root'],
    ['payloadRef', 'immutable-payload'],
    ['publicDescriptionRef', 'public-description'],
    ['representationManifestRef', 'representation-manifest'],
  ]) {
    assertExactTypedReferenceDefinition(stateSchema.$defs?.[definition], objectType, `ArchiveState.$defs.${definition}`);
  }
  assertExactNullableReference(stateSchema.properties.archiveApprovalPolicyRef, '#/$defs/archiveApprovalPolicyRef', 'ArchiveState.archiveApprovalPolicyRef');
  assertExactNullableReference(stateSchema.properties.governanceRootRef, '#/$defs/governanceRootRef', 'ArchiveState.governanceRootRef');
  assertExactNullableReference(stateSchema.properties.publicDescriptionRef, '#/$defs/publicDescriptionRef', 'ArchiveState.publicDescriptionRef');
  for (const [field, reference] of [
    ['envelopeRef', '#/$defs/envelopeRef'],
    ['payloadRef', '#/$defs/payloadRef'],
    ['representationManifestRef', '#/$defs/representationManifestRef'],
  ]) {
    assertExactKeys(stateSchema.properties[field], ['$ref'], `ArchiveState.${field}`);
    assert(stateSchema.properties[field].$ref === reference, `ArchiveState.${field} binding mismatch`);
  }
  assertExactKeys(stateSchema.allOf?.[0], ['oneOf'], 'ArchiveState.allOf[0]');
  assert(Array.isArray(stateSchema.allOf) && stateSchema.allOf.length === 1 && stateSchema.allOf[0].oneOf.length === 2, 'ArchiveState must enforce exactly two personal-null versus governed-reference profile branches');
  assertExactProfileBranch(
    stateSchema.allOf[0].oneOf[0],
    'QV-OPERATING-PERSONAL-BACKUP-v1',
    'null',
    'ArchiveState personal profile branch',
  );
  assertExactProfileBranch(
    stateSchema.allOf[0].oneOf[1],
    ['QV-OPERATING-AUDITED-ARCHIVE-v1', 'QV-OPERATING-LONG-TERM-ARCHIVE-v1'],
    'typed',
    'ArchiveState governed profile branch',
  );
  assert(cohortSchema.properties.schema.const === 'quantum-vault-custody-cohort/v3', 'CustodyCohort schema identifier mismatch');
  assert(cohortSchema.properties.indexProfileId.const === 'QV-CONTIGUOUS-CAPSULE-INDEX-v1', 'CustodyCohort schema must freeze the index profile');
  for (const [definition, objectType] of [
    ['ceremonyResultRef', 'custody-ceremony-result'],
    ['participantSetRef', 'participant-set'],
    ['recoveryRouteRef', 'recovery-route'],
    ['stateRef', 'archive-state'],
  ]) {
    assertExactTypedReferenceDefinition(cohortSchema.$defs?.[definition], objectType, `CustodyCohort.$defs.${definition}`);
  }
  assertExactNullableReference(cohortSchema.properties.ceremonyResultRef, '#/$defs/ceremonyResultRef', 'CustodyCohort.ceremonyResultRef');
  assertExactNullableReference(cohortSchema.properties.participantSetRef, '#/$defs/participantSetRef', 'CustodyCohort.participantSetRef');
  for (const [field, reference] of [
    ['recoveryRouteRef', '#/$defs/recoveryRouteRef'],
    ['stateRef', '#/$defs/stateRef'],
  ]) {
    assertExactKeys(cohortSchema.properties[field], ['$ref'], `CustodyCohort.${field}`);
    assert(cohortSchema.properties[field].$ref === reference, `CustodyCohort ${field} binding mismatch`);
  }
  assertExactKeys(cohortSchema.allOf?.[0], ['oneOf'], 'CustodyCohort.allOf[0]');
  assert(Array.isArray(cohortSchema.allOf) && cohortSchema.allOf.length === 1 && cohortSchema.allOf[0].oneOf.length === 2, 'CustodyCohort must enforce exactly two null-versus-typed ceremony branches');
  assertExactCohortReferenceBranch(cohortSchema.allOf[0].oneOf[0], 'null', 'CustodyCohort null ceremony branch');
  assertExactCohortReferenceBranch(cohortSchema.allOf[0].oneOf[1], 'typed', 'CustodyCohort typed ceremony branch');
  for (const [schemaName, expectedDigest] of Object.entries(AUTHORITATIVE_CONTROL_SCHEMA_SHA3_512)) {
    const actualDigest = createHash('sha3-512')
      .update(canonicalizeJsonToBytes(schemas[schemaName]))
      .digest('hex');
    assert(actualDigest === expectedDigest, `${schemaName} authoritative schema contract digest mismatch`);
  }

  const preimageIndex = indexUniqueSorted(preimages.entries, (entry) => entry.id, 'preimages');
  validateOwnedEntries(preimages.entries, 'preimage', allowedEligibility);
  assert(preimages.digestAlgorithm === 'QV-DIGEST-SHA3-512-v1', 'preimages must use the core SHA3-512 digest identifier');
  assert(preimages.preimageProfile === 'qv-hash-frame-v1', 'preimages must name the candidate hash-frame profile');
  assert(algorithmIndex.has(preimages.digestAlgorithm), 'preimage digest algorithm is not registered');
  const purposeToPreimageObjectType = new Map();
  for (const entry of preimages.entries) {
    assert(objectTypeIndex.has(entry.objectType), `preimage ${entry.id} references unknown object type ${entry.objectType}`);
    assert(!purposeToPreimageObjectType.has(entry.purpose), `duplicate preimage purpose ${entry.purpose}`);
    purposeToPreimageObjectType.set(entry.purpose, entry.objectType);
    assert(Array.isArray(entry.dependsOn), `preimage ${entry.id} dependsOn must be an array`);
    assert(new Set(entry.dependsOn).size === entry.dependsOn.length, `preimage ${entry.id} has duplicate dependencies`);
    assert(sameJson(entry.dependsOn, [...entry.dependsOn].sort(compareText)), `preimage ${entry.id} dependencies must be sorted`);
    for (const dependency of entry.dependsOn) {
      assert(preimageIndex.has(dependency), `preimage ${entry.id} depends on missing ${dependency}`);
      assert(dependency !== entry.id, `preimage ${entry.id} depends on itself`);
    }
    if (entry.fields !== null) {
      assert(Array.isArray(entry.fields) && entry.fields.length > 0, `preimage ${entry.id} fields must be null or nonempty`);
      let previous = 0;
      for (const field of entry.fields) {
        assert(Number.isInteger(field.id) && field.id > previous, `preimage ${entry.id} field IDs must be positive and increasing`);
        assert(VALUE_TYPES.has(field.type), `preimage ${entry.id} has unknown field type ${field.type}`);
        previous = field.id;
      }
    }
    const hasGroundworkContract = entry.sourceContract != null || entry.conformanceVector != null
      || entry.fields?.some((field) => field.encoding != null || field.source != null);
    if (hasGroundworkContract) {
      verifyDefinedV3PreimageGrammar(entry);
      verifyAcceptedV3PreimageVectorRecord(entry);
    }
    if (validationMode === 'accepted-disabled' && entry.eligibility === 'accepted-disabled') {
      verifyAcceptedV3PreimageEntry(entry);
    }
  }
  const cycle = findCycle(preimages.entries);
  assert(!cycle, `preimage dependency cycle: ${cycle?.join(' -> ')}`);

  for (const objectType of objectTypes.objectTypes) {
    if (objectType.identityPurpose == null) continue;
    const preimageObjectType = purposeToPreimageObjectType.get(objectType.identityPurpose);
    if (objectType.identityFamily != null) {
      const family = objectTypeIndex.get(objectType.identityFamily);
      assert(family, `object type ${objectType.id} has unknown identity family ${objectType.identityFamily}`);
      assert(family.identityPurpose === objectType.identityPurpose, `object type ${objectType.id} identity family purpose mismatch`);
      assert(preimageObjectType === objectType.identityFamily, `object type ${objectType.id} identity purpose is not owned by its family`);
    } else {
      assert(preimageObjectType === objectType.id, `object type ${objectType.id} identity purpose is missing or mapped to another type`);
    }
  }
  for (const id of [
    'audit-scope', 'implementation-manifest', 'offline-input-archive', 'provenance',
    'release-evidence-snapshot', 'release-preservation-inventory', 'reproduction', 'sbom-envelope',
    'test-evidence', 'vulnerability-snapshot',
  ]) {
    const objectType = objectTypeIndex.get(id);
    assert(objectType?.ownerAdr === '015', `release-evidence object type ${id} must be owned by ADR 015`);
    assert(objectType?.identityFamily === 'package-object', `release-evidence object type ${id} must use the package-object identity family`);
    assert(objectType?.identityPurpose === 'package-object-id/v1', `release-evidence object type ${id} must bind package-object-id/v1`);
  }
  for (const id of ['stateId', 'cohortId', 'participantSetId', 'ceremonyResultId', 'recoveryRouteId']) {
    const fields = preimageIndex.get(id)?.fields;
    assert(Array.isArray(fields) && fields.length === 1 && fields[0]?.id === 1 && fields[0]?.type === 'CANONICAL_JCS', `${id} must have one CANONICAL_JCS field`);
  }
  const packageSnapshot = preimageIndex.get('packageSnapshotId');
  assert(sameJson(packageSnapshot?.canonicalManifestMembers, [
    'criticalRoots', 'inventory', 'predecessorSnapshotRef', 'schema', 'snapshotProfileId', 'snapshotStage', 'version',
  ]), 'package snapshot identity must cover the complete canonical base manifest');
  assert(packageSnapshot?.forbiddenIdentity === 'inventory-only', 'inventory-only package identity must be forbidden');
  assert(packageSnapshot?.excludesOwnReference === true, 'package snapshot must exclude its own reference');
  assert(preimageIndex.get('merkleLeafHash')?.fields?.length === 2, 'Merkle leaf frame must have two exact fields');
  assert(preimageIndex.get('merkleNodeHash')?.fields?.length === 3, 'Merkle node frame must have three exact fields');
  assert(preimageIndex.get('merkleRoot')?.fields?.length === 4, 'Merkle root frame must have four exact fields');
  assert(preimageIndex.get('packageObjectId')?.fields?.length === 2, 'package object identity must bind type and canonical bytes');
  assert(preimageIndex.get('buildArtifactId')?.fields?.length === 2, 'build artifact identity must bind profile and exact bytes');
  assert(MAX_PAYLOAD_FRAME_BYTES === 17_181_311_000, 'maximum payload frame arithmetic changed');
  for (const id of ['fragmentCommitment', 'payloadId']) {
    const externalFields = preimageIndex.get(id)?.fields?.filter((field) => field.source?.kind === 'external-artifact-bytes');
    assert(externalFields?.length === 1, `${id} must bind exactly one external byte sequence`);
  }
  const payloadBytes = preimageIndex.get('payloadId').fields.find(
    (field) => field.source?.kind === 'external-artifact-bytes',
  ).source;
  assert(payloadBytes.maximumBytes === MAX_PAYLOAD_FRAME_BYTES,
    'payloadId must use the exact maximum payload-frame length');
  const fragmentBytes = preimageIndex.get('fragmentCommitment').fields.find(
    (field) => field.source?.kind === 'external-artifact-bytes',
  ).source;
  assert(fragmentBytes.minimumBytes === 4132
    && fragmentBytes.maximumBytes === MAX_FRAGMENT_FRAME_BYTES,
  'fragmentCommitment must use the exact proposed-disabled QVFR frame bounds');

  const errorCodeIndex = indexUniqueSorted(errorCodes.errorCodes, (entry) => entry.id, 'errorCodes');
  for (const entry of errorCodes.errorCodes) {
    assert(OWNER_ADR.test(entry.ownerAdr), `error code ${entry.id} has invalid ownerAdr`);
    assert(entry.plaintextRelease === false, `error code ${entry.id} must prohibit plaintext release`);
  }
  for (const id of [
    'cancelled',
    'conflicting-dek',
    'context-mismatch',
    'fixity-failed',
    'format-invalid',
    'insufficient-fragment-coverage',
    'insufficient-share-coverage',
    'locked',
    'locked-or-corrupt',
    'payload-authentication-failed',
    'policy-ineligible',
    'provider-failure',
    'resource-limit',
    'slot-authentication-failed',
    'slot-not-opened',
    'staging-failed',
    'unanchored',
    'unsupported-suite',
  ]) {
    assert(errorCodeIndex.has(id), `minimum normalized error code ${id} is missing`);
  }

  assert(signaturePurposes.ownerAdr === '010', 'signature purpose registry must have ADR 010 as its single owner');
  const purposeIndex = indexUniqueSorted(
    signaturePurposes.purposes,
    (entry) => `${entry.purpose}\u0000${entry.contextMode}`,
    'signature purposes',
  );
  for (const entry of signaturePurposes.purposes) {
    assert(allowedEligibility.has(entry.eligibility), `signature purpose ${entry.purpose}/${entry.contextMode} has invalid eligibility for the review phase`);
    assert(objectTypeIndex.has(entry.targetObjectType), `signature purpose ${entry.purpose}/${entry.contextMode} has unknown target type`);
    for (const field of ['actionContextRef', 'policyRef', 'governanceRootRef']) {
      const value = entry[field];
      assert(value === null || value === 'same-target' || objectTypeIndex.has(value), `signature purpose ${entry.purpose}/${entry.contextMode} has unknown ${field}`);
    }
    assert(Array.isArray(entry.enablementAdrs) && entry.enablementAdrs.every((id) => OWNER_ADR.test(id)), `signature purpose ${entry.purpose}/${entry.contextMode} has invalid enablement ADRs`);
  }
  assert(purposeIndex.size === 18, 'signature purpose registry must contain all 18 ADR 010 context rows');

  assertAuthoritativeRegistryTransitionContracts({
    algorithms,
    errorCodes,
    objectTypes,
    preimages,
    signaturePurposes,
  });

  return {
    algorithms: algorithmIndex.size,
    profiles: profileIndex.size,
    objectTypes: objectTypeIndex.size,
    preimages: preimageIndex.size,
    preimageEdges: preimages.entries.reduce((count, entry) => count + entry.dependsOn.length, 0),
    errorCodes: errorCodeIndex.size,
    signatureRows: purposeIndex.size,
  };
}

export async function runV3RegistryCheck({ registryDir, rootDir, phase } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(resolvedRoot, 'docs/schema/v3/registry');
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRoot, phase });
  const validationMode = validationModeForV3Phase(resolvedPhase);
  const readJson = async (name) => readJsonStrict(resolve(resolvedRegistryDir, name));
  return verifyV3RegistryDocuments({
    algorithms: await readJson('algorithms.json'),
    objectTypes: await readJson('object-types.json'),
    preimages: await readJson('preimages.json'),
    errorCodes: await readJson('error-codes.json'),
    signaturePurposes: await readJson('signature-purposes.json'),
    schemas: {
      archiveState: await readJson('../archive-state.schema.json'),
      custodyCohort: await readJson('../custody-cohort.schema.json'),
      commonTypes: await readJson('../common-types.schema.json'),
    },
  }, { validationMode });
}

async function main() {
  const report = await runV3RegistryCheck();
  console.log(`V3 registries: VALID PHASE STATE (${report.algorithms} algorithms, ${report.profiles} profiles, ${report.objectTypes} object types, ${report.preimages} preimages/${report.preimageEdges} edges, ${report.errorCodes} errors, ${report.signatureRows} signature rows)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 registries: FAIL: ${error.message}`);
    process.exit(1);
  });
}
