import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ArchiveObjectError,
} from '../../src/core/crypto/archive-objects/common.js';
import {
  ARCHIVE_STATE_MAXIMUM_BYTES,
  permitsArchiveTransition,
  readArchiveState,
} from '../../src/core/crypto/archive-objects/archive-state.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/stateId.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/stateId.kat.json';
const textEncoder = new TextEncoder();

let kat;
let provider;
let source;

before(async () => {
  [source, kat] = await Promise.all([
    readFile(SOURCE_PATH, 'utf8').then(JSON.parse),
    readFile(KAT_PATH, 'utf8').then(JSON.parse),
  ]);
  const resolved = await buildBrowserPlan({
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  provider = createBrowserBundledDigestProvider({ resolved });
});

function read(value = source.source) {
  return readArchiveState({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function cloneState() {
  return structuredClone(source.source);
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('111111')
    && !error.message.includes('secret');
}

function typedReference(objectType, digit) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: digit.repeat(128),
    objectType,
  };
}

test('ArchiveState reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'archive-state',
  });
  assert.equal(result.value, result.value);
  assert.equal(Object.isFrozen(result.value), true);
  assert.equal(Object.isFrozen(result.value.envelopeRef), true);
  assert.deepEqual({
    conformingBytesEnabled: result.conformingBytesEnabled,
    operationallyEnabled: result.operationallyEnabled,
    productionEligible: result.productionEligible,
    releaseEligible: result.releaseEligible,
    status: result.status,
  }, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('ArchiveState reader does not expose mutable identity or canonical byte storage', () => {
  const result = read();
  const canonical = result.canonicalBytes;
  const digest = result.identityDigestBytes;
  const frame = result.identityFrameBytes;
  canonical.fill(0);
  digest.fill(0);
  frame.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});

test('ArchiveState reader enforces exact closed fields and canonical JSON', () => {
  const missing = cloneState();
  delete missing.archiveId;
  assert.throws(
    () => read(missing),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const extra = cloneState();
  extra.alias = 'not-registered';
  assert.throws(
    () => read(extra),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  const nestedExtra = cloneState();
  nestedExtra.envelopeRef.alias = 'not-registered';
  assert.throws(
    () => read(nestedExtra),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const canonicalText = new TextDecoder().decode(canonicalizeJsonToBytes(source.source));
  const noncanonical = textEncoder.encode(`{ "archiveApprovalPolicyRef":null,${canonicalText.slice(1).replace('"archiveApprovalPolicyRef":null,', '')}`);
  assert.throws(
    () => readArchiveState({ bytes: noncanonical, digestProvider: provider }),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const duplicate = textEncoder.encode(`{"archiveId":"${source.source.archiveId}",${canonicalText.slice(1)}`);
  assert.throws(
    () => readArchiveState({ bytes: duplicate, digestProvider: provider }),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});

test('ArchiveState reader applies the accepted object resource bounds before hashing', () => {
  assert.throws(
    () => readArchiveState({
      bytes: new Uint8Array(ARCHIVE_STATE_MAXIMUM_BYTES + 1),
      digestProvider: provider,
    }),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  const withArray = cloneState();
  withArray.publicDescriptionRef = [typedReference('public-description', 'a')];
  assert.throws(
    () => read(withArray),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('ArchiveState reader rejects aliases, unregistered profiles, and malformed references', () => {
  for (const [field, value, code] of [
    ['schema', 'quantum-vault-archive-state/v3-candidate', ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['version', 4, ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['formatGeneration', 4, ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['archiveId', 'AA'.repeat(32), ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['archiveStateProfileId', 'QV-ARCHIVE-STATE-v2', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['canonicalizationProfileId', 'JSON.stringify', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['cryptoSuiteId', 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-2', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE],
    ['disclosurePolicyId', 'implicit-export', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['minimumDisclosureProfileId', 'sealed', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['representationProfileId', 'private', ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
  ]) {
    const candidate = cloneState();
    candidate[field] = value;
    assert.throws(() => read(candidate), assertArchiveObjectError(code), field);
  }

  const malformed = cloneState();
  malformed.payloadRef.digestValue = 'A'.repeat(128);
  assert.throws(
    () => read(malformed),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const substituted = cloneState();
  substituted.envelopeRef.objectType = 'immutable-payload';
  assert.throws(
    () => read(substituted),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('ArchiveState reader enforces the personal/governed null and reference union', () => {
  const personalWithPolicy = cloneState();
  personalWithPolicy.archiveApprovalPolicyRef = typedReference('archive-approval-policy', '5');
  assert.throws(
    () => read(personalWithPolicy),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const governedHalfNull = cloneState();
  governedHalfNull.operatingProfileId = 'QV-OPERATING-AUDITED-ARCHIVE-v1';
  governedHalfNull.archiveApprovalPolicyRef = typedReference('archive-approval-policy', '5');
  assert.throws(
    () => read(governedHalfNull),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const governed = cloneState();
  governed.operatingProfileId = 'QV-OPERATING-LONG-TERM-ARCHIVE-v1';
  governed.archiveApprovalPolicyRef = typedReference('archive-approval-policy', '5');
  governed.governanceRootRef = typedReference('governance-root', '6');
  const result = read(governed);
  assert.equal(result.status, 'exploratory-disabled');
  assert.equal(result.operationallyEnabled, false);
});

test('explicit successor binds the exact sealed floor, cohort and independent state pin', async () => {
  const { createCandidateFloorArchiveState, readCandidateFloorArchiveState, checkCandidateFloorReseal }
    = await import('../../src/core/crypto/archive-objects/archive-state.js');
  const { createSchemaRegistry } = await import('../../scripts/lib/json-schema-lite.mjs');
  const vectorRoot = 'tests/experiments/suite-registry/';
  const v = JSON.parse(await readFile(vectorRoot + 'archive-state-floor.kat.json'));
  const doc = await readFile(vectorRoot + 'archive-state-floor.schema.json');
  const old = await readFile(vectorRoot + 'rc2-archive-state.schema.json');
  assert.equal(nodeCrypto.hash('sha256', doc), v.candidateSchemaSha256);
  assert.equal(nodeCrypto.hash('sha256', old), v.oldSchemaSha256);
  const schemas = [JSON.parse(doc), JSON.parse(await readFile('docs/schema/v3/common-types.schema.json'))];
  const registry = createSchemaRegistry(schemas.map(schema => ({ uri: schema.$id, schema })));
  const historicalBytes = canonicalizeJsonToBytes(v.source);
  const digestProvider = provider;
  const suiteIds = [v.floorId, v.floorId];
  const historical = readArchiveState({ bytes: historicalBytes, digestProvider });
  assert.equal(historical.reference.digestValue, v.historicalStateDigest);
  const state = createCandidateFloorArchiveState({ historicalBytes, digestProvider, suiteIds });
  const candidate = bytes => readCandidateFloorArchiveState({ bytes, digestProvider });
  const reseal = (ids, ref) => checkCandidateFloorReseal({ bytes: state.canonicalBytes, digestProvider, expectedStateRef: ref, suiteIds: ids });
  assert.equal(state.reference.digestValue, v.successorStateDigest);
  assert.equal(candidate(state.canonicalBytes).reference.digestValue, v.successorStateDigest);
  registry.validate(schemas[0].$id, state.value);
  assert.deepEqual(reseal(suiteIds, state.reference).canonicalBytes, state.canonicalBytes);
  assert.throws(() => candidate(historicalBytes));
  assert.throws(() => readArchiveState({ bytes: state.canonicalBytes, digestProvider }));
  for (const malformed of [v.source, { ...state.value, sealedCarrierSuiteFloorId: 'UNKNOWN' }, { ...state.value, cryptoSuiteId: 'UNKNOWN' }]) {
    assert.throws(() => registry.validate(schemas[0].$id, malformed));
    assert.throws(() => candidate(canonicalizeJsonToBytes(malformed)));
  }
  for (const ids of [[], [1], ['UNKNOWN'], [v.floorId, 'UNKNOWN']]) assert.throws(() => reseal(ids, state.reference));
  assert.throws(() => reseal(suiteIds, historical.reference));
});

test('maintenance allows only the two directed profile edges', () => {
  const ordinary = 'QV-ARCHIVE-STATE-v1', personal = 'QV-PERSONAL-TRANSPARENT-THRESHOLD-v1';
  const allowed = [];
  for (const op of ['rotate', 'reshare', 'migrate', 'ROTATE']) {
    for (const from of [ordinary, personal, 'unknown', undefined]) {
      for (const to of [ordinary, personal, 'unknown']) {
        if (permitsArchiveTransition(op, from, to)) allowed.push([op, from, to]);
      }
    }
  }
  assert.deepEqual(allowed, [['rotate', ordinary, ordinary], ['reshare', personal, personal]]);
});
