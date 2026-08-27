import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../../src/core/crypto/v3/archive-objects/common.js';
import {
  V3_ARCHIVE_STATE_MAXIMUM_BYTES,
  readExploratoryV3ArchiveState,
} from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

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
  const resolved = await buildBrowserV3ExploratoryPlan({
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  provider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

function read(value = source.source) {
  return readExploratoryV3ArchiveState({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function cloneState() {
  return structuredClone(source.source);
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof V3ArchiveObjectError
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
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const extra = cloneState();
  extra.alias = 'not-registered';
  assert.throws(
    () => read(extra),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  const nestedExtra = cloneState();
  nestedExtra.envelopeRef.alias = 'not-registered';
  assert.throws(
    () => read(nestedExtra),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const canonicalText = new TextDecoder().decode(canonicalizeJsonToBytes(source.source));
  const noncanonical = textEncoder.encode(`{ "archiveApprovalPolicyRef":null,${canonicalText.slice(1).replace('"archiveApprovalPolicyRef":null,', '')}`);
  assert.throws(
    () => readExploratoryV3ArchiveState({ bytes: noncanonical, digestProvider: provider }),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const duplicate = textEncoder.encode(`{"archiveId":"${source.source.archiveId}",${canonicalText.slice(1)}`);
  assert.throws(
    () => readExploratoryV3ArchiveState({ bytes: duplicate, digestProvider: provider }),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );
});

test('ArchiveState reader applies the accepted object resource bounds before hashing', () => {
  assert.throws(
    () => readExploratoryV3ArchiveState({
      bytes: new Uint8Array(V3_ARCHIVE_STATE_MAXIMUM_BYTES + 1),
      digestProvider: provider,
    }),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  const withArray = cloneState();
  withArray.publicDescriptionRef = [typedReference('public-description', 'a')];
  assert.throws(
    () => read(withArray),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('ArchiveState reader rejects aliases, unregistered profiles, and malformed references', () => {
  for (const [field, value, code] of [
    ['schema', 'quantum-vault-archive-state/v3-candidate', V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['version', 4, V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['formatGeneration', 4, V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['archiveId', 'AA'.repeat(32), V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['archiveStateProfileId', 'QV-ARCHIVE-STATE-v2', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['canonicalizationProfileId', 'JSON.stringify', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['cryptoSuiteId', 'QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-2', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE],
    ['disclosurePolicyId', 'implicit-export', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['minimumDisclosureProfileId', 'sealed', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['representationProfileId', 'private', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
  ]) {
    const candidate = cloneState();
    candidate[field] = value;
    assert.throws(() => read(candidate), assertArchiveObjectError(code), field);
  }

  const malformed = cloneState();
  malformed.payloadRef.digestValue = 'A'.repeat(128);
  assert.throws(
    () => read(malformed),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const substituted = cloneState();
  substituted.envelopeRef.objectType = 'immutable-payload';
  assert.throws(
    () => read(substituted),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('ArchiveState reader enforces the personal/governed null and reference union', () => {
  const personalWithPolicy = cloneState();
  personalWithPolicy.archiveApprovalPolicyRef = typedReference('archive-approval-policy', '5');
  assert.throws(
    () => read(personalWithPolicy),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const governedHalfNull = cloneState();
  governedHalfNull.operatingProfileId = 'QV-OPERATING-AUDITED-ARCHIVE-v1';
  governedHalfNull.archiveApprovalPolicyRef = typedReference('archive-approval-policy', '5');
  assert.throws(
    () => read(governedHalfNull),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const governed = cloneState();
  governed.operatingProfileId = 'QV-OPERATING-LONG-TERM-ARCHIVE-v1';
  governed.archiveApprovalPolicyRef = typedReference('archive-approval-policy', '5');
  governed.governanceRootRef = typedReference('governance-root', '6');
  const result = read(governed);
  assert.equal(result.status, 'exploratory-disabled');
  assert.equal(result.operationallyEnabled, false);
});
