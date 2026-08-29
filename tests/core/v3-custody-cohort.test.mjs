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
  V3_CUSTODY_COHORT_MAXIMUM_BYTES,
  readExploratoryV3CustodyCohort,
} from '../../src/core/crypto/v3/archive-objects/custody-cohort.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/cohortId.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/cohortId.kat.json';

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

function cloneCohort() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readExploratoryV3CustodyCohort({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof V3ArchiveObjectError
    && error.code === code
    && !error.message.includes('555555')
    && !error.message.includes('secret');
}

function typedReference(objectType, digit) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: digit.repeat(128),
    objectType,
  };
}

test('CustodyCohort reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'custody-cohort',
  });
  assert.equal(result.holderMode, 'personal');
});

test('CustodyCohort keeps candidate recovery profiles and all external joins disabled', () => {
  const result = read();
  assert.deepEqual({
    conformingBytesEnabled: result.conformingBytesEnabled,
    externalJoinsEstablished: result.externalJoinsEstablished,
    operationallyEnabled: result.operationallyEnabled,
    productionEligible: result.productionEligible,
    recoveryProfilesAccepted: result.recoveryProfilesAccepted,
    recoveryProfileStatus: result.recoveryProfileStatus,
    releaseEligible: result.releaseEligible,
    status: result.status,
  }, {
    conformingBytesEnabled: false,
    externalJoinsEstablished: false,
    operationallyEnabled: false,
    productionEligible: false,
    recoveryProfilesAccepted: false,
    recoveryProfileStatus: 'adr-011-proposed-disabled-independent-evidence-required',
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
});

test('CustodyCohort result owns defensive byte snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.identityDigestBytes.fill(0);
  result.identityFrameBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});

test('CustodyCohort reader enforces exact fields, canonical bytes, and resource bounds', () => {
  const missing = cloneCohort();
  delete missing.archiveId;
  assert.throws(
    () => read(missing),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  const extraRoot = cloneCohort();
  extraRoot.rootDescriptor.treeHeight = 0;
  assert.throws(
    () => read(extraRoot),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
  );

  assert.throws(
    () => readExploratoryV3CustodyCohort({
      bytes: new Uint8Array(V3_CUSTODY_COHORT_MAXIMUM_BYTES + 1),
      digestProvider: provider,
    }),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  const withArray = cloneCohort();
  withArray.participantSetRef = [typedReference('participant-set', 'a')];
  assert.throws(
    () => read(withArray),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('CustodyCohort reader rejects aliases and unaccepted recovery-profile spellings', () => {
  for (const [field, value, code] of [
    ['schema', 'quantum-vault-custody-cohort/v4', V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['version', 4, V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['archiveId', 'A'.repeat(64), V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['distributionNonce', '5'.repeat(62), V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['custodySchemeId', 'shamir', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['indexProfileId', 'contiguous', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['recoverySecretProfileId', 'QV-RECOVERY-SECRET-64-v1', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['fragmentProfileId', 'some-valid-looking-id', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['shareProfileId', 'some-valid-looking-id', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
  ]) {
    const candidate = cloneCohort();
    candidate[field] = value;
    assert.throws(() => read(candidate), assertArchiveObjectError(code), field);
  }
});

test('CustodyCohort reader enforces root, cardinality, threshold, and epoch semantics', () => {
  for (const mutate of [
    (value) => { value.fragmentCount = 4; },
    (value) => { value.outputCardinality = 4; },
    (value) => { value.rootDescriptor.leafCount = 4; },
    (value) => { value.shareThreshold = 3; },
    (value) => { value.fragmentRecoveryCount = 3; },
  ]) {
    const candidate = cloneCohort();
    mutate(candidate);
    assert.throws(
      () => read(candidate),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
    );
  }

  for (const mutate of [
    (value) => { value.shareCount = 0; },
    (value) => { value.shareCount = 256; },
    (value) => { value.shareEpoch = -1; },
    (value) => { value.shareEpoch = 0x1_0000_0000; },
    (value) => { value.rootDescriptor.root = 'A'.repeat(128); },
  ]) {
    const candidate = cloneCohort();
    mutate(candidate);
    assert.throws(
      () => read(candidate),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
    );
  }

  const wrongTree = cloneCohort();
  wrongTree.rootDescriptor.treeProfileId = 'duplicate-last-tree';
  assert.throws(
    () => read(wrongTree),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE),
  );
});

test('CustodyCohort reader enforces paired personal or participant references', () => {
  for (const field of ['participantSetRef', 'ceremonyResultRef']) {
    const halfRostered = cloneCohort();
    halfRostered[field] = typedReference(
      field === 'participantSetRef' ? 'participant-set' : 'custody-ceremony-result',
      field === 'participantSetRef' ? 'a' : 'b',
    );
    assert.throws(
      () => read(halfRostered),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
    );
  }

  const rostered = cloneCohort();
  rostered.participantSetRef = typedReference('participant-set', 'a');
  rostered.ceremonyResultRef = typedReference('custody-ceremony-result', 'b');
  const result = read(rostered);
  assert.equal(result.holderMode, 'participant');
  assert.equal(result.externalJoinsEstablished, false);

  const substituted = cloneCohort();
  substituted.stateRef.objectType = 'custody-cohort';
  assert.throws(
    () => read(substituted),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});
