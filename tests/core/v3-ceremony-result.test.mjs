import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { toHex } from '../../src/core/crypto/bytes.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../../src/core/crypto/v3/archive-objects/common.js';
import { readExploratoryV3CeremonyResult } from '../../src/core/crypto/v3/archive-objects/ceremony-result.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/ceremonyResultId.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/ceremonyResultId.kat.json';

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

function cloneResult() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readExploratoryV3CeremonyResult({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof V3ArchiveObjectError
    && error.code === code
    && !error.message.includes('565656')
    && !error.message.includes('secret');
}

function typedReference(objectType, digit) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: digit.repeat(128),
    objectType,
  };
}

test('CeremonyResult reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'custody-ceremony-result',
  });
});

test('CeremonyResult does not turn actor attribution into authorization or acceptance', () => {
  const result = read();
  assert.deepEqual({
    actorAuthorizationEstablished: result.actorAuthorizationEstablished,
    cohortEqualityEstablished: result.cohortEqualityEstablished,
    conformingBytesEnabled: result.conformingBytesEnabled,
    externalJoinsEstablished: result.externalJoinsEstablished,
    operationallyEnabled: result.operationallyEnabled,
    productionEligible: result.productionEligible,
    recoveryProfilesAccepted: result.recoveryProfilesAccepted,
    releaseEligible: result.releaseEligible,
    sharePreservationEstablished: result.sharePreservationEstablished,
    signatureVerified: result.signatureVerified,
    status: result.status,
  }, {
    actorAuthorizationEstablished: false,
    cohortEqualityEstablished: false,
    conformingBytesEnabled: false,
    externalJoinsEstablished: false,
    operationallyEnabled: false,
    productionEligible: false,
    recoveryProfilesAccepted: false,
    releaseEligible: false,
    sharePreservationEstablished: false,
    signatureVerified: false,
    status: 'exploratory-disabled',
  });
});

test('CeremonyResult enforces the exact dealer-genesis and state-rebind union', () => {
  for (const mutate of [
    (value) => { value.predecessorCohortRef = typedReference('custody-cohort', 'b'); },
    (value) => { value.predecessorShareEpoch = 0; },
    (value) => { value.shareEpoch = 1; },
  ]) {
    const invalidGenesis = cloneResult();
    mutate(invalidGenesis);
    assert.throws(
      () => read(invalidGenesis),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
    );
  }

  const rebind = cloneResult();
  rebind.ceremonyKind = 'state-rebind';
  rebind.predecessorCohortRef = typedReference('custody-cohort', 'b');
  rebind.predecessorShareEpoch = 7;
  rebind.shareEpoch = 7;
  assert.equal(read(rebind).value.ceremonyKind, 'state-rebind');

  for (const mutate of [
    (value) => { value.predecessorCohortRef = null; },
    (value) => { value.predecessorShareEpoch = null; },
    (value) => { value.shareEpoch = 8; },
  ]) {
    const invalidRebind = structuredClone(rebind);
    mutate(invalidRebind);
    assert.throws(
      () => read(invalidRebind),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
    );
  }
});

test('CeremonyResult rejects equal nonces and inconsistent recovery geometry', () => {
  const equalNonces = cloneResult();
  equalNonces.sessionNonce = equalNonces.distributionNonce;
  assert.throws(
    () => read(equalNonces),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  for (const mutate of [
    (value) => { value.fragmentCount = 2; },
    (value) => { value.outputCardinality = 2; },
    (value) => { value.rootDescriptor.leafCount = 2; },
    (value) => { value.shareThreshold = 2; },
    (value) => { value.fragmentRecoveryCount = 2; },
  ]) {
    const candidate = cloneResult();
    mutate(candidate);
    assert.throws(
      () => read(candidate),
      assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
    );
  }
});

test('CeremonyResult rejects aliases, unaccepted profiles, and reference substitution', () => {
  for (const [field, value, code] of [
    ['schema', 'quantum-vault-custody-ceremony/v3', V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['version', 4, V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID],
    ['ceremonyKind', 'refresh', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['ceremonyResultProfileId', 'QV-CUSTODY-CEREMONY-RESULT-v2', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['custodySchemeId', 'shamir', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['indexProfileId', 'contiguous', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['fragmentProfileId', 'unregistered-fragment', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
    ['shareProfileId', 'unregistered-share', V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE],
  ]) {
    const candidate = cloneResult();
    candidate[field] = value;
    assert.throws(() => read(candidate), assertArchiveObjectError(code), field);
  }

  const wrongActor = cloneResult();
  wrongActor.actorAuthenticationKeyRef.objectType = 'governance-root';
  assert.throws(
    () => read(wrongActor),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const extra = cloneResult();
  extra.activationDecisionRef = null;
  assert.throws(
    () => read(extra),
    assertArchiveObjectError(V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('CeremonyResult result owns defensive identity byte snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.identityDigestBytes.fill(0);
  result.identityFrameBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});
