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
  RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES,
  readRecoveryClosure,
} from '../../src/core/crypto/archive-objects/recovery-closure.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/closureCommitment.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/closureCommitment.kat.json';

let kat;
let provider;
let source;

before(async () => {
  [source, kat] = await Promise.all([
    readFile(SOURCE_PATH, 'utf8').then(JSON.parse),
    readFile(KAT_PATH, 'utf8').then(JSON.parse),
  ]);
  const resolved = await buildBrowserPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledDigestProvider({ resolved });
});

function cloneClosure() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readRecoveryClosure({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('c1c1')
    && !error.message.includes('secret');
}

function reference(objectType, index) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: index.toString(16).padStart(128, '0'),
    objectType,
  };
}

test('RecoveryClosure reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'recovery-closure',
  });
  assert.equal(result.dependencyCount, 4);
  assert.equal(result.requiredRootCount, 4);
});

test('RecoveryClosure validates only the structural descriptor and makes no restore claim', () => {
  const result = read();
  assert.deepEqual({
    carrierEncodingAccepted: result.carrierEncodingAccepted,
    durableAvailabilityEstablished: result.durableAvailabilityEstablished,
    localResolvabilityEvaluated: result.localResolvabilityEvaluated,
    offlineClosureEstablished: result.offlineClosureEstablished,
    plaintextReleaseEnabled: result.plaintextReleaseEnabled,
    structuralClosureDescriptorValidated: result.structuralClosureDescriptorValidated,
    trustEstablished: result.trustEstablished,
  }, {
    carrierEncodingAccepted: false,
    durableAvailabilityEstablished: false,
    localResolvabilityEvaluated: false,
    offlineClosureEstablished: false,
    plaintextReleaseEnabled: false,
    structuralClosureDescriptorValidated: true,
    trustEstablished: false,
  });
});

test('RecoveryClosure requires sorted unique non-descendant dependencies', () => {
  const reversed = cloneClosure();
  reversed.dependencies.reverse();
  assert.throws(
    () => read(reversed),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const duplicate = cloneClosure();
  duplicate.dependencies[1] = structuredClone(duplicate.dependencies[0]);
  assert.throws(
    () => read(duplicate),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  for (const forbidden of ['archive-package-snapshot', 'recovery-closure', 'representation-entry', 'representation-manifest']) {
    const descendant = cloneClosure();
    descendant.dependencies[0] = reference(forbidden, 1);
    assert.throws(
      () => read(descendant),
      assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
    );
  }
});

test('RecoveryClosure requires the exact four sorted role/type roots in dependencies', () => {
  const reordered = cloneClosure();
  reordered.requiredRoots.reverse();
  assert.throws(
    () => read(reordered),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const missingRole = cloneClosure();
  missingRole.requiredRoots.pop();
  assert.throws(
    () => read(missingRole),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const wrongType = cloneClosure();
  wrongType.requiredRoots[0].reference.objectType = 'archive-state';
  assert.throws(
    () => read(wrongType),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const absent = cloneClosure();
  absent.requiredRoots[0].reference = reference('custody-cohort', 99);
  assert.throws(
    () => read(absent),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('RecoveryClosure enforces exact schema, profile, archive identifier, and closed members', () => {
  for (const mutate of [
    (value) => { value.schema = 'quantum-vault-recovery-closure/v4'; },
    (value) => { value.closureProfileId = 'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1'; },
    (value) => { value.archiveId = 'A'.repeat(64); },
    (value) => { value.untrustedStatus = 'approved'; },
    (value) => { value.requiredRoots[0].label = 'cohort'; },
  ]) {
    const candidate = cloneClosure();
    mutate(candidate);
    assert.throws(() => read(candidate));
  }
});

test('RecoveryClosure applies the dependency bound before semantic processing', () => {
  const over = cloneClosure();
  over.dependencies = Array.from(
    { length: RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES + 1 },
    (_, index) => reference('archive-state', index + 1),
  );
  assert.throws(
    () => read(over),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('RecoveryClosure result owns defensive identity byte snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.identityDigestBytes.fill(0);
  result.identityFrameBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});
