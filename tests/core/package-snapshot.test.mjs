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
  PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS,
  PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY,
  readPackageSnapshot,
} from '../../src/core/crypto/archive-objects/package-snapshot.js';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createBrowserBundledDigestProvider } from '../../src/core/crypto/providers/browser-bundled.js';
import { buildBrowserPlan } from '../../src/core/crypto/providers/browser-plan.js';

const SOURCE_PATH = 'docs/schema/corpus/v3/preimages/packageSnapshotId.source.json';
const KAT_PATH = 'docs/schema/corpus/v3/preimages/packageSnapshotId.kat.json';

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

function cloneSnapshot() {
  return structuredClone(source.source);
}

function read(value = source.source) {
  return readPackageSnapshot({
    bytes: canonicalizeJsonToBytes(value),
    digestProvider: provider,
  });
}

function assertArchiveObjectError(code) {
  return (error) => error instanceof ArchiveObjectError
    && error.code === code
    && !error.message.includes('d1d1')
    && !error.message.includes('secret');
}

function reference(objectType, index) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: index.toString(16).padStart(128, '0'),
    objectType,
  };
}

test('PackageSnapshot reader matches the source-derived SHA3-512 identity KAT', () => {
  const result = read();
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.deepEqual(result.reference, {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: kat.expectedDigestValue,
    objectType: 'archive-package-snapshot',
  });
  assert.equal(result.inventoryCount, 2);
  assert.equal(result.criticalRootCount, 2);
});

test('PackageSnapshot identity establishes no closure, trust, availability, or head claim', () => {
  const result = read();
  assert.deepEqual({
    closureEstablished: result.closureEstablished,
    conformingBytesEnabled: result.conformingBytesEnabled,
    durableAvailabilityEstablished: result.durableAvailabilityEstablished,
    headSelectionEstablished: result.headSelectionEstablished,
    localResolvabilityEvaluated: result.localResolvabilityEvaluated,
    stageSemanticsAccepted: result.stageSemanticsAccepted,
    stageStatus: result.stageStatus,
    trustEstablished: result.trustEstablished,
  }, {
    closureEstablished: false,
    conformingBytesEnabled: false,
    durableAvailabilityEstablished: false,
    headSelectionEstablished: false,
    localResolvabilityEvaluated: false,
    stageSemanticsAccepted: false,
    stageStatus: 'profile-spelling-pinned-m4-m5-policy-unaccepted',
    trustEstablished: false,
  });
});

test('PackageSnapshot enforces inventory and critical-root canonical ordering', () => {
  const reversedInventory = cloneSnapshot();
  reversedInventory.inventory.reverse();
  assert.throws(
    () => read(reversedInventory),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const duplicateInventory = cloneSnapshot();
  duplicateInventory.inventory[1] = structuredClone(duplicateInventory.inventory[0]);
  assert.throws(
    () => read(duplicateInventory),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const reversedRoots = cloneSnapshot();
  reversedRoots.criticalRoots.reverse();
  assert.throws(
    () => read(reversedRoots),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );

  const missingRootObject = cloneSnapshot();
  missingRootObject.criticalRoots[0].reference = reference('custody-cohort', 99);
  assert.throws(
    () => read(missingRootObject),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
});

test('PackageSnapshot enforces exact stage/profile and predecessor direction', () => {
  const postAcceptance = cloneSnapshot();
  postAcceptance.snapshotStage = 'post-acceptance';
  postAcceptance.snapshotProfileId = 'QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1';
  postAcceptance.predecessorSnapshotRef = reference('archive-package-snapshot', 10);
  assert.equal(read(postAcceptance).value.snapshotStage, 'post-acceptance');

  const renewal = cloneSnapshot();
  renewal.snapshotStage = 'evidence-renewal';
  renewal.snapshotProfileId = 'QV-PACKAGE-SNAPSHOT-EVIDENCE-RENEWAL-v1';
  renewal.predecessorSnapshotRef = reference('archive-package-snapshot', 11);
  assert.equal(read(renewal).value.snapshotStage, 'evidence-renewal');

  for (const mutate of [
    (value) => { value.snapshotProfileId = 'QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1'; },
    (value) => { value.predecessorSnapshotRef = reference('archive-package-snapshot', 10); },
    (value) => { value.snapshotStage = 'post-acceptance'; value.snapshotProfileId = 'QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1'; },
  ]) {
    const candidate = cloneSnapshot();
    mutate(candidate);
    assert.throws(() => read(candidate));
  }
});

test('PackageSnapshot enforces bounded nonempty inventory and critical roots', () => {
  for (const field of ['inventory', 'criticalRoots']) {
    const empty = cloneSnapshot();
    empty[field] = [];
    assert.throws(
      () => read(empty),
      assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID),
    );
  }

  const overInventory = cloneSnapshot();
  overInventory.inventory = Array.from(
    { length: PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY + 1 },
    (_, index) => reference('archive-state', index + 1),
  );
  assert.throws(
    () => read(overInventory),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );

  const overRoots = cloneSnapshot();
  overRoots.criticalRoots = Array.from(
    { length: PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS + 1 },
    (_, index) => ({ reference: structuredClone(overRoots.inventory[0]), role: `role-${index.toString().padStart(2, '0')}` }),
  );
  assert.throws(
    () => read(overRoots),
    assertArchiveObjectError(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT),
  );
});

test('PackageSnapshot result owns defensive identity byte snapshots', () => {
  const result = read();
  result.canonicalBytes.fill(0);
  result.identityDigestBytes.fill(0);
  result.identityFrameBytes.fill(0);
  assert.equal(toHex(result.canonicalBytes), kat.fields[0].encodedValueHex);
  assert.equal(toHex(result.identityDigestBytes), kat.expectedDigestValue);
  assert.equal(toHex(result.identityFrameBytes), kat.expectedFrameHex);
});
