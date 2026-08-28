import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../../src/core/crypto/v3/archive-objects/common.js';
import {
  createExploratoryV3PackageSnapshot,
  openExploratoryV3PackageSnapshot,
} from '../../src/core/crypto/v3/archive-package/snapshot.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';

const SOURCE_ROOT = 'docs/schema/corpus/v3/preimages';
let digestProvider;
let records;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  const definitions = await Promise.all([
    ['stateId', 'archive-state'],
    ['recoveryRouteId', 'recovery-route'],
    ['publicDescriptionRef', 'public-description'],
  ].map(async ([id, objectType]) => {
    const [source, kat] = await Promise.all([
      readFile(`${SOURCE_ROOT}/${id}.source.json`, 'utf8').then(JSON.parse),
      readFile(`${SOURCE_ROOT}/${id}.kat.json`, 'utf8').then(JSON.parse),
    ]);
    return {
      bytes: canonicalizeJsonToBytes(source.source),
      reference: {
        digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
        digestValue: kat.expectedDigestValue,
        objectType,
      },
    };
  }));
  records = definitions;
});

function cloneRecords(values = records) {
  return values.map((record) => ({
    bytes: Uint8Array.from(record.bytes),
    reference: structuredClone(record.reference),
  }));
}

function roots(values = records) {
  return [
    { reference: structuredClone(values[1].reference), role: 'recovery-route' },
    { reference: structuredClone(values[0].reference), role: 'state' },
  ];
}

function create(values = records) {
  return createExploratoryV3PackageSnapshot({
    criticalRoots: roots(values),
    digestProvider,
    records: cloneRecords(values),
  });
}

function archiveError(code) {
  return (error) => error instanceof V3ArchiveObjectError
    && error.code === code
    && !error.message.includes('secret');
}

test('immutable package creation and opening resolve the exact offline inventory', () => {
  const created = create(records.slice(0, 2));
  const opened = openExploratoryV3PackageSnapshot({
    digestProvider,
    manifestBytes: created.manifestBytes,
    records: cloneRecords(records.slice(0, 2)).reverse(),
  });
  assert.deepEqual(opened.reference, created.reference);
  assert.equal(opened.objectCount, 2);
  assert.equal(opened.inventoryResolved, true);
  assert.equal(opened.localResolvabilityEvaluated, true);
  assert.equal(opened.networkingUsed, false);
  assert.deepEqual(opened.resolve(records[0].reference), records[0].bytes);
  assert.equal(opened.resolve(records[2].reference), null);
  assert.deepEqual({
    claimEligible: opened.claimEligible,
    closureEstablished: opened.closureEstablished,
    conformingBytesEnabled: opened.conformingBytesEnabled,
    headSelectionEstablished: opened.headSelectionEstablished,
    operationallyEnabled: opened.operationallyEnabled,
    productionEligible: opened.productionEligible,
    receiptTargetEligible: opened.receiptTargetEligible,
    releaseEligible: opened.releaseEligible,
    stageSemanticsAccepted: opened.stageSemanticsAccepted,
    trustEstablished: opened.trustEstablished,
  }, {
    claimEligible: false,
    closureEstablished: false,
    conformingBytesEnabled: false,
    headSelectionEstablished: false,
    operationallyEnabled: false,
    productionEligible: false,
    receiptTargetEligible: false,
    releaseEligible: false,
    stageSemanticsAccepted: false,
    trustEstablished: false,
  });
});

test('input order cannot change package identity and all bytes are defensive snapshots', () => {
  const inputs = cloneRecords(records.slice(0, 2));
  const forward = createExploratoryV3PackageSnapshot({
    criticalRoots: roots(inputs),
    digestProvider,
    records: inputs,
  });
  const reverse = createExploratoryV3PackageSnapshot({
    criticalRoots: roots(inputs).reverse(),
    digestProvider,
    records: [...inputs].reverse(),
  });
  assert.deepEqual(forward.reference, reverse.reference);
  const expected = Uint8Array.from(inputs[0].bytes);
  inputs[0].bytes.fill(0);
  inputs[0].reference.digestValue = 'f'.repeat(128);
  const resolved = forward.resolve(records[0].reference);
  assert.deepEqual(resolved, expected);
  resolved.fill(0);
  assert.deepEqual(forward.resolve(records[0].reference), expected);
});

test('missing, extra, substituted, duplicate, and unknown inventory records fail closed', () => {
  const created = create(records.slice(0, 2));
  assert.throws(
    () => openExploratoryV3PackageSnapshot({
      digestProvider,
      manifestBytes: created.manifestBytes,
      records: cloneRecords(records.slice(0, 1)),
    }),
    archiveError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
  assert.throws(
    () => openExploratoryV3PackageSnapshot({
      digestProvider,
      manifestBytes: created.manifestBytes,
      records: cloneRecords(records),
    }),
    archiveError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
  const substituted = cloneRecords(records.slice(0, 2));
  substituted[0].bytes[0] ^= 1;
  assert.throws(() => openExploratoryV3PackageSnapshot({
    digestProvider,
    manifestBytes: created.manifestBytes,
    records: substituted,
  }));
  const duplicate = cloneRecords(records.slice(0, 2));
  duplicate.push(cloneRecords(records.slice(0, 1))[0]);
  assert.throws(
    () => createExploratoryV3PackageSnapshot({
      criticalRoots: roots(duplicate),
      digestProvider,
      records: duplicate,
    }),
    archiveError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
  const unknown = cloneRecords(records.slice(0, 2));
  unknown[0].reference.objectType = 'representation-manifest';
  assert.throws(
    () => createExploratoryV3PackageSnapshot({
      criticalRoots: [{ reference: unknown[1].reference, role: 'recovery-route' }],
      digestProvider,
      records: unknown,
    }),
    archiveError(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE),
  );
});

test('adding an object creates a new snapshot without mutating predecessor bytes', () => {
  const predecessor = create(records.slice(0, 2));
  const predecessorBytes = predecessor.manifestBytes;
  const successor = create(records);
  assert.notDeepEqual(successor.reference, predecessor.reference);
  assert.deepEqual(predecessor.manifestBytes, predecessorBytes);
  assert.equal(predecessor.objectCount, 2);
  assert.equal(successor.objectCount, 3);
});

test('package snapshots cannot be smuggled into their own inventory or used for head selection', () => {
  const predecessor = create(records.slice(0, 2));
  const snapshotRecord = {
    bytes: predecessor.manifestBytes,
    reference: predecessor.reference,
  };
  assert.throws(
    () => createExploratoryV3PackageSnapshot({
      criticalRoots: roots(records.slice(0, 2)),
      digestProvider,
      predecessorSnapshotRef: predecessor.reference,
      records: [...cloneRecords(records.slice(0, 2)), snapshotRecord],
      snapshotStage: 'post-acceptance',
    }),
    archiveError(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID),
  );
  const left = create(records.slice(0, 2));
  const right = create(records);
  assert.equal(left.headSelectionEstablished, false);
  assert.equal(right.headSelectionEstablished, false);
});
