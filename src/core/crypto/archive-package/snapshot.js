import { canonicalizeJsonToBytes } from '../manifest/jcs.js';
import {
  compareTypedReferences,
  validateTypedReference,
} from '../digest-profile.js';
import {
  ARCHIVE_OBJECT_READERS,
  OBJECT_BAG_MAXIMUM_OBJECT_BYTES,
  OBJECT_BAG_MAXIMUM_RECORDS,
  OBJECT_BAG_MAXIMUM_TOTAL_BYTES,
} from '../archive-objects/object-bag.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ARCHIVE_OBJECT_STATUS,
  failArchiveObject,
} from '../archive-objects/common.js';
import {
  PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS,
  PACKAGE_SNAPSHOT_PROFILES,
  PACKAGE_SNAPSHOT_SCHEMA,
  PACKAGE_SNAPSHOT_VERSION,
  readPackageSnapshot,
} from '../archive-objects/package-snapshot.js';
import {
  readEnvelopeFrame,
  readPayloadFrame,
} from '../qenc/framing.js';

function fail(code) {
  failArchiveObject(code);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function normalizeReference(reference) {
  try {
    return validateTypedReference(reference);
  } catch {
    fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function snapshotRecords(records) {
  if (!Array.isArray(records)) fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  if (records.length < 1) fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  if (records.length > OBJECT_BAG_MAXIMUM_RECORDS) {
    fail(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
  }
  let total = 0n;
  for (const record of records) {
    exactKeys(record, ['bytes', 'reference']);
    if (!(record.bytes instanceof Uint8Array)
      || (typeof SharedArrayBuffer !== 'undefined'
        && record.bytes.buffer instanceof SharedArrayBuffer)) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    if (record.bytes.byteLength > OBJECT_BAG_MAXIMUM_OBJECT_BYTES) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
    }
    total += BigInt(record.bytes.byteLength);
    if (total > BigInt(OBJECT_BAG_MAXIMUM_TOTAL_BYTES)) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT);
    }
  }
  const snapshots = records.map((record) => Object.freeze({
    bytes: Uint8Array.from(record.bytes),
    reference: normalizeReference(record.reference),
  })).sort((left, right) => compareText(referenceKey(left.reference), referenceKey(right.reference)));
  for (let index = 1; index < snapshots.length; index += 1) {
    if (referenceKey(snapshots[index - 1].reference) === referenceKey(snapshots[index].reference)) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
  }
  return Object.freeze({ records: Object.freeze(snapshots), totalBytes: Number(total) });
}

function readRecord({ digestProvider, record }) {
  if (record.reference.objectType === 'archive-package-snapshot') {
    fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  let parsed;
  if (record.reference.objectType === 'envelope') {
    parsed = readEnvelopeFrame({ bytes: record.bytes, digestProvider });
  } else if (record.reference.objectType === 'immutable-payload') {
    parsed = readPayloadFrame({ bytes: record.bytes, digestProvider });
  } else {
    const reader = ARCHIVE_OBJECT_READERS[record.reference.objectType];
    if (!reader) fail(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
    parsed = reader({ bytes: record.bytes, digestProvider });
  }
  if (!compareTypedReferences(parsed.reference, record.reference)) {
    fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return parsed;
}

function verifyRecords({ digestProvider, records }) {
  for (const record of records) readRecord({ digestProvider, record });
}

function normalizeCriticalRoots(criticalRoots, inventoryKeys) {
  if (!Array.isArray(criticalRoots)
    || criticalRoots.length < 1
    || criticalRoots.length > PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS) {
    fail(criticalRoots?.length > PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const roots = criticalRoots.map((root) => {
    exactKeys(root, ['reference', 'role']);
    if (typeof root.role !== 'string'
      || !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(root.role)) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    const reference = normalizeReference(root.reference);
    if (!inventoryKeys.has(referenceKey(reference))) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    return Object.freeze({ reference, role: root.role });
  }).sort((left, right) => compareText(left.role, right.role));
  for (let index = 1; index < roots.length; index += 1) {
    if (roots[index - 1].role === roots[index].role) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
  }
  return Object.freeze(roots);
}

function createResult({ packageSnapshot, records, totalBytes }) {
  const byReference = new Map(records.map((record) => [referenceKey(record.reference), record]));
  return Object.freeze({
    claimEligible: false,
    closureEstablished: false,
    conformingBytesEnabled: false,
    criticalRootCount: packageSnapshot.value.criticalRoots.length,
    get manifestBytes() { return packageSnapshot.canonicalBytes; },
    headSelectionEstablished: false,
    inventoryResolved: true,
    localResolvabilityEvaluated: true,
    networkingUsed: false,
    objectCount: records.length,
    operationallyEnabled: false,
    productionEligible: false,
    receiptTargetEligible: false,
    reference: packageSnapshot.reference,
    releaseEligible: false,
    resolve(reference) {
      const normalized = normalizeReference(reference);
      const record = byReference.get(referenceKey(normalized));
      return record ? Uint8Array.from(record.bytes) : null;
    },
    stageSemanticsAccepted: false,
    status: ARCHIVE_OBJECT_STATUS,
    totalBytes,
    trustEstablished: false,
    value: packageSnapshot.value,
  });
}

export function openPackageSnapshot({ digestProvider, manifestBytes, records }) {
  const snapshot = snapshotRecords(records);
  const packageSnapshot = readPackageSnapshot({ bytes: manifestBytes, digestProvider });
  const inventory = packageSnapshot.value.inventory;
  if (inventory.length !== snapshot.records.length) {
    fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  for (let index = 0; index < inventory.length; index += 1) {
    if (!compareTypedReferences(inventory[index], snapshot.records[index].reference)) {
      fail(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
  }
  verifyRecords({ digestProvider, records: snapshot.records });
  return createResult({
    packageSnapshot,
    records: snapshot.records,
    totalBytes: snapshot.totalBytes,
  });
}

export function createPackageSnapshot({
  criticalRoots,
  digestProvider,
  predecessorSnapshotRef = null,
  records,
  snapshotStage = 'pre-acceptance',
}) {
  const snapshot = snapshotRecords(records);
  verifyRecords({ digestProvider, records: snapshot.records });
  const inventory = Object.freeze(snapshot.records.map((record) => record.reference));
  const inventoryKeys = new Set(inventory.map(referenceKey));
  const roots = normalizeCriticalRoots(criticalRoots, inventoryKeys);
  const snapshotProfileId = PACKAGE_SNAPSHOT_PROFILES[snapshotStage];
  if (!snapshotProfileId) fail(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  const predecessor = predecessorSnapshotRef === null
    ? null
    : normalizeReference(predecessorSnapshotRef);
  const value = {
    criticalRoots: roots,
    inventory,
    predecessorSnapshotRef: predecessor,
    schema: PACKAGE_SNAPSHOT_SCHEMA,
    snapshotProfileId,
    snapshotStage,
    version: PACKAGE_SNAPSHOT_VERSION,
  };
  const manifestBytes = canonicalizeJsonToBytes(value);
  return openPackageSnapshot({
    digestProvider,
    manifestBytes,
    records: snapshot.records,
  });
}
