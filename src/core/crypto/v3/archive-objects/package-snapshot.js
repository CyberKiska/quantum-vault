import {
  V3_DIGEST_PURPOSES,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';
import { V3_DECODER_LIMITS } from '../format/limits.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  createV3DisabledArchiveObjectResult,
  decodeV3ArchiveObject,
  failV3ArchiveObject,
  requireV3AsciiId,
  requireV3ExactValue,
  requireV3TypedReference,
} from './common.js';

export const V3_PACKAGE_SNAPSHOT_SCHEMA =
  'quantum-vault-archive-package-snapshot-manifest/v3';
export const V3_PACKAGE_SNAPSHOT_VERSION = 3;
export const V3_PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS = 64;
export const V3_PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY = 4_096;
export const V3_PACKAGE_SNAPSHOT_PROFILES = Object.freeze({
  'evidence-renewal': 'QV-PACKAGE-SNAPSHOT-EVIDENCE-RENEWAL-v1',
  'post-acceptance': 'QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1',
  'pre-acceptance': 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1',
});

const REQUIRED_FIELDS = Object.freeze([
  'criticalRoots',
  'inventory',
  'predecessorSnapshotRef',
  'schema',
  'snapshotProfileId',
  'snapshotStage',
  'version',
]);
const CRITICAL_ROOT_FIELDS = Object.freeze(['reference', 'role']);

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function requireExactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function validateInventory(inventory) {
  if (!Array.isArray(inventory)
    || inventory.length < 1
    || inventory.length > V3_PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY) {
    failV3ArchiveObject(inventory?.length > V3_PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY
      ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const keys = new Set();
  let previous = null;
  for (const reference of inventory) {
    const normalized = requireV3TypedReference(reference, reference?.objectType);
    const key = referenceKey(normalized);
    if (keys.has(key) || (previous !== null && key <= previous)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    keys.add(key);
    previous = key;
  }
  return keys;
}

function validateCriticalRoots(criticalRoots, inventoryKeys) {
  if (!Array.isArray(criticalRoots)
    || criticalRoots.length < 1
    || criticalRoots.length > V3_PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS) {
    failV3ArchiveObject(criticalRoots?.length > V3_PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS
      ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  let previousRole = null;
  for (const root of criticalRoots) {
    requireExactKeys(root, CRITICAL_ROOT_FIELDS);
    requireV3AsciiId(root.role);
    const reference = requireV3TypedReference(root.reference, root.reference?.objectType);
    if (previousRole !== null && root.role <= previousRole) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    if (!inventoryKeys.has(referenceKey(reference))) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    previousRole = root.role;
  }
}

function validateStage(snapshot) {
  requireV3AsciiId(snapshot.snapshotProfileId);
  const expectedProfile = V3_PACKAGE_SNAPSHOT_PROFILES[snapshot.snapshotStage];
  if (!expectedProfile) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  requireV3ExactValue(
    snapshot.snapshotProfileId,
    expectedProfile,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  const predecessor = requireV3TypedReference(
    snapshot.predecessorSnapshotRef,
    'archive-package-snapshot',
    { nullable: true },
  );
  if ((snapshot.snapshotStage === 'pre-acceptance') !== (predecessor === null)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readExploratoryV3PackageSnapshot({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: V3_PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const snapshot = decoded.value;
  requireV3ExactValue(
    snapshot.schema,
    V3_PACKAGE_SNAPSHOT_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    snapshot.version,
    V3_PACKAGE_SNAPSHOT_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  validateStage(snapshot);
  const inventoryKeys = validateInventory(snapshot.inventory);
  validateCriticalRoots(snapshot.criticalRoots, inventoryKeys);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.packageSnapshotId,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.packageSnapshotId,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.packageSnapshotId,
  });
  if (snapshot.inventory.some((candidate) => compareV3TypedReferences(candidate, reference))) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }

  return createV3DisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      closureEstablished: false,
      criticalRootCount: snapshot.criticalRoots.length,
      durableAvailabilityEstablished: false,
      headSelectionEstablished: false,
      inventoryCount: snapshot.inventory.length,
      localResolvabilityEvaluated: false,
      stageSemanticsAccepted: false,
      stageStatus: 'profile-spelling-pinned-m4-m5-policy-unaccepted',
      trustEstablished: false,
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: snapshot,
  });
}
