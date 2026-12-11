import {
  DIGEST_PURPOSES,
  compareTypedReferences,
  createTypedReference,
  digestHashFrame,
  encodeHashFrame,
} from '../digest-profile.js';
import { DECODER_LIMITS } from '../format/limits.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  createDisabledArchiveObjectResult,
  decodeArchiveObject,
  failArchiveObject,
  requireAsciiId,
  requireExactValue,
  requireTypedReference,
} from './common.js';

export const PACKAGE_SNAPSHOT_SCHEMA =
  'quantum-vault-archive-package-snapshot-manifest/v3';
export const PACKAGE_SNAPSHOT_VERSION = 3;
export const PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS = 64;
export const PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY = 4_096;
export const PACKAGE_SNAPSHOT_PROFILES = Object.freeze({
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
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function validateInventory(inventory) {
  if (!Array.isArray(inventory)
    || inventory.length < 1
    || inventory.length > PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY) {
    failArchiveObject(inventory?.length > PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const keys = new Set();
  let previous = null;
  for (const reference of inventory) {
    const normalized = requireTypedReference(reference, reference?.objectType);
    const key = referenceKey(normalized);
    if (keys.has(key) || (previous !== null && key <= previous)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    keys.add(key);
    previous = key;
  }
  return keys;
}

function validateCriticalRoots(criticalRoots, inventoryKeys) {
  if (!Array.isArray(criticalRoots)
    || criticalRoots.length < 1
    || criticalRoots.length > PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS) {
    failArchiveObject(criticalRoots?.length > PACKAGE_SNAPSHOT_MAXIMUM_CRITICAL_ROOTS
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  let previousRole = null;
  for (const root of criticalRoots) {
    requireExactKeys(root, CRITICAL_ROOT_FIELDS);
    requireAsciiId(root.role);
    const reference = requireTypedReference(root.reference, root.reference?.objectType);
    if (previousRole !== null && root.role <= previousRole) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    if (!inventoryKeys.has(referenceKey(reference))) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    previousRole = root.role;
  }
}

function validateStage(snapshot) {
  requireAsciiId(snapshot.snapshotProfileId);
  const expectedProfile = PACKAGE_SNAPSHOT_PROFILES[snapshot.snapshotStage];
  if (!expectedProfile) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE);
  }
  requireExactValue(
    snapshot.snapshotProfileId,
    expectedProfile,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  const predecessor = requireTypedReference(
    snapshot.predecessorSnapshotRef,
    'archive-package-snapshot',
    { nullable: true },
  );
  if ((snapshot.snapshotStage === 'pre-acceptance') !== (predecessor === null)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readPackageSnapshot({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: PACKAGE_SNAPSHOT_MAXIMUM_INVENTORY,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const snapshot = decoded.value;
  requireExactValue(
    snapshot.schema,
    PACKAGE_SNAPSHOT_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    snapshot.version,
    PACKAGE_SNAPSHOT_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  validateStage(snapshot);
  const inventoryKeys = validateInventory(snapshot.inventory);
  validateCriticalRoots(snapshot.criticalRoots, inventoryKeys);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.packageSnapshotId,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.packageSnapshotId,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.packageSnapshotId,
  });
  if (snapshot.inventory.some((candidate) => compareTypedReferences(candidate, reference))) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }

  return createDisabledArchiveObjectResult({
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
