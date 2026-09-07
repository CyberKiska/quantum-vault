import {
  V3_DIGEST_PURPOSES,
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
  requireV3ExactValue,
  requireV3Hex32,
  requireV3TypedReference,
} from './common.js';

export const V3_RECOVERY_CLOSURE_SCHEMA = 'quantum-vault-recovery-closure/v3';
export const V3_RECOVERY_CLOSURE_VERSION = 3;
export const V3_RECOVERY_CLOSURE_PROFILE =
  'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2';
export const V3_RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES = 4_096;

const REQUIRED_FIELDS = Object.freeze([
  'archiveId',
  'closureProfileId',
  'dependencies',
  'requiredRoots',
  'schema',
  'version',
]);
const ROOT_FIELDS = Object.freeze(['reference', 'role']);
const REQUIRED_ROOT_TYPES = Object.freeze({
  cohort: 'custody-cohort',
  envelope: 'envelope',
  'recovery-route': 'recovery-route',
  state: 'archive-state',
});
const REQUIRED_ROOT_ROLES = Object.freeze(Object.keys(REQUIRED_ROOT_TYPES).sort());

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

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function validateDependencies(dependencies) {
  if (!Array.isArray(dependencies)
    || dependencies.length < 1
    || dependencies.length > V3_RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES) {
    failV3ArchiveObject(dependencies?.length > V3_RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES
      ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const keys = new Set();
  let previous = null;
  for (const dependency of dependencies) {
    const normalized = requireV3TypedReference(dependency, dependency?.objectType);
    if (['archive-package-snapshot', 'recovery-closure',
      'representation-manifest', 'representation-entry'].includes(normalized.objectType)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    const key = referenceKey(normalized);
    if (keys.has(key) || (previous !== null && key <= previous)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    keys.add(key);
    previous = key;
  }
  return keys;
}

function validateRequiredRoots(requiredRoots, dependencyKeys) {
  if (!Array.isArray(requiredRoots)
    || requiredRoots.length !== REQUIRED_ROOT_ROLES.length) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  for (let index = 0; index < REQUIRED_ROOT_ROLES.length; index += 1) {
    const root = requiredRoots[index];
    requireExactKeys(root, ROOT_FIELDS);
    const expectedRole = REQUIRED_ROOT_ROLES[index];
    requireV3ExactValue(
      root.role,
      expectedRole,
      V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID,
    );
    const reference = requireV3TypedReference(
      root.reference,
      REQUIRED_ROOT_TYPES[expectedRole],
    );
    if (!dependencyKeys.has(referenceKey(reference))) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
  }
}

export function readExploratoryV3RecoveryClosure({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: V3_RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const closure = decoded.value;
  requireV3ExactValue(
    closure.schema,
    V3_RECOVERY_CLOSURE_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    closure.version,
    V3_RECOVERY_CLOSURE_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3Hex32(closure.archiveId);
  requireV3ExactValue(
    closure.closureProfileId,
    V3_RECOVERY_CLOSURE_PROFILE,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  const dependencyKeys = validateDependencies(closure.dependencies);
  validateRequiredRoots(closure.requiredRoots, dependencyKeys);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.closureCommitment,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.closureCommitment,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.closureCommitment,
  });

  return createV3DisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      carrierEncodingAccepted: false,
      dependencyCount: closure.dependencies.length,
      durableAvailabilityEstablished: false,
      localResolvabilityEvaluated: false,
      offlineClosureEstablished: false,
      plaintextReleaseEnabled: false,
      requiredRootCount: closure.requiredRoots.length,
      structuralClosureDescriptorValidated: true,
      trustEstablished: false,
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: closure,
  });
}
