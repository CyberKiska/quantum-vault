import {
  DIGEST_PURPOSES,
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
  requireExactValue,
  requireHex32,
  requireTypedReference,
} from './common.js';

export const RECOVERY_CLOSURE_SCHEMA = 'quantum-vault-recovery-closure/v3';
export const RECOVERY_CLOSURE_VERSION = 3;
export const RECOVERY_CLOSURE_PROFILE =
  'QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2';
export const RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES = 4_096;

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
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function validateDependencies(dependencies) {
  if (!Array.isArray(dependencies)
    || dependencies.length < 1
    || dependencies.length > RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES) {
    failArchiveObject(dependencies?.length > RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const keys = new Set();
  let previous = null;
  for (const dependency of dependencies) {
    const normalized = requireTypedReference(dependency, dependency?.objectType);
    if (['archive-package-snapshot', 'recovery-closure',
      'representation-manifest', 'representation-entry'].includes(normalized.objectType)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    const key = referenceKey(normalized);
    if (keys.has(key) || (previous !== null && key <= previous)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    keys.add(key);
    previous = key;
  }
  return keys;
}

function validateRequiredRoots(requiredRoots, dependencyKeys) {
  if (!Array.isArray(requiredRoots)
    || requiredRoots.length !== REQUIRED_ROOT_ROLES.length) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  for (let index = 0; index < REQUIRED_ROOT_ROLES.length; index += 1) {
    const root = requiredRoots[index];
    requireExactKeys(root, ROOT_FIELDS);
    const expectedRole = REQUIRED_ROOT_ROLES[index];
    requireExactValue(
      root.role,
      expectedRole,
      ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID,
    );
    const reference = requireTypedReference(
      root.reference,
      REQUIRED_ROOT_TYPES[expectedRole],
    );
    if (!dependencyKeys.has(referenceKey(reference))) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
  }
}

export function readRecoveryClosure({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: RECOVERY_CLOSURE_MAXIMUM_DEPENDENCIES,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const closure = decoded.value;
  requireExactValue(
    closure.schema,
    RECOVERY_CLOSURE_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    closure.version,
    RECOVERY_CLOSURE_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireHex32(closure.archiveId);
  requireExactValue(
    closure.closureProfileId,
    RECOVERY_CLOSURE_PROFILE,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  const dependencyKeys = validateDependencies(closure.dependencies);
  validateRequiredRoots(closure.requiredRoots, dependencyKeys);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.closureCommitment,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.closureCommitment,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.closureCommitment,
  });

  return createDisabledArchiveObjectResult({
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
