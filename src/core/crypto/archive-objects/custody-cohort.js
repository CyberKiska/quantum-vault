import {
  DIGEST_PURPOSES,
  createTypedReference,
  digestHashFrame,
  encodeHashFrame,
} from '../digest-profile.js';
import {
  COHORT_MERKLE_HASH_ALGORITHM_ID,
  COHORT_MERKLE_TREE_PROFILE_ID,
} from '../qcont/cohort-merkle.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  createDisabledArchiveObjectResult,
  decodeArchiveObject,
  failArchiveObject,
  requireAsciiId,
  requireExactValue,
  requireHex32,
  requireHex64,
  requireInteger,
  requireTypedReference,
} from './common.js';

export const CUSTODY_COHORT_SCHEMA = 'quantum-vault-custody-cohort/v3';
export const CUSTODY_COHORT_VERSION = 3;
export const CUSTODY_SCHEME_ID = 'dealer-shamir';
export const CUSTODY_INDEX_PROFILE_ID = 'QV-CONTIGUOUS-CAPSULE-INDEX-v1';
export const RECOVERY_SECRET_PROFILE_ID = 'QV-RECOVERY-SECRET-32-v1';
export const CUSTODY_COHORT_MAXIMUM_BYTES = 16_384;
export const CUSTODY_COHORT_MAXIMUM_OUTPUTS = 255;

// These exact spellings identify the proposed-disabled ADR 011 wire profiles.
// Parsing them does not accept ADR 011, enable creation, or establish support.
export const PROPOSED_FRAGMENT_PROFILE_ID =
  'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1';
export const PROPOSED_SHARE_PROFILE_ID =
  'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1';

const REQUIRED_FIELDS = Object.freeze([
  'archiveId',
  'ceremonyResultRef',
  'custodySchemeId',
  'distributionNonce',
  'fragmentCount',
  'fragmentProfileId',
  'fragmentRecoveryCount',
  'indexProfileId',
  'outputCardinality',
  'participantSetRef',
  'recoveryRouteRef',
  'recoverySecretProfileId',
  'rootDescriptor',
  'schema',
  'shareCount',
  'shareEpoch',
  'shareProfileId',
  'shareThreshold',
  'stateRef',
  'version',
]);
const ROOT_DESCRIPTOR_FIELDS = Object.freeze([
  'hashAlgorithmId',
  'leafCount',
  'root',
  'treeProfileId',
]);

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

function validateRootDescriptor(rootDescriptor) {
  requireExactKeys(rootDescriptor, ROOT_DESCRIPTOR_FIELDS);
  requireExactValue(
    rootDescriptor.hashAlgorithmId,
    COHORT_MERKLE_HASH_ALGORITHM_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    rootDescriptor.treeProfileId,
    COHORT_MERKLE_TREE_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireInteger(rootDescriptor.leafCount, {
    maximum: CUSTODY_COHORT_MAXIMUM_OUTPUTS,
    minimum: 1,
  });
  requireHex64(rootDescriptor.root);
}

function validateGeometry(cohort) {
  for (const field of ['fragmentCount', 'outputCardinality', 'shareCount']) {
    requireInteger(cohort[field], {
      maximum: CUSTODY_COHORT_MAXIMUM_OUTPUTS,
      minimum: 3,
    });
  }
  for (const field of ['fragmentRecoveryCount', 'shareThreshold']) {
    requireInteger(cohort[field], { maximum: 254, minimum: 2 });
  }
  requireInteger(cohort.shareEpoch, { maximum: 0xffff_ffff, minimum: 0 });
  if (cohort.shareCount !== cohort.fragmentCount
    || cohort.shareCount !== cohort.outputCardinality
    || cohort.shareCount !== cohort.rootDescriptor.leafCount
    || cohort.shareThreshold >= cohort.shareCount
    || cohort.fragmentRecoveryCount >= cohort.fragmentCount) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function validateHolderMode(cohort) {
  const participantSetRef = requireTypedReference(
    cohort.participantSetRef,
    'participant-set',
    { nullable: true },
  );
  const ceremonyResultRef = requireTypedReference(
    cohort.ceremonyResultRef,
    'custody-ceremony-result',
    { nullable: true },
  );
  if ((participantSetRef === null) !== (ceremonyResultRef === null)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return participantSetRef === null ? 'personal' : 'participant';
}

export function readCustodyCohort({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: CUSTODY_COHORT_MAXIMUM_BYTES,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const cohort = decoded.value;

  requireExactValue(
    cohort.schema,
    CUSTODY_COHORT_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    cohort.version,
    CUSTODY_COHORT_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireHex32(cohort.archiveId);
  requireHex32(cohort.distributionNonce);
  requireExactValue(
    cohort.custodySchemeId,
    CUSTODY_SCHEME_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    cohort.indexProfileId,
    CUSTODY_INDEX_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    cohort.recoverySecretProfileId,
    RECOVERY_SECRET_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireAsciiId(cohort.fragmentProfileId);
  requireAsciiId(cohort.shareProfileId);
  requireExactValue(
    cohort.fragmentProfileId,
    PROPOSED_FRAGMENT_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    cohort.shareProfileId,
    PROPOSED_SHARE_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireTypedReference(cohort.stateRef, 'archive-state');
  requireTypedReference(cohort.recoveryRouteRef, 'recovery-route');
  validateRootDescriptor(cohort.rootDescriptor);
  validateGeometry(cohort);
  const holderMode = validateHolderMode(cohort);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.cohortId,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.cohortId,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.cohortId,
  });
  return createDisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      externalJoinsEstablished: false,
      holderMode,
      recoveryProfilesAccepted: false,
      recoveryProfileStatus: 'adr-011-proposed-disabled-independent-evidence-required',
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: cohort,
  });
}
