import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';
import {
  V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
  V3_COHORT_MERKLE_TREE_PROFILE_ID,
} from '../qcont/cohort-merkle.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  createV3DisabledArchiveObjectResult,
  decodeV3ArchiveObject,
  failV3ArchiveObject,
  requireV3AsciiId,
  requireV3ExactValue,
  requireV3Hex32,
  requireV3Hex64,
  requireV3Integer,
  requireV3TypedReference,
} from './common.js';

export const V3_CUSTODY_COHORT_SCHEMA = 'quantum-vault-custody-cohort/v3';
export const V3_CUSTODY_COHORT_VERSION = 3;
export const V3_CUSTODY_SCHEME_ID = 'dealer-shamir';
export const V3_CUSTODY_INDEX_PROFILE_ID = 'QV-CONTIGUOUS-CAPSULE-INDEX-v1';
export const V3_RECOVERY_SECRET_PROFILE_ID = 'QV-RECOVERY-SECRET-32-v1';
export const V3_CUSTODY_COHORT_MAXIMUM_BYTES = 16_384;
export const V3_CUSTODY_COHORT_MAXIMUM_OUTPUTS = 255;

// These exact spellings identify the proposed-disabled ADR 011 wire profiles.
// Parsing them does not accept ADR 011, enable creation, or establish support.
export const V3_PROPOSED_FRAGMENT_PROFILE_ID =
  'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1';
export const V3_PROPOSED_SHARE_PROFILE_ID =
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
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function validateRootDescriptor(rootDescriptor) {
  requireExactKeys(rootDescriptor, ROOT_DESCRIPTOR_FIELDS);
  requireV3ExactValue(
    rootDescriptor.hashAlgorithmId,
    V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    rootDescriptor.treeProfileId,
    V3_COHORT_MERKLE_TREE_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3Integer(rootDescriptor.leafCount, {
    maximum: V3_CUSTODY_COHORT_MAXIMUM_OUTPUTS,
    minimum: 1,
  });
  requireV3Hex64(rootDescriptor.root);
}

function validateGeometry(cohort) {
  for (const field of ['fragmentCount', 'outputCardinality', 'shareCount']) {
    requireV3Integer(cohort[field], {
      maximum: V3_CUSTODY_COHORT_MAXIMUM_OUTPUTS,
      minimum: 3,
    });
  }
  for (const field of ['fragmentRecoveryCount', 'shareThreshold']) {
    requireV3Integer(cohort[field], { maximum: 254, minimum: 2 });
  }
  requireV3Integer(cohort.shareEpoch, { maximum: 0xffff_ffff, minimum: 0 });
  if (cohort.shareCount !== cohort.fragmentCount
    || cohort.shareCount !== cohort.outputCardinality
    || cohort.shareCount !== cohort.rootDescriptor.leafCount
    || cohort.shareThreshold >= cohort.shareCount
    || cohort.fragmentRecoveryCount >= cohort.fragmentCount) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function validateHolderMode(cohort) {
  const participantSetRef = requireV3TypedReference(
    cohort.participantSetRef,
    'participant-set',
    { nullable: true },
  );
  const ceremonyResultRef = requireV3TypedReference(
    cohort.ceremonyResultRef,
    'custody-ceremony-result',
    { nullable: true },
  );
  if ((participantSetRef === null) !== (ceremonyResultRef === null)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return participantSetRef === null ? 'personal' : 'participant';
}

export function readExploratoryV3CustodyCohort({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: V3_CUSTODY_COHORT_MAXIMUM_BYTES,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const cohort = decoded.value;

  requireV3ExactValue(
    cohort.schema,
    V3_CUSTODY_COHORT_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    cohort.version,
    V3_CUSTODY_COHORT_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3Hex32(cohort.archiveId);
  requireV3Hex32(cohort.distributionNonce);
  requireV3ExactValue(
    cohort.custodySchemeId,
    V3_CUSTODY_SCHEME_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    cohort.indexProfileId,
    V3_CUSTODY_INDEX_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    cohort.recoverySecretProfileId,
    V3_RECOVERY_SECRET_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3AsciiId(cohort.fragmentProfileId);
  requireV3AsciiId(cohort.shareProfileId);
  requireV3ExactValue(
    cohort.fragmentProfileId,
    V3_PROPOSED_FRAGMENT_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    cohort.shareProfileId,
    V3_PROPOSED_SHARE_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3TypedReference(cohort.stateRef, 'archive-state');
  requireV3TypedReference(cohort.recoveryRouteRef, 'recovery-route');
  validateRootDescriptor(cohort.rootDescriptor);
  validateGeometry(cohort);
  const holderMode = validateHolderMode(cohort);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.cohortId,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.cohortId,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.cohortId,
  });
  return createV3DisabledArchiveObjectResult({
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
