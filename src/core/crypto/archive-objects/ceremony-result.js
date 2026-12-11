import {
  DIGEST_PURPOSES,
  createTypedReference,
  digestHashFrame,
  encodeHashFrame,
} from '../digest-profile.js';
import { DECODER_LIMITS } from '../format/limits.js';
import {
  COHORT_MERKLE_HASH_ALGORITHM_ID,
  COHORT_MERKLE_TREE_PROFILE_ID,
} from '../qcont/cohort-merkle.js';
import {
  PROPOSED_FRAGMENT_PROFILE_ID,
  PROPOSED_SHARE_PROFILE_ID,
  CUSTODY_COHORT_MAXIMUM_OUTPUTS,
  CUSTODY_INDEX_PROFILE_ID,
  CUSTODY_SCHEME_ID,
} from './custody-cohort.js';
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
  requireMember,
  requireTypedReference,
} from './common.js';

export const CEREMONY_RESULT_SCHEMA = 'quantum-vault-custody-ceremony-result/v3';
export const CEREMONY_RESULT_VERSION = 3;
export const CEREMONY_RESULT_PROFILE_ID = 'QV-CUSTODY-CEREMONY-RESULT-v1';
export const CEREMONY_KINDS = Object.freeze([
  'dealer-genesis',
  'state-rebind',
]);

const REQUIRED_FIELDS = Object.freeze([
  'actorAuthenticationKeyRef',
  'archiveId',
  'ceremonyKind',
  'ceremonyResultProfileId',
  'custodySchemeId',
  'distributionNonce',
  'fragmentCount',
  'fragmentProfileId',
  'fragmentRecoveryCount',
  'indexProfileId',
  'outputCardinality',
  'participantSetRef',
  'predecessorCohortRef',
  'predecessorShareEpoch',
  'recoveryRouteRef',
  'rootDescriptor',
  'schema',
  'sessionNonce',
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

function validateRootAndGeometry(result) {
  requireExactKeys(result.rootDescriptor, ROOT_DESCRIPTOR_FIELDS);
  requireExactValue(
    result.rootDescriptor.hashAlgorithmId,
    COHORT_MERKLE_HASH_ALGORITHM_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    result.rootDescriptor.treeProfileId,
    COHORT_MERKLE_TREE_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireHex64(result.rootDescriptor.root);
  requireInteger(result.rootDescriptor.leafCount, {
    maximum: CUSTODY_COHORT_MAXIMUM_OUTPUTS,
    minimum: 1,
  });
  for (const field of ['fragmentCount', 'outputCardinality', 'shareCount']) {
    requireInteger(result[field], {
      maximum: CUSTODY_COHORT_MAXIMUM_OUTPUTS,
      minimum: 3,
    });
  }
  for (const field of ['fragmentRecoveryCount', 'shareThreshold']) {
    requireInteger(result[field], { maximum: 254, minimum: 2 });
  }
  requireInteger(result.shareEpoch, { maximum: 0xffff_ffff, minimum: 0 });
  if (result.shareCount !== result.fragmentCount
    || result.shareCount !== result.outputCardinality
    || result.shareCount !== result.rootDescriptor.leafCount
    || result.shareThreshold >= result.shareCount
    || result.fragmentRecoveryCount >= result.fragmentCount) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function validateCeremonyKind(result) {
  requireMember(
    result.ceremonyKind,
    CEREMONY_KINDS,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  const predecessorRef = requireTypedReference(
    result.predecessorCohortRef,
    'custody-cohort',
    { nullable: true },
  );
  if (result.ceremonyKind === 'dealer-genesis') {
    if (predecessorRef !== null
      || result.predecessorShareEpoch !== null
      || result.shareEpoch !== 0) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    return;
  }
  if (predecessorRef === null || result.predecessorShareEpoch === null) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  requireInteger(result.predecessorShareEpoch, { maximum: 0xffff_ffff, minimum: 0 });
  if (result.shareEpoch !== result.predecessorShareEpoch) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readCeremonyResult({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const result = decoded.value;

  requireExactValue(
    result.schema,
    CEREMONY_RESULT_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    result.version,
    CEREMONY_RESULT_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    result.ceremonyResultProfileId,
    CEREMONY_RESULT_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireHex32(result.archiveId);
  requireHex32(result.distributionNonce);
  requireHex32(result.sessionNonce);
  if (result.distributionNonce === result.sessionNonce) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  requireExactValue(
    result.custodySchemeId,
    CUSTODY_SCHEME_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    result.indexProfileId,
    CUSTODY_INDEX_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireAsciiId(result.fragmentProfileId);
  requireAsciiId(result.shareProfileId);
  requireExactValue(
    result.fragmentProfileId,
    PROPOSED_FRAGMENT_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireExactValue(
    result.shareProfileId,
    PROPOSED_SHARE_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireTypedReference(result.actorAuthenticationKeyRef, 'public-key');
  requireTypedReference(result.participantSetRef, 'participant-set');
  requireTypedReference(result.recoveryRouteRef, 'recovery-route');
  requireTypedReference(result.stateRef, 'archive-state');
  validateRootAndGeometry(result);
  validateCeremonyKind(result);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.ceremonyResultId,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.ceremonyResultId,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.ceremonyResultId,
  });

  return createDisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      actorAuthorizationEstablished: false,
      cohortEqualityEstablished: false,
      externalJoinsEstablished: false,
      recoveryProfilesAccepted: false,
      recoveryProfileStatus: 'adr-011-proposed-disabled-independent-evidence-required',
      sharePreservationEstablished: false,
      signatureVerified: false,
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: result,
  });
}
