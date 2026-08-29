import {
  V3_DIGEST_PURPOSES,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  encodeExploratoryV3HashFrame,
} from '../digest-profile.js';
import { V3_DECODER_LIMITS } from '../format/limits.js';
import {
  V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
  V3_COHORT_MERKLE_TREE_PROFILE_ID,
} from '../qcont/cohort-merkle.js';
import {
  V3_PROPOSED_FRAGMENT_PROFILE_ID,
  V3_PROPOSED_SHARE_PROFILE_ID,
  V3_CUSTODY_COHORT_MAXIMUM_OUTPUTS,
  V3_CUSTODY_INDEX_PROFILE_ID,
  V3_CUSTODY_SCHEME_ID,
} from './custody-cohort.js';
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
  requireV3Member,
  requireV3TypedReference,
} from './common.js';

export const V3_CEREMONY_RESULT_SCHEMA = 'quantum-vault-custody-ceremony-result/v3';
export const V3_CEREMONY_RESULT_VERSION = 3;
export const V3_CEREMONY_RESULT_PROFILE_ID = 'QV-CUSTODY-CEREMONY-RESULT-v1';
export const V3_CEREMONY_KINDS = Object.freeze([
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
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function validateRootAndGeometry(result) {
  requireExactKeys(result.rootDescriptor, ROOT_DESCRIPTOR_FIELDS);
  requireV3ExactValue(
    result.rootDescriptor.hashAlgorithmId,
    V3_COHORT_MERKLE_HASH_ALGORITHM_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    result.rootDescriptor.treeProfileId,
    V3_COHORT_MERKLE_TREE_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3Hex64(result.rootDescriptor.root);
  requireV3Integer(result.rootDescriptor.leafCount, {
    maximum: V3_CUSTODY_COHORT_MAXIMUM_OUTPUTS,
    minimum: 1,
  });
  for (const field of ['fragmentCount', 'outputCardinality', 'shareCount']) {
    requireV3Integer(result[field], {
      maximum: V3_CUSTODY_COHORT_MAXIMUM_OUTPUTS,
      minimum: 3,
    });
  }
  for (const field of ['fragmentRecoveryCount', 'shareThreshold']) {
    requireV3Integer(result[field], { maximum: 254, minimum: 2 });
  }
  requireV3Integer(result.shareEpoch, { maximum: 0xffff_ffff, minimum: 0 });
  if (result.shareCount !== result.fragmentCount
    || result.shareCount !== result.outputCardinality
    || result.shareCount !== result.rootDescriptor.leafCount
    || result.shareThreshold >= result.shareCount
    || result.fragmentRecoveryCount >= result.fragmentCount) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

function validateCeremonyKind(result) {
  requireV3Member(
    result.ceremonyKind,
    V3_CEREMONY_KINDS,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  const predecessorRef = requireV3TypedReference(
    result.predecessorCohortRef,
    'custody-cohort',
    { nullable: true },
  );
  if (result.ceremonyKind === 'dealer-genesis') {
    if (predecessorRef !== null
      || result.predecessorShareEpoch !== null
      || result.shareEpoch !== 0) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    return;
  }
  if (predecessorRef === null || result.predecessorShareEpoch === null) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  requireV3Integer(result.predecessorShareEpoch, { maximum: 0xffff_ffff, minimum: 0 });
  if (result.shareEpoch !== result.predecessorShareEpoch) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
}

export function readExploratoryV3CeremonyResult({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const result = decoded.value;

  requireV3ExactValue(
    result.schema,
    V3_CEREMONY_RESULT_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    result.version,
    V3_CEREMONY_RESULT_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    result.ceremonyResultProfileId,
    V3_CEREMONY_RESULT_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3Hex32(result.archiveId);
  requireV3Hex32(result.distributionNonce);
  requireV3Hex32(result.sessionNonce);
  if (result.distributionNonce === result.sessionNonce) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  requireV3ExactValue(
    result.custodySchemeId,
    V3_CUSTODY_SCHEME_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    result.indexProfileId,
    V3_CUSTODY_INDEX_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3AsciiId(result.fragmentProfileId);
  requireV3AsciiId(result.shareProfileId);
  requireV3ExactValue(
    result.fragmentProfileId,
    V3_PROPOSED_FRAGMENT_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3ExactValue(
    result.shareProfileId,
    V3_PROPOSED_SHARE_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3TypedReference(result.actorAuthenticationKeyRef, 'public-key');
  requireV3TypedReference(result.participantSetRef, 'participant-set');
  requireV3TypedReference(result.recoveryRouteRef, 'recovery-route');
  requireV3TypedReference(result.stateRef, 'archive-state');
  validateRootAndGeometry(result);
  validateCeremonyKind(result);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.ceremonyResultId,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.ceremonyResultId,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.ceremonyResultId,
  });

  return createV3DisabledArchiveObjectResult({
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
