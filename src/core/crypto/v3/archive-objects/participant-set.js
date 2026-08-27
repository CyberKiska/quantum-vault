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

export const V3_PARTICIPANT_SET_SCHEMA = 'quantum-vault-participant-set/v3';
export const V3_PARTICIPANT_SET_VERSION = 3;
export const V3_PARTICIPANT_SET_PROFILE_ID = 'QV-PARTICIPANT-SET-v1';
export const V3_PARTICIPANT_ROLE = 'custodian';
export const V3_PARTICIPANT_SET_MAXIMUM_PARTICIPANTS = 255;

const REQUIRED_FIELDS = Object.freeze([
  'archiveId',
  'participantSetProfileId',
  'participants',
  'schema',
  'version',
]);
const PARTICIPANT_FIELDS = Object.freeze([
  'authenticationKeyRef',
  'participantId',
  'role',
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

function validateParticipants(participants) {
  if (!Array.isArray(participants)
    || participants.length < 1
    || participants.length > V3_PARTICIPANT_SET_MAXIMUM_PARTICIPANTS) {
    failV3ArchiveObject(participants?.length > V3_PARTICIPANT_SET_MAXIMUM_PARTICIPANTS
      ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  let previousParticipantId = null;
  const authenticationKeyDigests = new Set();
  for (const participant of participants) {
    requireExactKeys(participant, PARTICIPANT_FIELDS);
    requireV3Hex32(participant.participantId);
    requireV3ExactValue(
      participant.role,
      V3_PARTICIPANT_ROLE,
      V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
    );
    const authenticationKeyRef = requireV3TypedReference(
      participant.authenticationKeyRef,
      'public-key',
    );
    if (previousParticipantId !== null
      && participant.participantId <= previousParticipantId) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    if (authenticationKeyDigests.has(authenticationKeyRef.digestValue)) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    previousParticipantId = participant.participantId;
    authenticationKeyDigests.add(authenticationKeyRef.digestValue);
  }
}

export function readExploratoryV3ParticipantSet({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: V3_PARTICIPANT_SET_MAXIMUM_PARTICIPANTS,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const participantSet = decoded.value;

  requireV3ExactValue(
    participantSet.schema,
    V3_PARTICIPANT_SET_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    participantSet.version,
    V3_PARTICIPANT_SET_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    participantSet.participantSetProfileId,
    V3_PARTICIPANT_SET_PROFILE_ID,
    V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireV3Hex32(participantSet.archiveId);
  validateParticipants(participantSet.participants);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.participantSetId,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.participantSetId,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.participantSetId,
  });

  return createV3DisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      authorityEstablished: false,
      deliveryEstablished: false,
      independenceEstablished: false,
      keyPossessionEstablished: false,
      leafRosterCompletenessEvaluated: false,
      participantCount: participantSet.participants.length,
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: participantSet,
  });
}
