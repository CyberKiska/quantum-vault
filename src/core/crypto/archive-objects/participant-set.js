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

export const PARTICIPANT_SET_SCHEMA = 'quantum-vault-participant-set/v3';
export const PARTICIPANT_SET_VERSION = 3;
export const PARTICIPANT_SET_PROFILE_ID = 'QV-PARTICIPANT-SET-v1';
export const PARTICIPANT_ROLE = 'custodian';
export const PARTICIPANT_SET_MAXIMUM_PARTICIPANTS = 255;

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
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
}

function validateParticipants(participants) {
  if (!Array.isArray(participants)
    || participants.length < 1
    || participants.length > PARTICIPANT_SET_MAXIMUM_PARTICIPANTS) {
    failArchiveObject(participants?.length > PARTICIPANT_SET_MAXIMUM_PARTICIPANTS
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  let previousParticipantId = null;
  const authenticationKeyDigests = new Set();
  for (const participant of participants) {
    requireExactKeys(participant, PARTICIPANT_FIELDS);
    requireHex32(participant.participantId);
    requireExactValue(
      participant.role,
      PARTICIPANT_ROLE,
      ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
    );
    const authenticationKeyRef = requireTypedReference(
      participant.authenticationKeyRef,
      'public-key',
    );
    if (previousParticipantId !== null
      && participant.participantId <= previousParticipantId) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    if (authenticationKeyDigests.has(authenticationKeyRef.digestValue)) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
    }
    previousParticipantId = participant.participantId;
    authenticationKeyDigests.add(authenticationKeyRef.digestValue);
  }
}

export function readParticipantSet({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: PARTICIPANT_SET_MAXIMUM_PARTICIPANTS,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 4,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: 128,
    requiredFields: REQUIRED_FIELDS,
  });
  const participantSet = decoded.value;

  requireExactValue(
    participantSet.schema,
    PARTICIPANT_SET_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    participantSet.version,
    PARTICIPANT_SET_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    participantSet.participantSetProfileId,
    PARTICIPANT_SET_PROFILE_ID,
    ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE,
  );
  requireHex32(participantSet.archiveId);
  validateParticipants(participantSet.participants);

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.participantSetId,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.participantSetId,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.participantSetId,
  });

  return createDisabledArchiveObjectResult({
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
