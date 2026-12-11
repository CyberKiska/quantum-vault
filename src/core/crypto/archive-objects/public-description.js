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
} from './common.js';

export const PUBLIC_DESCRIPTION_SCHEMA = 'quantum-vault-public-description/v3';
export const PUBLIC_DESCRIPTION_VERSION = 3;
export const PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS = 256;
export const PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS = 4_096;
export const PUBLIC_DESCRIPTION_MEDIA_TYPE_MAXIMUM_CHARACTERS = 127;

const REQUIRED_FIELDS = Object.freeze([
  'description',
  'disclosureAcknowledged',
  'mediaTypeHint',
  'schema',
  'title',
  'version',
]);
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;

function requireBoundedText(value, { maximum, nullable = false }) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string') {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const characters = [...value].length;
  if (characters < 1 || characters > maximum) {
    failArchiveObject(characters > maximum
      ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function readPublicDescription({ bytes, digestProvider }) {
  const decoded = decodeArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 1,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS * 4,
    requiredFields: REQUIRED_FIELDS,
  });
  const description = decoded.value;
  requireExactValue(
    description.schema,
    PUBLIC_DESCRIPTION_SCHEMA,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    description.version,
    PUBLIC_DESCRIPTION_VERSION,
    ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireExactValue(
    description.disclosureAcknowledged,
    true,
    ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID,
  );
  requireBoundedText(description.title, {
    maximum: PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS,
  });
  requireBoundedText(description.description, {
    maximum: PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS,
    nullable: true,
  });
  const mediaTypeHint = requireBoundedText(description.mediaTypeHint, {
    maximum: PUBLIC_DESCRIPTION_MEDIA_TYPE_MAXIMUM_CHARACTERS,
    nullable: true,
  });
  if (mediaTypeHint !== null
    && (mediaTypeHint.length < 3 || !MEDIA_TYPE.test(mediaTypeHint))) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeHashFrame({
    fields,
    purpose: DIGEST_PURPOSES.publicDescriptionRef,
  });
  const identityDigest = digestHashFrame({
    digestProvider,
    fields,
    purpose: DIGEST_PURPOSES.publicDescriptionRef,
  });
  const reference = createTypedReference({
    digest: identityDigest,
    purpose: DIGEST_PURPOSES.publicDescriptionRef,
  });

  return createDisabledArchiveObjectResult({
    canonicalBytes: decoded.canonicalBytes,
    details: {
      exportConfirmed: false,
      renderingSafetyEstablished: false,
      sourceMetadataInferred: false,
    },
    identityDigest,
    identityFrame,
    metrics: decoded.metrics,
    reference,
    value: description,
  });
}
