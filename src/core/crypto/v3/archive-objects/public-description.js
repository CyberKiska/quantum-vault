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
} from './common.js';

export const V3_PUBLIC_DESCRIPTION_SCHEMA = 'quantum-vault-public-description/v3';
export const V3_PUBLIC_DESCRIPTION_VERSION = 3;
export const V3_PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS = 256;
export const V3_PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS = 4_096;
export const V3_PUBLIC_DESCRIPTION_MEDIA_TYPE_MAXIMUM_CHARACTERS = 127;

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
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  const characters = [...value].length;
  if (characters < 1 || characters > maximum) {
    failV3ArchiveObject(characters > maximum
      ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function readExploratoryV3PublicDescription({ bytes, digestProvider }) {
  const decoded = decodeV3ArchiveObject(bytes, {
    maximumArrayItems: 0,
    maximumBytes: V3_DECODER_LIMITS.controlObjectMaximumBytes,
    maximumDepth: 1,
    maximumObjectMembers: REQUIRED_FIELDS.length,
    maximumStringUtf8Bytes: V3_PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS * 4,
    requiredFields: REQUIRED_FIELDS,
  });
  const description = decoded.value;
  requireV3ExactValue(
    description.schema,
    V3_PUBLIC_DESCRIPTION_SCHEMA,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    description.version,
    V3_PUBLIC_DESCRIPTION_VERSION,
    V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID,
  );
  requireV3ExactValue(
    description.disclosureAcknowledged,
    true,
    V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID,
  );
  requireBoundedText(description.title, {
    maximum: V3_PUBLIC_DESCRIPTION_TITLE_MAXIMUM_CHARACTERS,
  });
  requireBoundedText(description.description, {
    maximum: V3_PUBLIC_DESCRIPTION_TEXT_MAXIMUM_CHARACTERS,
    nullable: true,
  });
  const mediaTypeHint = requireBoundedText(description.mediaTypeHint, {
    maximum: V3_PUBLIC_DESCRIPTION_MEDIA_TYPE_MAXIMUM_CHARACTERS,
    nullable: true,
  });
  if (mediaTypeHint !== null
    && (mediaTypeHint.length < 3 || !MEDIA_TYPE.test(mediaTypeHint))) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }

  const fields = Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: decoded.canonicalBytes }),
  ]);
  const identityFrame = encodeExploratoryV3HashFrame({
    fields,
    purpose: V3_DIGEST_PURPOSES.publicDescriptionRef,
  });
  const identityDigest = digestExploratoryV3HashFrame({
    digestProvider,
    fields,
    purpose: V3_DIGEST_PURPOSES.publicDescriptionRef,
  });
  const reference = createExploratoryV3TypedReference({
    digest: identityDigest,
    purpose: V3_DIGEST_PURPOSES.publicDescriptionRef,
  });

  return createV3DisabledArchiveObjectResult({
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
