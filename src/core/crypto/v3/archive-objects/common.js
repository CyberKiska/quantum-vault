import {
  V3_DIGEST_ERROR_CODES,
  V3DigestProfileError,
  validateV3TypedReference,
} from '../digest-profile.js';
import {
  assertV3ClosedObject,
  decodeV3CanonicalJson,
} from '../format/canonical-json.js';
import {
  V3_DECODER_ERROR_CODES,
  V3DecoderError,
} from '../format/errors.js';

export const V3_ARCHIVE_OBJECT_STATUS = 'exploratory-disabled';

export const V3_ARCHIVE_OBJECT_ERROR_CODES = Object.freeze({
  FORMAT_INVALID: 'archive-object-format-invalid',
  RELATIONSHIP_INVALID: 'archive-object-relationship-invalid',
  RESOURCE_LIMIT: 'archive-object-resource-limit',
  UNSUPPORTED_PROFILE: 'archive-object-profile-unsupported',
  UNSUPPORTED_SUITE: 'archive-object-suite-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID]: 'V3 archive object format is invalid',
  [V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID]: 'V3 archive object relationship is invalid',
  [V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT]: 'V3 archive object resource limit exceeded',
  [V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE]: 'V3 archive object profile is unsupported',
  [V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 archive object suite is unsupported',
});

const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const LOWER_HEX_32 = /^[0-9a-f]{64}$/;
const LOWER_HEX_64 = /^[0-9a-f]{128}$/;
const textEncoder = new TextEncoder();

export class V3ArchiveObjectError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 archive object error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'V3ArchiveObjectError';
    this.code = code;
  }
}

export function failV3ArchiveObject(code) {
  throw new V3ArchiveObjectError(code);
}

export function decodeV3ArchiveObject(bytes, {
  maximumArrayItems,
  maximumBytes,
  maximumDepth,
  maximumObjectMembers,
  maximumStringUtf8Bytes,
  requiredFields,
}) {
  try {
    const decoded = decodeV3CanonicalJson(bytes, {
      maximumArrayItems,
      maximumBytes,
      maximumDepth,
      maximumObjectMembers,
      maximumStringUtf8Bytes,
    });
    assertV3ClosedObject(decoded.value, { required: requiredFields });
    return decoded;
  } catch (error) {
    if (error instanceof V3DecoderError) {
      failV3ArchiveObject(error.code === V3_DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
        : V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    if (error instanceof TypeError) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
}

export function requireV3ExactValue(actual, expected, code) {
  if (actual !== expected) failV3ArchiveObject(code);
  return actual;
}

export function requireV3Member(actual, permitted, code) {
  if (!permitted.includes(actual)) failV3ArchiveObject(code);
  return actual;
}

export function requireV3Hex32(value) {
  if (typeof value !== 'string' || !LOWER_HEX_32.test(value)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireV3Hex64(value) {
  if (typeof value !== 'string' || !LOWER_HEX_64.test(value)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireV3LowerHex(value, bytes) {
  if (!Number.isSafeInteger(bytes)
    || bytes < 1
    || typeof value !== 'string'
    || value.length !== bytes * 2
    || !/^[0-9a-f]+$/.test(value)) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireV3AsciiId(value) {
  if (typeof value !== 'string'
    || !ASCII_ID.test(value)
    || textEncoder.encode(value).byteLength > 128) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireV3Integer(value, { maximum, minimum }) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireV3TypedReference(reference, objectType, { nullable = false } = {}) {
  if (nullable && reference === null) return null;
  let normalized;
  try {
    normalized = validateV3TypedReference(reference);
  } catch (error) {
    if (error instanceof V3DigestProfileError
      && error.code === V3_DIGEST_ERROR_CODES.INVALID_REFERENCE) {
      failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
  if (normalized.objectType !== objectType) {
    failV3ArchiveObject(V3_ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return normalized;
}

export function createV3DisabledArchiveObjectResult({
  canonicalBytes,
  details = {},
  identityDigest,
  identityFrame,
  metrics,
  reference,
  value,
}) {
  const canonicalSnapshot = Uint8Array.from(canonicalBytes);
  const digestSnapshot = Uint8Array.from(identityDigest);
  const frameSnapshot = Uint8Array.from(identityFrame);
  return Object.freeze({
    ...details,
    get canonicalBytes() { return Uint8Array.from(canonicalSnapshot); },
    conformingBytesEnabled: false,
    get identityDigestBytes() { return Uint8Array.from(digestSnapshot); },
    get identityFrameBytes() { return Uint8Array.from(frameSnapshot); },
    metrics,
    operationallyEnabled: false,
    productionEligible: false,
    reference,
    releaseEligible: false,
    status: V3_ARCHIVE_OBJECT_STATUS,
    value,
  });
}

export function createV3DisabledParsedObjectResult({ canonicalBytes, details = {}, metrics, value }) {
  const canonicalSnapshot = Uint8Array.from(canonicalBytes);
  return Object.freeze({
    ...details,
    get canonicalBytes() { return Uint8Array.from(canonicalSnapshot); },
    conformingBytesEnabled: false,
    metrics,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_ARCHIVE_OBJECT_STATUS,
    value,
  });
}

export function createV3DisabledFramedDigestResult({
  canonicalBytes,
  details = {},
  digestBytes,
  digestReference,
  frameBytes,
  metrics,
  value,
}) {
  const canonicalSnapshot = Uint8Array.from(canonicalBytes);
  const digestSnapshot = Uint8Array.from(digestBytes);
  const frameSnapshot = Uint8Array.from(frameBytes);
  return Object.freeze({
    ...details,
    get canonicalBytes() { return Uint8Array.from(canonicalSnapshot); },
    conformingBytesEnabled: false,
    get digestBytes() { return Uint8Array.from(digestSnapshot); },
    digestReference,
    get frameBytes() { return Uint8Array.from(frameSnapshot); },
    metrics,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_ARCHIVE_OBJECT_STATUS,
    value,
  });
}
