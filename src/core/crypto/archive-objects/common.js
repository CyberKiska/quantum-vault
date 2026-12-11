import {
  DIGEST_ERROR_CODES,
  DigestProfileError,
  validateTypedReference,
} from '../digest-profile.js';
import {
  assertClosedObject,
  decodeCanonicalJson,
} from '../format/canonical-json.js';
import {
  DECODER_ERROR_CODES,
  DecoderError,
} from '../format/errors.js';

export const ARCHIVE_OBJECT_STATUS = 'exploratory-disabled';

export const ARCHIVE_OBJECT_ERROR_CODES = Object.freeze({
  FORMAT_INVALID: 'archive-object-format-invalid',
  RELATIONSHIP_INVALID: 'archive-object-relationship-invalid',
  RESOURCE_LIMIT: 'archive-object-resource-limit',
  UNSUPPORTED_PROFILE: 'archive-object-profile-unsupported',
  UNSUPPORTED_SUITE: 'archive-object-suite-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID]: 'V3 archive object format is invalid',
  [ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID]: 'V3 archive object relationship is invalid',
  [ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT]: 'V3 archive object resource limit exceeded',
  [ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_PROFILE]: 'V3 archive object profile is unsupported',
  [ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 archive object suite is unsupported',
});

const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const LOWER_HEX_32 = /^[0-9a-f]{64}$/;
const LOWER_HEX_64 = /^[0-9a-f]{128}$/;
const textEncoder = new TextEncoder();

export class ArchiveObjectError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) {
      throw new TypeError('unknown V3 archive object error code');
    }
    super(ERROR_MESSAGES[code]);
    this.name = 'ArchiveObjectError';
    this.code = code;
  }
}

export function failArchiveObject(code) {
  throw new ArchiveObjectError(code);
}

export function decodeArchiveObject(bytes, {
  maximumArrayItems,
  maximumBytes,
  maximumDepth,
  maximumObjectMembers,
  maximumStringUtf8Bytes,
  requiredFields,
}) {
  try {
    const decoded = decodeCanonicalJson(bytes, {
      maximumArrayItems,
      maximumBytes,
      maximumDepth,
      maximumObjectMembers,
      maximumStringUtf8Bytes,
    });
    assertClosedObject(decoded.value, { required: requiredFields });
    return decoded;
  } catch (error) {
    if (error instanceof DecoderError) {
      failArchiveObject(error.code === DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
        : ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    if (error instanceof TypeError) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
}

export function requireExactValue(actual, expected, code) {
  if (actual !== expected) failArchiveObject(code);
  return actual;
}

export function requireMember(actual, permitted, code) {
  if (!permitted.includes(actual)) failArchiveObject(code);
  return actual;
}

export function requireHex32(value) {
  if (typeof value !== 'string' || !LOWER_HEX_32.test(value)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireHex64(value) {
  if (typeof value !== 'string' || !LOWER_HEX_64.test(value)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireLowerHex(value, bytes) {
  if (!Number.isSafeInteger(bytes)
    || bytes < 1
    || typeof value !== 'string'
    || value.length !== bytes * 2
    || !/^[0-9a-f]+$/.test(value)) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireAsciiId(value) {
  if (typeof value !== 'string'
    || !ASCII_ID.test(value)
    || textEncoder.encode(value).byteLength > 128) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireInteger(value, { maximum, minimum }) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function requireTypedReference(reference, objectType, { nullable = false } = {}) {
  if (nullable && reference === null) return null;
  let normalized;
  try {
    normalized = validateTypedReference(reference);
  } catch (error) {
    if (error instanceof DigestProfileError
      && error.code === DIGEST_ERROR_CODES.INVALID_REFERENCE) {
      failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
  if (normalized.objectType !== objectType) {
    failArchiveObject(ARCHIVE_OBJECT_ERROR_CODES.RELATIONSHIP_INVALID);
  }
  return normalized;
}

export function createDisabledArchiveObjectResult({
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
    status: ARCHIVE_OBJECT_STATUS,
    value,
  });
}

export function createDisabledParsedObjectResult({ canonicalBytes, details = {}, metrics, value }) {
  const canonicalSnapshot = Uint8Array.from(canonicalBytes);
  return Object.freeze({
    ...details,
    get canonicalBytes() { return Uint8Array.from(canonicalSnapshot); },
    conformingBytesEnabled: false,
    metrics,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: ARCHIVE_OBJECT_STATUS,
    value,
  });
}

export function createDisabledFramedDigestResult({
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
    status: ARCHIVE_OBJECT_STATUS,
    value,
  });
}
