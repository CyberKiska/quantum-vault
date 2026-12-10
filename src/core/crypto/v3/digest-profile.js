import {
  V3_CORE_DIGEST_ALGORITHM_ID,
  V3_CORE_DIGEST_BYTES,
  V3_CRITICAL_ASCII_ID_MAXIMUM_BYTES,
  V3_FORMAT_GENERATION,
  V3_HASH_FRAME_CONTROL_MAXIMUM_BYTES,
  V3_HASH_FRAME_MAXIMUM_FIELDS,
  V3_HASH_FRAME_PROFILE_ID,
} from '../constants.js';
import { fromHex, timingSafeEqual, toHex } from '../bytes.js';
import { canonicalizeJsonToBytes } from '../manifest/jcs.js';
import { parseJsonBytesStrict } from '../manifest/strict-json.js';
import {
  V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES,
  V3_SHA3_512_STREAM_MAXIMUM_BYTES,
  V3_SHA3_512_UPDATE_MAXIMUM_BYTES,
  assertV3ExploratoryDigestProvider,
} from './providers/digest-operation.js';

export const V3_DIGEST_PROFILE_STATUS = 'exploratory-disabled';
export const V3_HASH_FRAME_MAGIC = Object.freeze([0x51, 0x56, 0x48, 0x46]);
export const V3_HASH_FRAME_VERSION = 1;
export const V3_HASH_FRAME_COOPERATIVE_YIELD_MAXIMUM_BYTES = 4 * 1024 * 1024;

export const V3_DIGEST_ERROR_CODES = Object.freeze({
  CANCELLED: 'digest-cancelled',
  INVALID_FRAME: 'digest-frame-invalid',
  INVALID_REFERENCE: 'digest-reference-invalid',
  RESOURCE_LIMIT: 'digest-resource-limit',
  UNSUPPORTED_PURPOSE: 'digest-purpose-unsupported',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_DIGEST_ERROR_CODES.CANCELLED]: 'V3 digest work was cancelled',
  [V3_DIGEST_ERROR_CODES.INVALID_FRAME]: 'V3 digest frame is invalid',
  [V3_DIGEST_ERROR_CODES.INVALID_REFERENCE]: 'V3 typed reference is invalid',
  [V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT]: 'V3 digest resource limit exceeded',
  [V3_DIGEST_ERROR_CODES.UNSUPPORTED_PURPOSE]: 'V3 digest purpose is unsupported',
});

const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const LOWER_HEX_64 = /^[0-9a-f]{128}$/;
const U64_MAXIMUM = 0xffff_ffff_ffff_ffffn;
const TYPE_CODES = Object.freeze({
  OCTETS: 0x01,
  ASCII_ID: 0x02,
  UINT64: 0x03,
  BOOLEAN: 0x04,
  NULL: 0x05,
  CANONICAL_JCS: 0x06,
});
const textEncoder = new TextEncoder();

export class V3DigestProfileError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 digest error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'V3DigestProfileError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3DigestProfileError(code);
}

function field(id, type, { required = true } = {}) {
  return Object.freeze({ id, required, type });
}

function purpose(key, purposeId, objectType, fields, eligibility = 'proposed-disabled') {
  return Object.freeze({
    eligibility,
    fields: fields === null ? null : Object.freeze(fields),
    key,
    objectType,
    purposeId,
    referenceEligible: fields !== null && eligibility === 'proposed-disabled',
  });
}

// This closed registry mirrors the active and reserved rows in
// docs/schema/v3/registry/preimages.json. Callers receive named descriptors,
// never a free-form purpose string.
export const V3_DIGEST_PURPOSES = Object.freeze({
  buildArtifactId: purpose('buildArtifactId', 'build-artifact-id/v1', 'build-artifact', [field(1, 'ASCII_ID'), field(2, 'OCTETS')]),
  ceremonyResultId: purpose('ceremonyResultId', 'custody-ceremony-result-id/v1', 'custody-ceremony-result', [field(1, 'CANONICAL_JCS')]),
  closureCommitment: purpose('closureCommitment', 'recovery-closure-id/v1', 'recovery-closure', [field(1, 'CANONICAL_JCS')]),
  cohortId: purpose('cohortId', 'custody-cohort-id/v1', 'custody-cohort', [field(1, 'CANONICAL_JCS')]),
  continuityId: purpose('continuityId', 'continuity-id/v1', 'continuity-statement', null, 'reserved-disabled'),
  envelopeId: purpose('envelopeId', 'envelope-id/v1', 'envelope', [field(1, 'ASCII_ID'), field(2, 'OCTETS')]),
  fragmentCommitment: purpose('fragmentCommitment', 'payload-fragment-commitment/v1', 'payload-fragment', [field(1, 'ASCII_ID'), field(2, 'UINT64'), field(3, 'UINT64'), field(4, 'OCTETS')]),
  merkleLeafHash: purpose('merkleLeafHash', 'cohort-merkle-leaf/v1', 'cohort-merkle-leaf', [field(1, 'OCTETS'), field(2, 'CANONICAL_JCS')]),
  merkleNodeHash: purpose('merkleNodeHash', 'cohort-merkle-node/v1', 'cohort-merkle-node', [field(1, 'OCTETS'), field(2, 'OCTETS'), field(3, 'OCTETS')]),
  merkleRoot: purpose('merkleRoot', 'cohort-merkle-root/v1', 'cohort-merkle-root', [field(1, 'ASCII_ID'), field(2, 'ASCII_ID'), field(3, 'UINT64'), field(4, 'OCTETS')]),
  packageObjectId: purpose('packageObjectId', 'package-object-id/v1', 'package-object', [field(1, 'ASCII_ID'), field(2, 'CANONICAL_JCS')]),
  packageSnapshotId: purpose('packageSnapshotId', 'package-snapshot-id/v1', 'archive-package-snapshot', [field(1, 'CANONICAL_JCS')]),
  participantSetId: purpose('participantSetId', 'participant-set-id/v1', 'participant-set', [field(1, 'CANONICAL_JCS')]),
  payloadId: purpose('payloadId', 'payload-id/v1', 'immutable-payload', [field(1, 'ASCII_ID'), field(2, 'OCTETS')]),
  publicDescriptionRef: purpose('publicDescriptionRef', 'public-description-id/v1', 'public-description', [field(1, 'CANONICAL_JCS')]),
  publicKeyRef: purpose('publicKeyRef', 'public-key-reference/v1', 'public-key', [field(1, 'ASCII_ID'), field(2, 'ASCII_ID'), field(3, 'ASCII_ID'), field(4, 'OCTETS')]),
  recoveryRouteId: purpose('recoveryRouteId', 'recovery-route-id/v1', 'recovery-route', [field(1, 'CANONICAL_JCS')]),
  representationEntryId: purpose('representationEntryId', 'representation-entry-id/v1', 'representation-entry', [field(1, 'ASCII_ID'), field(2, 'UINT64'), field(3, 'OCTETS')]),
  representationManifestRef: purpose('representationManifestRef', 'representation-manifest-commitment/v1', 'representation-manifest', [field(1, 'ASCII_ID'), field(2, 'OCTETS'), field(3, 'CANONICAL_JCS')]),
  shareCommitment: purpose('shareCommitment', 'recovery-share-commitment/v1', 'recovery-share', [field(1, 'ASCII_ID'), field(2, 'UINT64'), field(3, 'UINT64'), field(4, 'OCTETS')]),
  signatureRequestMatchingDigest: purpose('signatureRequestMatchingDigest', 'signature-request-match/v1', 'signature-request-match', [field(1, 'ASCII_ID'), field(2, 'CANONICAL_JCS')]),
  sourceEvidenceId: purpose('sourceEvidenceId', 'source-evidence-id/v1', 'source-evidence', null, 'reserved-disabled'),
  stateId: purpose('stateId', 'archive-state-id/v1', 'archive-state', [field(1, 'CANONICAL_JCS')]),
});

// Closed non-reference purpose used only to exercise every base framing type
// and optional/absent distinction. It cannot produce a TypedReference.
export const V3_DIGEST_PROFILE_SELF_TEST_PURPOSE = Object.freeze({
  eligibility: 'self-test-only',
  fields: Object.freeze([
    field(1, 'OCTETS'),
    field(2, 'ASCII_ID'),
    field(3, 'UINT64'),
    field(4, 'BOOLEAN'),
    field(5, 'NULL'),
    field(6, 'OCTETS', { required: false }),
  ]),
  key: 'digestProfileSelfTest',
  objectType: null,
  purposeId: 'digest-profile-self-test/v1',
  referenceEligible: false,
});

const PURPOSES_BY_KEY = new Map(Object.entries(V3_DIGEST_PURPOSES));

function assertPurpose(candidate, { allowSelfTest = false, requireReference = false } = {}) {
  const registered = candidate && PURPOSES_BY_KEY.get(candidate.key);
  const valid = registered === candidate
    || (allowSelfTest && candidate === V3_DIGEST_PROFILE_SELF_TEST_PURPOSE);
  if (!valid || candidate.fields === null || (requireReference && !candidate.referenceEligible)) {
    fail(V3_DIGEST_ERROR_CODES.UNSUPPORTED_PURPOSE);
  }
  return candidate;
}

function exactKeys(value, expected, code = V3_DIGEST_ERROR_CODES.INVALID_FRAME) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(code);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) fail(code);
}

function assertNotCancelled(signal) {
  if (signal?.aborted === true) fail(V3_DIGEST_ERROR_CODES.CANCELLED);
}

function u16(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff) {
    fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  return new Uint8Array([value >>> 8, value & 0xff]);
}

function u64(value) {
  let integer;
  if (typeof value === 'bigint') integer = value;
  else if (Number.isSafeInteger(value) && value >= 0) integer = BigInt(value);
  else fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  if (integer < 0n || integer > U64_MAXIMUM) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  const output = new Uint8Array(8);
  for (let index = 7; index >= 0; index -= 1) {
    output[index] = Number(integer & 0xffn);
    integer >>= 8n;
  }
  return output;
}

function asciiIdBytes(value) {
  if (typeof value !== 'string' || !ASCII_ID.test(value)) {
    fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  const bytes = textEncoder.encode(value);
  if (bytes.byteLength < 1 || bytes.byteLength > V3_CRITICAL_ASCII_ID_MAXIMUM_BYTES
    || [...bytes].some((byte) => byte > 0x7f)) {
    fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  return bytes;
}

function lp16Ascii(value) {
  const bytes = asciiIdBytes(value);
  return [u16(bytes.byteLength), bytes];
}

function encodeCanonicalJcs(value) {
  if (!(value instanceof Uint8Array)
    || value.byteLength > V3_HASH_FRAME_CONTROL_MAXIMUM_BYTES) {
    fail(V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT);
  }
  let parsed;
  try {
    parsed = parseJsonBytesStrict(value, { maxDepth: 24 });
  } catch {
    fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  let canonical;
  try {
    canonical = canonicalizeJsonToBytes(parsed);
  } catch {
    fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  if (!timingSafeEqual(canonical, value)) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  return value;
}

function encodeInlineValue(type, value) {
  switch (type) {
    case 'OCTETS':
      if (!(value instanceof Uint8Array)) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
      return value;
    case 'ASCII_ID':
      return asciiIdBytes(value);
    case 'UINT64':
      return u64(value);
    case 'BOOLEAN':
      if (typeof value !== 'boolean') fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
      return new Uint8Array([value ? 1 : 0]);
    case 'NULL':
      if (value !== null) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
      return new Uint8Array();
    case 'CANONICAL_JCS':
      return encodeCanonicalJcs(value);
    default:
      fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
}

function fieldHeader(id, type, length) {
  const code = TYPE_CODES[type];
  if (!code) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  const output = new Uint8Array(12);
  output.set(u16(id), 0);
  output[2] = code;
  output[3] = 0;
  output.set(u64(length), 4);
  return output;
}

function frameHeader(purposeId, fieldCount) {
  const chunks = [
    new Uint8Array(V3_HASH_FRAME_MAGIC),
    u16(V3_HASH_FRAME_VERSION),
    ...lp16Ascii(V3_FORMAT_GENERATION),
    ...lp16Ascii(V3_HASH_FRAME_PROFILE_ID),
    ...lp16Ascii(purposeId),
    u16(fieldCount),
  ];
  return concatenate(chunks);
}

function concatenate(chunks) {
  let total = 0;
  for (const chunk of chunks) {
    if (!(chunk instanceof Uint8Array)
      || chunk.byteLength > Number.MAX_SAFE_INTEGER - total) {
      fail(V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT);
    }
    total += chunk.byteLength;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function normalizeFieldEntries(purposeDefinition, entries, { streaming }) {
  if (!Array.isArray(entries) || entries.length > V3_HASH_FRAME_MAXIMUM_FIELDS) {
    fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  let previousId = 0;
  const byId = new Map();
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
    }
    const isStreamed = Object.hasOwn(entry, 'chunks') || Object.hasOwn(entry, 'byteLength');
    exactKeys(entry, isStreamed
      ? ['byteLength', 'chunks', 'id', 'type']
      : ['id', 'type', 'value']);
    if (!Number.isSafeInteger(entry.id) || entry.id <= previousId || entry.id > 0xffff) {
      fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
    }
    if (isStreamed && (!streaming || entry.type !== 'OCTETS')) {
      fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
    }
    previousId = entry.id;
    byId.set(entry.id, entry);
  }
  for (const definition of purposeDefinition.fields) {
    const entry = byId.get(definition.id);
    if (!entry) {
      if (definition.required) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
      continue;
    }
    if (entry.type !== definition.type) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
    byId.delete(definition.id);
  }
  if (byId.size !== 0) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  return entries;
}

function inlineFrameChunks(purposeDefinition, entries) {
  const normalized = normalizeFieldEntries(purposeDefinition, entries, { streaming: false });
  const chunks = [frameHeader(purposeDefinition.purposeId, normalized.length)];
  for (const entry of normalized) {
    const value = encodeInlineValue(entry.type, entry.value);
    chunks.push(fieldHeader(entry.id, entry.type, value.byteLength), value);
  }
  return chunks;
}

// These candidate KDF purpose descriptors are deliberately absent from the
// identity registry. Only this framing operation can address them.
const compositeKdfFields = Object.freeze({
  'composite-kem-combiner/v1': ['ASCII_ID', 'OCTETS', 'OCTETS', 'CANONICAL_JCS', 'CANONICAL_JCS', 'OCTETS'],
  'composite-kem-carrier-context/v1': ['UINT64', 'UINT64', 'OCTETS', 'CANONICAL_JCS'],
});

export function encodeExploratoryCompositeKemFrame(purposeId, values) {
  if (typeof purposeId !== 'string' || !Object.hasOwn(compositeKdfFields, purposeId) || !Array.isArray(values)) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  const types = compositeKdfFields[purposeId];
  if (values.length !== types.length) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  const parts = [frameHeader(purposeId, types.length)];
  for (const [i, type] of types.entries()) {
    const bytes = encodeInlineValue(type, values[i]);
    if (bytes.byteLength > 16_384) fail(V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT);
    parts.push(fieldHeader(i + 1, type, bytes.byteLength), bytes);
  }
  return concatenate(parts);
}

export function encodeExploratoryV3HashFrame({ purpose: purposeDefinition, fields }) {
  assertPurpose(purposeDefinition, { allowSelfTest: true });
  const frame = concatenate(inlineFrameChunks(purposeDefinition, fields));
  if (frame.byteLength > V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES) {
    fail(V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT);
  }
  return frame;
}

export function digestExploratoryV3HashFrame({
  digestProvider,
  fields,
  purpose: purposeDefinition,
  signal,
}) {
  assertNotCancelled(signal);
  assertV3ExploratoryDigestProvider(digestProvider);
  const frame = encodeExploratoryV3HashFrame({ fields, purpose: purposeDefinition });
  assertNotCancelled(signal);
  return digestProvider.oneShot(frame, { signal });
}

function normalizeDeclaredLength(value) {
  let length;
  if (typeof value === 'bigint') length = value;
  else if (Number.isSafeInteger(value) && value >= 0) length = BigInt(value);
  else fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  if (length < 0n || length > U64_MAXIMUM) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  return length;
}

function iterableIterator(value) {
  if (value?.[Symbol.asyncIterator]) return value[Symbol.asyncIterator]();
  if (value?.[Symbol.iterator]) return value[Symbol.iterator]();
  fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
}

async function cooperativeYield() {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

export async function digestExploratoryV3HashFrameStreaming({
  digestProvider,
  fields,
  purpose: purposeDefinition,
  signal,
}) {
  assertNotCancelled(signal);
  assertV3ExploratoryDigestProvider(digestProvider);
  assertPurpose(purposeDefinition, { allowSelfTest: true });
  const normalized = normalizeFieldEntries(purposeDefinition, fields, { streaming: true });
  const header = frameHeader(purposeDefinition.purposeId, normalized.length);
  let declaredTotal = BigInt(header.byteLength);
  const prepared = [];
  for (const entry of normalized) {
    if (Object.hasOwn(entry, 'chunks')) {
      const byteLength = normalizeDeclaredLength(entry.byteLength);
      declaredTotal += 12n + byteLength;
      prepared.push({ byteLength, entry, streamed: true });
    } else {
      const value = encodeInlineValue(entry.type, entry.value);
      declaredTotal += 12n + BigInt(value.byteLength);
      prepared.push({ entry, streamed: false, value });
    }
    if (declaredTotal > V3_SHA3_512_STREAM_MAXIMUM_BYTES) {
      fail(V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT);
    }
  }

  const stream = digestProvider.createStream({ signal });
  let bytesSinceYield = 0;
  async function update(bytes) {
    for (let offset = 0; offset < bytes.byteLength; offset += V3_SHA3_512_UPDATE_MAXIMUM_BYTES) {
      assertNotCancelled(signal);
      const part = bytes.subarray(
        offset,
        Math.min(bytes.byteLength, offset + V3_SHA3_512_UPDATE_MAXIMUM_BYTES),
      );
      stream.update(part);
      bytesSinceYield += part.byteLength;
      if (bytesSinceYield >= V3_HASH_FRAME_COOPERATIVE_YIELD_MAXIMUM_BYTES) {
        bytesSinceYield = 0;
        await cooperativeYield();
        assertNotCancelled(signal);
      }
    }
  }

  await update(header);
  for (const preparedField of prepared) {
    const { entry } = preparedField;
    const length = preparedField.streamed
      ? preparedField.byteLength
      : BigInt(preparedField.value.byteLength);
    await update(fieldHeader(entry.id, entry.type, length));
    if (!preparedField.streamed) {
      await update(preparedField.value);
      continue;
    }
    const iterator = iterableIterator(entry.chunks);
    let received = 0n;
    let iteratorDone = false;
    try {
      while (true) {
        assertNotCancelled(signal);
        let next;
        try {
          next = await iterator.next();
        } catch {
          assertNotCancelled(signal);
          fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
        }
        assertNotCancelled(signal);
        if (next.done) {
          iteratorDone = true;
          break;
        }
        if (!(next.value instanceof Uint8Array)
          || next.value.byteLength > V3_SHA3_512_UPDATE_MAXIMUM_BYTES) {
          fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
        }
        const nextReceived = received + BigInt(next.value.byteLength);
        if (nextReceived > preparedField.byteLength) {
          fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
        }
        await update(next.value);
        received = nextReceived;
      }
    } finally {
      if (!iteratorDone && typeof iterator.return === 'function') {
        try { await iterator.return(); } catch { /* retain the primary normalized failure */ }
      }
    }
    if (received !== preparedField.byteLength) fail(V3_DIGEST_ERROR_CODES.INVALID_FRAME);
  }
  assertNotCancelled(signal);
  return stream.finalize();
}

export function createExploratoryV3TypedReference({
  digest,
  purpose: purposeDefinition,
}) {
  assertPurpose(purposeDefinition, { requireReference: true });
  if (!(digest instanceof Uint8Array) || digest.byteLength !== V3_CORE_DIGEST_BYTES) {
    fail(V3_DIGEST_ERROR_CODES.INVALID_REFERENCE);
  }
  return Object.freeze({
    digestAlgorithm: V3_CORE_DIGEST_ALGORITHM_ID,
    digestValue: toHex(digest),
    objectType: purposeDefinition.objectType,
  });
}

export function validateV3TypedReference(reference) {
  exactKeys(
    reference,
    ['digestAlgorithm', 'digestValue', 'objectType'],
    V3_DIGEST_ERROR_CODES.INVALID_REFERENCE,
  );
  if (reference.digestAlgorithm !== V3_CORE_DIGEST_ALGORITHM_ID
    || typeof reference.objectType !== 'string'
    || !ASCII_ID.test(reference.objectType)
    || textEncoder.encode(reference.objectType).byteLength > V3_CRITICAL_ASCII_ID_MAXIMUM_BYTES
    || typeof reference.digestValue !== 'string'
    || !LOWER_HEX_64.test(reference.digestValue)) {
    fail(V3_DIGEST_ERROR_CODES.INVALID_REFERENCE);
  }
  return Object.freeze({
    digestAlgorithm: reference.digestAlgorithm,
    digestValue: reference.digestValue,
    objectType: reference.objectType,
  });
}

export function compareV3DigestBytes(left, right) {
  if (!(left instanceof Uint8Array)
    || !(right instanceof Uint8Array)
    || left.byteLength !== V3_CORE_DIGEST_BYTES
    || right.byteLength !== V3_CORE_DIGEST_BYTES) return false;
  return timingSafeEqual(left, right);
}

export function compareV3TypedReferences(left, right) {
  const checkedLeft = validateV3TypedReference(left);
  const checkedRight = validateV3TypedReference(right);
  const sameMetadata = checkedLeft.digestAlgorithm === checkedRight.digestAlgorithm
    && checkedLeft.objectType === checkedRight.objectType;
  const sameDigest = compareV3DigestBytes(
    fromHex(checkedLeft.digestValue),
    fromHex(checkedRight.digestValue),
  );
  return sameMetadata && sameDigest;
}
