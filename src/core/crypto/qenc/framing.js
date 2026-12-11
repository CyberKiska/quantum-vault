import { admitSuite } from '../suite-registry.js';
import { fromHex } from '../bytes.js';
import { canonicalizeJsonToBytes } from '../manifest/jcs.js';
import {
  DIGEST_ERROR_CODES,
  DIGEST_PURPOSES,
  DigestProfileError,
  createTypedReference,
  digestHashFrame,
  digestHashFrameStreaming,
} from '../digest-profile.js';
import { readEnvelopeDocument } from '../archive-objects/envelope-manifest.js';
import {
  ARCHIVE_OBJECT_ERROR_CODES,
  ArchiveObjectError,
} from '../archive-objects/common.js';
import { decodeCanonicalJson } from '../format/canonical-json.js';
import { DECODER_ERROR_CODES, DecoderError } from '../format/errors.js';
import {
  ERROR_CODES,
  QvError,
} from '../common.js';
import {
  isImmutableByteSource,
  readByteSource,
} from '../byte-source.js';
import { assertDigestProvider } from '../providers/digest-operation.js';

export const QENC_STATUS = 'exploratory-disabled';
export const PAYLOAD_FRAME_PROFILE_ID = 'QV-PAYLOAD-FRAME-v1';
export const ENVELOPE_FRAME_PROFILE_ID = 'QV-ENVELOPE-FRAME-v1';
export const PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES = 8 * 1024 * 1024;
export const PAYLOAD_WIRE_MAXIMUM_BYTES = 17_181_311_000n;

const PAYLOAD_MAGIC = Uint8Array.of(0x51, 0x56, 0x50, 0x4c); // QVPL
const ENVELOPE_MAGIC = Uint8Array.of(0x51, 0x56, 0x45, 0x4e); // QVEN
const PAYLOAD_PREFIX_BYTES = 24;
const ENVELOPE_PREFIX_BYTES = 12;
const RECORD_PREFIX_BYTES = 8;
const TAG_BYTES = 16;
const CONTROL_MAXIMUM_BYTES = 1024 * 1024;
const RECORD_MAXIMUM_BYTES = 1024 * 1024;
const RECORD_MAXIMUM_COUNT = 16_384;
const PROFILE_PLAINTEXT_MAXIMUM_BYTES = 16 * 1024 * 1024 * 1024;
const HEADER_FIELDS = Object.freeze([
  'archiveId',
  'chunkCount',
  'chunkPlaintextMaximumBytes',
  'cryptoSuiteId',
  'payloadDomain',
  'payloadHeaderProfileId',
  'payloadSuiteId',
  'plaintextLength',
  'representationRootRef',
  'schema',
  'version',
]);
const PAYLOAD_SOURCE_RESULTS = new WeakSet();

export const QENC_ERROR_CODES = Object.freeze({
  CANCELLED: 'cancelled',
  FORMAT_INVALID: 'format-invalid',
  RESOURCE_LIMIT: 'resource-limit',
  SOURCE_FAILED: 'source-failed',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [QENC_ERROR_CODES.CANCELLED]: 'V3 QENC work was cancelled',
  [QENC_ERROR_CODES.FORMAT_INVALID]: 'V3 QENC format is invalid',
  [QENC_ERROR_CODES.RESOURCE_LIMIT]: 'V3 QENC resource limit exceeded',
  [QENC_ERROR_CODES.SOURCE_FAILED]: 'V3 QENC source failed',
  [QENC_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 QENC suite is unsupported',
});

export class QencError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 QENC error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'QencError';
    this.code = code;
  }
}

function fail(code) {
  throw new QencError(code);
}

function checkCancelled(signal) {
  if (signal?.aborted) fail(QENC_ERROR_CODES.CANCELLED);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
}

function isLowerHex(value, bytes) {
  return typeof value === 'string'
    && value.length === bytes * 2
    && /^[0-9a-f]+$/.test(value);
}

function bytesEqual(left, right) {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

function wipeBytes(...values) {
  for (const value of values) {
    if (value instanceof Uint8Array) {
      try { value.fill(0); } catch { /* detached provider or source view */ }
    }
  }
}

function checkedEnd(offset, length, maximum) {
  if (!Number.isSafeInteger(offset)
    || !Number.isSafeInteger(length)
    || offset < 0
    || length < 0
    || length > maximum
    || offset > maximum - length) {
    fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  return offset + length;
}

function expectedRecordCount(plaintextLength) {
  return plaintextLength === 0 ? 1 : Math.ceil(plaintextLength / RECORD_MAXIMUM_BYTES);
}

function validatePayloadHeader(value) {
  exactKeys(value, HEADER_FIELDS);
  if (value.schema !== 'quantum-vault-immutable-payload-header/v3'
    || value.version !== 3
    || value.payloadHeaderProfileId !== 'QV-PAYLOAD-HEADER-v1') {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  if (admitSuite('archive', value.cryptoSuiteId, 'open')
    || admitSuite('payload', value.payloadSuiteId, 'open')) {
    fail(QENC_ERROR_CODES.UNSUPPORTED_SUITE);
  }
  if (!isLowerHex(value.archiveId, 32)
    || !isLowerHex(value.payloadDomain, 32)
    || !Number.isSafeInteger(value.plaintextLength)
    || value.plaintextLength < 0
    || value.plaintextLength > PROFILE_PLAINTEXT_MAXIMUM_BYTES
    || !Number.isSafeInteger(value.chunkCount)
    || value.chunkCount !== expectedRecordCount(value.plaintextLength)
    || value.chunkCount > RECORD_MAXIMUM_COUNT
    || value.chunkPlaintextMaximumBytes !== RECORD_MAXIMUM_BYTES) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const reference = value.representationRootRef;
  if (!reference
    || Object.keys(reference).sort().join(',') !== 'digestAlgorithm,digestValue,objectType'
    || reference.digestAlgorithm !== 'QV-DIGEST-SHA3-512-v1'
    || reference.objectType !== 'representation-manifest'
    || !isLowerHex(reference.digestValue, 64)) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

function decodePayloadHeader(bytes) {
  try {
    const decoded = decodeCanonicalJson(bytes, {
      maximumArrayItems: 1,
      maximumBytes: CONTROL_MAXIMUM_BYTES,
      maximumDepth: 3,
      maximumObjectMembers: HEADER_FIELDS.length,
      maximumStringUtf8Bytes: 128,
    });
    validatePayloadHeader(decoded.value);
    return decoded;
  } catch (error) {
    if (error instanceof QencError) throw error;
    if (error instanceof DecoderError) {
      fail(error.code === DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? QENC_ERROR_CODES.RESOURCE_LIMIT
        : QENC_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
}

function writeUnsigned(view, offset, width, value) {
  if (!Number.isSafeInteger(value) || value < 0) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  if (width === 2) view.setUint16(offset, value, false);
  else if (width === 4) view.setUint32(offset, value, false);
  else if (width === 8) view.setBigUint64(offset, BigInt(value), false);
  else throw new TypeError('unsupported unsigned width');
}

function identity({ bytes, digestProvider, profileId, purpose, signal }) {
  checkCancelled(signal);
  const digest = digestHashFrame({
    digestProvider,
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: profileId }),
      Object.freeze({ id: 2, type: 'OCTETS', value: bytes }),
    ]),
    purpose,
    signal,
  });
  checkCancelled(signal);
  return Object.freeze({
    digest: Uint8Array.from(digest),
    reference: createTypedReference({ digest, purpose }),
  });
}

function disabledResult(fields) {
  const result = Object.defineProperties({}, Object.getOwnPropertyDescriptors(fields));
  Object.assign(result, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: QENC_STATUS,
  });
  return Object.freeze(result);
}

async function readPayloadSourceBytes({ length, offset, signal, source }) {
  try {
    return await readByteSource({ length, offset, signal, source });
  } catch (error) {
    if (signal?.aborted === true
      || (error instanceof QvError && error.code === ERROR_CODES.CANCELLED)) {
      fail(QENC_ERROR_CODES.CANCELLED);
    }
    if (error instanceof QvError && error.code === ERROR_CODES.RESOURCE_LIMIT) {
      fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error instanceof QvError && error.code === ERROR_CODES.STAGING_FAILED) {
      fail(QENC_ERROR_CODES.SOURCE_FAILED);
    }
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
}

async function* checkedPayloadSourceChunk({
  bytes,
  rawSha3,
  signal,
}) {
  const frozen = Uint8Array.from(bytes);
  const rawInput = Uint8Array.from(bytes);
  const expectedRawInput = Uint8Array.from(rawInput);
  try {
    rawSha3.update(rawInput);
    checkCancelled(signal);
    if (!bytesEqual(rawInput, expectedRawInput)) fail(QENC_ERROR_CODES.FORMAT_INVALID);
    yield bytes;
    if (!bytesEqual(bytes, frozen)) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  } finally {
    wipeBytes(bytes, expectedRawInput, frozen, rawInput);
  }
}

async function* exactPayloadSourceChunks({
  headerBytes,
  plaintextLengthBig,
  prefixBytes,
  rawSha3,
  recordCount,
  records,
  scanState,
  signal,
  source,
}) {
  let aggregate = 0n;
  let offset = BigInt(PAYLOAD_PREFIX_BYTES + headerBytes.byteLength);
  try {
    yield* checkedPayloadSourceChunk({ bytes: prefixBytes, rawSha3, signal });
    yield* checkedPayloadSourceChunk({ bytes: headerBytes, rawSha3, signal });
    for (let index = 0; index < recordCount; index += 1) {
      checkCancelled(signal);
      if (offset + BigInt(RECORD_PREFIX_BYTES) > source.byteLength) {
        fail(QENC_ERROR_CODES.FORMAT_INVALID);
      }
      const recordPrefix = await readPayloadSourceBytes({
        length: RECORD_PREFIX_BYTES,
        offset,
        signal,
        source,
      });
      const recordView = new DataView(
        recordPrefix.buffer, recordPrefix.byteOffset, recordPrefix.byteLength,
      );
      const encodedIndex = recordView.getUint32(0, false);
      const ciphertextLength = recordView.getUint32(4, false);
      if (encodedIndex !== index || ciphertextLength > RECORD_MAXIMUM_BYTES) {
        recordPrefix.fill(0);
        fail(QENC_ERROR_CODES.FORMAT_INVALID);
      }
      const expected = index + 1 < recordCount
        ? RECORD_MAXIMUM_BYTES
        : Number(plaintextLengthBig) - (RECORD_MAXIMUM_BYTES * (recordCount - 1));
      if (ciphertextLength !== expected) {
        recordPrefix.fill(0);
        fail(QENC_ERROR_CODES.FORMAT_INVALID);
      }
      const ciphertextOffset = offset + BigInt(RECORD_PREFIX_BYTES);
      const tagOffset = ciphertextOffset + BigInt(ciphertextLength);
      const recordEnd = tagOffset + BigInt(TAG_BYTES);
      if (recordEnd > source.byteLength) {
        recordPrefix.fill(0);
        fail(QENC_ERROR_CODES.FORMAT_INVALID);
      }
      records.push(Object.freeze({
        ciphertextLength,
        ciphertextOffset,
        index,
        prefixOffset: offset,
        tagOffset,
      }));
      aggregate += BigInt(ciphertextLength);
      offset = recordEnd;
      yield* checkedPayloadSourceChunk({ bytes: recordPrefix, rawSha3, signal });
      if (ciphertextLength > 0) {
        const ciphertext = await readPayloadSourceBytes({
          length: ciphertextLength,
          offset: ciphertextOffset,
          signal,
          source,
        });
        yield* checkedPayloadSourceChunk({ bytes: ciphertext, rawSha3, signal });
      }
      const tag = await readPayloadSourceBytes({
        length: TAG_BYTES,
        offset: tagOffset,
        signal,
        source,
      });
      yield* checkedPayloadSourceChunk({ bytes: tag, rawSha3, signal });
    }
    if (offset !== source.byteLength || aggregate !== plaintextLengthBig) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    scanState.complete = true;
  } catch (error) {
    scanState.error ??= error;
    throw error;
  }
}

function mapStreamingDigestError(error) {
  if (!(error instanceof DigestProfileError)) throw error;
  if (error.code === DIGEST_ERROR_CODES.CANCELLED) {
    fail(QENC_ERROR_CODES.CANCELLED);
  }
  if (error.code === DIGEST_ERROR_CODES.RESOURCE_LIMIT) {
    fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  fail(QENC_ERROR_CODES.FORMAT_INVALID);
}

export function isPayloadFrameSource(value) {
  return PAYLOAD_SOURCE_RESULTS.has(value);
}

export async function readPayloadFrameSource({
  digestProvider,
  signal,
  source,
}) {
  checkCancelled(signal);
  if (!isImmutableByteSource(source)) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(PAYLOAD_PREFIX_BYTES)) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > PAYLOAD_WIRE_MAXIMUM_BYTES) {
    fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  const prefixBytes = await readPayloadSourceBytes({
    length: PAYLOAD_PREFIX_BYTES,
    offset: 0n,
    signal,
    source,
  });
  let headerBytes;
  let digest;
  let rawDigest;
  let retainedHeaderBytes;
  let retainedPrefixBytes;
  let retainedTransferred = false;
  try {
    const prefix = new DataView(
      prefixBytes.buffer, prefixBytes.byteOffset, prefixBytes.byteLength,
    );
    if (!bytesEqual(prefixBytes.subarray(0, 4), PAYLOAD_MAGIC)
      || prefix.getUint16(4, false) !== 1
      || prefix.getUint16(6, false) !== 0) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const headerLength = prefix.getUint32(8, false);
    const recordCount = prefix.getUint32(12, false);
    const plaintextLengthBig = prefix.getBigUint64(16, false);
    if (recordCount < 1) fail(QENC_ERROR_CODES.FORMAT_INVALID);
    if (headerLength < 1) fail(QENC_ERROR_CODES.FORMAT_INVALID);
    if (headerLength > CONTROL_MAXIMUM_BYTES
      || recordCount > RECORD_MAXIMUM_COUNT
      || plaintextLengthBig > BigInt(PROFILE_PLAINTEXT_MAXIMUM_BYTES)) {
      fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
    }
    const headerEnd = BigInt(PAYLOAD_PREFIX_BYTES) + BigInt(headerLength);
    if (headerEnd > source.byteLength) fail(QENC_ERROR_CODES.FORMAT_INVALID);
    headerBytes = await readPayloadSourceBytes({
      length: headerLength,
      offset: BigInt(PAYLOAD_PREFIX_BYTES),
      signal,
      source,
    });
    const decodedHeader = decodePayloadHeader(headerBytes);
    const header = decodedHeader.value;
    const plaintextLength = Number(plaintextLengthBig);
    if (header.plaintextLength !== plaintextLength || header.chunkCount !== recordCount) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const records = [];
    retainedHeaderBytes = Uint8Array.from(headerBytes);
    retainedPrefixBytes = Uint8Array.from(prefixBytes);
    const scanState = { complete: false, error: undefined };
    let rawSha3;
    try {
      assertDigestProvider(digestProvider);
      rawSha3 = digestProvider.createStream({ signal });
      digest = await digestHashFrameStreaming({
        digestProvider,
        fields: Object.freeze([
          Object.freeze({ id: 1, type: 'ASCII_ID', value: PAYLOAD_FRAME_PROFILE_ID }),
          Object.freeze({
            byteLength: source.byteLength,
            chunks: exactPayloadSourceChunks({
              headerBytes,
              plaintextLengthBig,
              prefixBytes,
              rawSha3,
              recordCount,
              records,
              scanState,
              signal,
              source,
            }),
            id: 2,
            type: 'OCTETS',
          }),
        ]),
        purpose: DIGEST_PURPOSES.payloadId,
        signal,
      });
      if (!scanState.complete) fail(QENC_ERROR_CODES.FORMAT_INVALID);
      rawDigest = rawSha3.finalize();
      if (!(rawDigest instanceof Uint8Array) || rawDigest.byteLength !== 64) {
        fail(QENC_ERROR_CODES.FORMAT_INVALID);
      }
    } catch (error) {
      if (scanState.error instanceof QencError) throw scanState.error;
      if (error instanceof QencError) throw error;
      if (error instanceof DigestProfileError) mapStreamingDigestError(error);
      if (signal?.aborted) fail(QENC_ERROR_CODES.CANCELLED);
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const digestBytes = Uint8Array.from(digest);
    const rawSourceSha3_512 = Uint8Array.from(rawDigest);
    const result = disabledResult({
      get digestBytes() { return Uint8Array.from(digestBytes); },
      get headerBytes() { return Uint8Array.from(retainedHeaderBytes); },
      header,
      metrics: Object.freeze({
        headerBytes: decodedHeader.canonicalBytes.byteLength,
        payloadBytes: Number(source.byteLength),
        plaintextBytes: plaintextLength,
        recordCount,
      }),
      get prefixBytes() { return Uint8Array.from(retainedPrefixBytes); },
      records: Object.freeze(records),
      reference: createTypedReference({
        digest: digestBytes,
        purpose: DIGEST_PURPOSES.payloadId,
      }),
      get sourceSha3_512() { return Uint8Array.from(rawSourceSha3_512); },
      source,
    });
    PAYLOAD_SOURCE_RESULTS.add(result);
    retainedTransferred = true;
    return result;
  } finally {
    wipeBytes(digest, headerBytes, prefixBytes, rawDigest);
    if (!retainedTransferred) {
      wipeBytes(retainedHeaderBytes, retainedPrefixBytes);
    }
  }
}

export function encodePayloadFramePrefix(header) {
  validatePayloadHeader(header);
  const headerBytes = canonicalizeJsonToBytes(header);
  if (headerBytes.byteLength > CONTROL_MAXIMUM_BYTES) fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  const prefix = new Uint8Array(PAYLOAD_PREFIX_BYTES);
  const view = new DataView(prefix.buffer);
  prefix.set(PAYLOAD_MAGIC);
  writeUnsigned(view, 4, 2, 1);
  writeUnsigned(view, 8, 4, headerBytes.byteLength);
  writeUnsigned(view, 12, 4, header.chunkCount);
  writeUnsigned(view, 16, 8, header.plaintextLength);
  return { prefix, headerBytes };
}

export function encodePayloadFrame({ header, records, signal }) {
  checkCancelled(signal);
  const { prefix, headerBytes } = encodePayloadFramePrefix(header);
  if (!Array.isArray(records) || records.length !== header.chunkCount) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  let total = PAYLOAD_PREFIX_BYTES + headerBytes.byteLength;
  let aggregate = 0;
  const normalized = records.map((record, index) => {
    checkCancelled(signal);
    if (!(record?.ciphertext instanceof Uint8Array) || !(record?.tag instanceof Uint8Array)) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const expected = index + 1 < records.length
      ? RECORD_MAXIMUM_BYTES
      : header.plaintextLength - (RECORD_MAXIMUM_BYTES * (records.length - 1));
    if (record.ciphertext.byteLength !== expected || record.tag.byteLength !== TAG_BYTES) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    aggregate += record.ciphertext.byteLength;
    total = checkedEnd(total, RECORD_PREFIX_BYTES + record.ciphertext.byteLength + TAG_BYTES,
      PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES);
    return Object.freeze({ ciphertext: record.ciphertext, tag: record.tag });
  });
  if (aggregate !== header.plaintextLength) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  checkCancelled(signal);
  const output = new Uint8Array(total);
  const view = new DataView(output.buffer);
  output.set(prefix);
  output.set(headerBytes, PAYLOAD_PREFIX_BYTES);
  let offset = PAYLOAD_PREFIX_BYTES + headerBytes.byteLength;
  for (let index = 0; index < normalized.length; index += 1) {
    checkCancelled(signal);
    const record = normalized[index];
    writeUnsigned(view, offset, 4, index);
    writeUnsigned(view, offset + 4, 4, record.ciphertext.byteLength);
    offset += RECORD_PREFIX_BYTES;
    output.set(record.ciphertext, offset);
    offset += record.ciphertext.byteLength;
    output.set(record.tag, offset);
    offset += TAG_BYTES;
  }
  return output;
}

export function readPayloadFrame({ bytes, digestProvider, signal }) {
  checkCancelled(signal);
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.byteLength > PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES) {
    fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (bytes.byteLength < PAYLOAD_PREFIX_BYTES) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  const input = Uint8Array.from(bytes);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  if (!bytesEqual(input.subarray(0, 4), PAYLOAD_MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const headerLength = view.getUint32(8, false);
  const recordCount = view.getUint32(12, false);
  const plaintextLengthBig = view.getBigUint64(16, false);
  if (recordCount < 1) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  if (headerLength > CONTROL_MAXIMUM_BYTES
    || recordCount > RECORD_MAXIMUM_COUNT
    || plaintextLengthBig > BigInt(PROFILE_PLAINTEXT_MAXIMUM_BYTES)
    || plaintextLengthBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  const plaintextLength = Number(plaintextLengthBig);
  if (headerLength > input.byteLength - PAYLOAD_PREFIX_BYTES) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const headerEnd = PAYLOAD_PREFIX_BYTES + headerLength;
  const decodedHeader = decodePayloadHeader(input.subarray(PAYLOAD_PREFIX_BYTES, headerEnd));
  const header = decodedHeader.value;
  if (header.plaintextLength !== plaintextLength || header.chunkCount !== recordCount) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const records = [];
  let aggregate = 0;
  let offset = headerEnd;
  for (let index = 0; index < recordCount; index += 1) {
    checkCancelled(signal);
    if (offset > input.byteLength - RECORD_PREFIX_BYTES) fail(QENC_ERROR_CODES.FORMAT_INVALID);
    const encodedIndex = view.getUint32(offset, false);
    const ciphertextLength = view.getUint32(offset + 4, false);
    offset += RECORD_PREFIX_BYTES;
    if (encodedIndex !== index || ciphertextLength > RECORD_MAXIMUM_BYTES) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const expected = index + 1 < recordCount
      ? RECORD_MAXIMUM_BYTES
      : plaintextLength - (RECORD_MAXIMUM_BYTES * (recordCount - 1));
    if (ciphertextLength !== expected) fail(QENC_ERROR_CODES.FORMAT_INVALID);
    if (ciphertextLength + TAG_BYTES > input.byteLength - offset) {
      fail(QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const bodyEnd = offset + ciphertextLength + TAG_BYTES;
    const ciphertext = input.slice(offset, offset + ciphertextLength);
    const tag = input.slice(offset + ciphertextLength, bodyEnd);
    records.push(Object.freeze({ ciphertext, index, tag }));
    aggregate += ciphertextLength;
    offset = bodyEnd;
  }
  if (offset !== input.byteLength || aggregate !== plaintextLength) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const payloadIdentity = identity({
    bytes: input,
    digestProvider,
    profileId: PAYLOAD_FRAME_PROFILE_ID,
    purpose: DIGEST_PURPOSES.payloadId,
    signal,
  });
  return disabledResult({
    get bytes() { return Uint8Array.from(input); },
    get digestBytes() { return Uint8Array.from(payloadIdentity.digest); },
    header,
    metrics: Object.freeze({
      headerBytes: decodedHeader.canonicalBytes.byteLength,
      payloadBytes: input.byteLength,
      plaintextBytes: plaintextLength,
      recordCount,
    }),
    records: Object.freeze(records),
    reference: payloadIdentity.reference,
  });
}

export function encodeEnvelopeFrame({ envelopeBytes }) {
  if (!(envelopeBytes instanceof Uint8Array)) throw new TypeError('envelopeBytes must be Uint8Array');
  if (envelopeBytes.byteLength > CONTROL_MAXIMUM_BYTES) fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  readEnvelopeDocument({ bytes: envelopeBytes });
  const output = new Uint8Array(ENVELOPE_PREFIX_BYTES + envelopeBytes.byteLength);
  const view = new DataView(output.buffer);
  output.set(ENVELOPE_MAGIC, 0);
  writeUnsigned(view, 4, 2, 1);
  writeUnsigned(view, 6, 2, 0);
  writeUnsigned(view, 8, 4, envelopeBytes.byteLength);
  output.set(envelopeBytes, ENVELOPE_PREFIX_BYTES);
  return output;
}

export function readEnvelopeFrame({ bytes, digestProvider, signal }) {
  checkCancelled(signal);
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.byteLength > CONTROL_MAXIMUM_BYTES + ENVELOPE_PREFIX_BYTES) {
    fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (bytes.byteLength < ENVELOPE_PREFIX_BYTES) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  const input = Uint8Array.from(bytes);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  if (!bytesEqual(input.subarray(0, 4), ENVELOPE_MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const declaredLength = view.getUint32(8, false);
  if (declaredLength > CONTROL_MAXIMUM_BYTES) fail(QENC_ERROR_CODES.RESOURCE_LIMIT);
  if (declaredLength !== input.byteLength - ENVELOPE_PREFIX_BYTES) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  let document;
  try {
    document = readEnvelopeDocument({
      bytes: input.subarray(ENVELOPE_PREFIX_BYTES),
    });
  } catch (error) {
    if (error instanceof ArchiveObjectError) {
      fail(error.code === ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
        ? QENC_ERROR_CODES.RESOURCE_LIMIT
        : error.code === ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE
          ? QENC_ERROR_CODES.UNSUPPORTED_SUITE
          : QENC_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
  const envelopeIdentity = identity({
    bytes: input,
    digestProvider,
    profileId: ENVELOPE_FRAME_PROFILE_ID,
    purpose: DIGEST_PURPOSES.envelopeId,
    signal,
  });
  return disabledResult({
    get bytes() { return Uint8Array.from(input); },
    document,
    get digestBytes() { return Uint8Array.from(envelopeIdentity.digest); },
    metrics: Object.freeze({ envelopeBytes: input.byteLength }),
    reference: envelopeIdentity.reference,
  });
}

export function payloadRecordAadFields({ header, index, plaintextLength, ciphertextLength, recordCount }) {
  validatePayloadHeader(header);
  for (const value of [index, plaintextLength, ciphertextLength, recordCount]) {
    if (!Number.isSafeInteger(value) || value < 0) fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze([
    Object.freeze({ id: 1, type: 'CANONICAL_JCS', value: canonicalizeJsonToBytes(header) }),
    Object.freeze({ id: 2, type: 'UINT64', value: index }),
    Object.freeze({ id: 3, type: 'UINT64', value: plaintextLength }),
    Object.freeze({ id: 4, type: 'UINT64', value: ciphertextLength }),
    Object.freeze({ id: 5, type: 'UINT64', value: recordCount }),
  ]);
}

export function payloadReferenceDigestBytes(reference) {
  if (reference?.objectType !== 'immutable-payload'
    || reference.digestAlgorithm !== 'QV-DIGEST-SHA3-512-v1'
    || !isLowerHex(reference.digestValue, 64)) {
    fail(QENC_ERROR_CODES.FORMAT_INVALID);
  }
  return fromHex(reference.digestValue);
}
