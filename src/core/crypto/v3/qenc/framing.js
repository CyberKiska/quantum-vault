import { admitV3Suite } from '../suite-registry.js';
import { fromHex } from '../../bytes.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  V3DigestProfileError,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  digestExploratoryV3HashFrameStreaming,
} from '../digest-profile.js';
import { readExploratoryV3EnvelopeDocument } from '../archive-objects/envelope-manifest.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../archive-objects/common.js';
import { decodeV3CanonicalJson } from '../format/canonical-json.js';
import { V3_DECODER_ERROR_CODES, V3DecoderError } from '../format/errors.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
} from '../m2/common.js';
import {
  isExploratoryV3ImmutableByteSource,
  readExploratoryV3ByteSource,
} from '../m2/byte-source.js';
import { assertV3ExploratoryDigestProvider } from '../providers/digest-operation.js';

export const V3_QENC_STATUS = 'exploratory-disabled';
export const V3_PAYLOAD_FRAME_PROFILE_ID = 'QV-PAYLOAD-FRAME-v1';
export const V3_ENVELOPE_FRAME_PROFILE_ID = 'QV-ENVELOPE-FRAME-v1';
export const V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES = 8 * 1024 * 1024;
export const V3_PAYLOAD_WIRE_MAXIMUM_BYTES = 17_181_311_000n;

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

export const V3_QENC_ERROR_CODES = Object.freeze({
  CANCELLED: 'cancelled',
  FORMAT_INVALID: 'format-invalid',
  RESOURCE_LIMIT: 'resource-limit',
  SOURCE_FAILED: 'source-failed',
  UNSUPPORTED_SUITE: 'unsupported-suite',
});

const ERROR_MESSAGES = Object.freeze({
  [V3_QENC_ERROR_CODES.CANCELLED]: 'V3 QENC work was cancelled',
  [V3_QENC_ERROR_CODES.FORMAT_INVALID]: 'V3 QENC format is invalid',
  [V3_QENC_ERROR_CODES.RESOURCE_LIMIT]: 'V3 QENC resource limit exceeded',
  [V3_QENC_ERROR_CODES.SOURCE_FAILED]: 'V3 QENC source failed',
  [V3_QENC_ERROR_CODES.UNSUPPORTED_SUITE]: 'V3 QENC suite is unsupported',
});

export class V3QencError extends Error {
  constructor(code) {
    if (!Object.hasOwn(ERROR_MESSAGES, code)) throw new TypeError('unknown V3 QENC error code');
    super(ERROR_MESSAGES[code]);
    this.name = 'V3QencError';
    this.code = code;
  }
}

function fail(code) {
  throw new V3QencError(code);
}

function checkCancelled(signal) {
  if (signal?.aborted) fail(V3_QENC_ERROR_CODES.CANCELLED);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
    fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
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
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  if (admitV3Suite('archive', value.cryptoSuiteId, 'open')
    || admitV3Suite('payload', value.payloadSuiteId, 'open')) {
    fail(V3_QENC_ERROR_CODES.UNSUPPORTED_SUITE);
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
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const reference = value.representationRootRef;
  if (!reference
    || Object.keys(reference).sort().join(',') !== 'digestAlgorithm,digestValue,objectType'
    || reference.digestAlgorithm !== 'QV-DIGEST-SHA3-512-v1'
    || reference.objectType !== 'representation-manifest'
    || !isLowerHex(reference.digestValue, 64)) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

function decodePayloadHeader(bytes) {
  try {
    const decoded = decodeV3CanonicalJson(bytes, {
      maximumArrayItems: 1,
      maximumBytes: CONTROL_MAXIMUM_BYTES,
      maximumDepth: 3,
      maximumObjectMembers: HEADER_FIELDS.length,
      maximumStringUtf8Bytes: 128,
    });
    validatePayloadHeader(decoded.value);
    return decoded;
  } catch (error) {
    if (error instanceof V3QencError) throw error;
    if (error instanceof V3DecoderError) {
      fail(error.code === V3_DECODER_ERROR_CODES.RESOURCE_LIMIT
        ? V3_QENC_ERROR_CODES.RESOURCE_LIMIT
        : V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
}

function writeUnsigned(view, offset, width, value) {
  if (!Number.isSafeInteger(value) || value < 0) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  if (width === 2) view.setUint16(offset, value, false);
  else if (width === 4) view.setUint32(offset, value, false);
  else if (width === 8) view.setBigUint64(offset, BigInt(value), false);
  else throw new TypeError('unsupported unsigned width');
}

function identity({ bytes, digestProvider, profileId, purpose, signal }) {
  checkCancelled(signal);
  const digest = digestExploratoryV3HashFrame({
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
    reference: createExploratoryV3TypedReference({ digest, purpose }),
  });
}

function disabledResult(fields) {
  const result = Object.defineProperties({}, Object.getOwnPropertyDescriptors(fields));
  Object.assign(result, {
    conformingBytesEnabled: false,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: V3_QENC_STATUS,
  });
  return Object.freeze(result);
}

async function readPayloadSourceBytes({ length, offset, signal, source }) {
  try {
    return await readExploratoryV3ByteSource({ length, offset, signal, source });
  } catch (error) {
    if (signal?.aborted === true
      || (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.CANCELLED)) {
      fail(V3_QENC_ERROR_CODES.CANCELLED);
    }
    if (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.RESOURCE_LIMIT) {
      fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.STAGING_FAILED) {
      fail(V3_QENC_ERROR_CODES.SOURCE_FAILED);
    }
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
    if (!bytesEqual(rawInput, expectedRawInput)) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    yield bytes;
    if (!bytesEqual(bytes, frozen)) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
        fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
        fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
      }
      const expected = index + 1 < recordCount
        ? RECORD_MAXIMUM_BYTES
        : Number(plaintextLengthBig) - (RECORD_MAXIMUM_BYTES * (recordCount - 1));
      if (ciphertextLength !== expected) {
        recordPrefix.fill(0);
        fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
      }
      const ciphertextOffset = offset + BigInt(RECORD_PREFIX_BYTES);
      const tagOffset = ciphertextOffset + BigInt(ciphertextLength);
      const recordEnd = tagOffset + BigInt(TAG_BYTES);
      if (recordEnd > source.byteLength) {
        recordPrefix.fill(0);
        fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    scanState.complete = true;
  } catch (error) {
    scanState.error ??= error;
    throw error;
  }
}

function mapStreamingDigestError(error) {
  if (!(error instanceof V3DigestProfileError)) throw error;
  if (error.code === V3_DIGEST_ERROR_CODES.CANCELLED) {
    fail(V3_QENC_ERROR_CODES.CANCELLED);
  }
  if (error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT) {
    fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
}

export function isExploratoryV3PayloadFrameSource(value) {
  return PAYLOAD_SOURCE_RESULTS.has(value);
}

export async function readExploratoryV3PayloadFrameSource({
  digestProvider,
  signal,
  source,
}) {
  checkCancelled(signal);
  if (!isExploratoryV3ImmutableByteSource(source)) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(PAYLOAD_PREFIX_BYTES)) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_PAYLOAD_WIRE_MAXIMUM_BYTES) {
    fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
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
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const headerLength = prefix.getUint32(8, false);
    const recordCount = prefix.getUint32(12, false);
    const plaintextLengthBig = prefix.getBigUint64(16, false);
    if (recordCount < 1) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    if (headerLength < 1) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    if (headerLength > CONTROL_MAXIMUM_BYTES
      || recordCount > RECORD_MAXIMUM_COUNT
      || plaintextLengthBig > BigInt(PROFILE_PLAINTEXT_MAXIMUM_BYTES)) {
      fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
    }
    const headerEnd = BigInt(PAYLOAD_PREFIX_BYTES) + BigInt(headerLength);
    if (headerEnd > source.byteLength) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const records = [];
    retainedHeaderBytes = Uint8Array.from(headerBytes);
    retainedPrefixBytes = Uint8Array.from(prefixBytes);
    const scanState = { complete: false, error: undefined };
    let rawSha3;
    try {
      assertV3ExploratoryDigestProvider(digestProvider);
      rawSha3 = digestProvider.createStream({ signal });
      digest = await digestExploratoryV3HashFrameStreaming({
        digestProvider,
        fields: Object.freeze([
          Object.freeze({ id: 1, type: 'ASCII_ID', value: V3_PAYLOAD_FRAME_PROFILE_ID }),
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
        purpose: V3_DIGEST_PURPOSES.payloadId,
        signal,
      });
      if (!scanState.complete) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
      rawDigest = rawSha3.finalize();
      if (!(rawDigest instanceof Uint8Array) || rawDigest.byteLength !== 64) {
        fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
      }
    } catch (error) {
      if (scanState.error instanceof V3QencError) throw scanState.error;
      if (error instanceof V3QencError) throw error;
      if (error instanceof V3DigestProfileError) mapStreamingDigestError(error);
      if (signal?.aborted) fail(V3_QENC_ERROR_CODES.CANCELLED);
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
      reference: createExploratoryV3TypedReference({
        digest: digestBytes,
        purpose: V3_DIGEST_PURPOSES.payloadId,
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

export function encodeExploratoryV3PayloadFramePrefix(header) {
  validatePayloadHeader(header);
  const headerBytes = canonicalizeJsonToBytes(header);
  if (headerBytes.byteLength > CONTROL_MAXIMUM_BYTES) fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  const prefix = new Uint8Array(PAYLOAD_PREFIX_BYTES);
  const view = new DataView(prefix.buffer);
  prefix.set(PAYLOAD_MAGIC);
  writeUnsigned(view, 4, 2, 1);
  writeUnsigned(view, 8, 4, headerBytes.byteLength);
  writeUnsigned(view, 12, 4, header.chunkCount);
  writeUnsigned(view, 16, 8, header.plaintextLength);
  return { prefix, headerBytes };
}

export function encodeExploratoryV3PayloadFrame({ header, records, signal }) {
  checkCancelled(signal);
  const { prefix, headerBytes } = encodeExploratoryV3PayloadFramePrefix(header);
  if (!Array.isArray(records) || records.length !== header.chunkCount) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  let total = PAYLOAD_PREFIX_BYTES + headerBytes.byteLength;
  let aggregate = 0;
  const normalized = records.map((record, index) => {
    checkCancelled(signal);
    if (!(record?.ciphertext instanceof Uint8Array) || !(record?.tag instanceof Uint8Array)) {
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const expected = index + 1 < records.length
      ? RECORD_MAXIMUM_BYTES
      : header.plaintextLength - (RECORD_MAXIMUM_BYTES * (records.length - 1));
    if (record.ciphertext.byteLength !== expected || record.tag.byteLength !== TAG_BYTES) {
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    aggregate += record.ciphertext.byteLength;
    total = checkedEnd(total, RECORD_PREFIX_BYTES + record.ciphertext.byteLength + TAG_BYTES,
      V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES);
    return Object.freeze({ ciphertext: record.ciphertext, tag: record.tag });
  });
  if (aggregate !== header.plaintextLength) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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

export function readExploratoryV3PayloadFrame({ bytes, digestProvider, signal }) {
  checkCancelled(signal);
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.byteLength > V3_PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES) {
    fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (bytes.byteLength < PAYLOAD_PREFIX_BYTES) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  const input = Uint8Array.from(bytes);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  if (!bytesEqual(input.subarray(0, 4), PAYLOAD_MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const headerLength = view.getUint32(8, false);
  const recordCount = view.getUint32(12, false);
  const plaintextLengthBig = view.getBigUint64(16, false);
  if (recordCount < 1) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  if (headerLength > CONTROL_MAXIMUM_BYTES
    || recordCount > RECORD_MAXIMUM_COUNT
    || plaintextLengthBig > BigInt(PROFILE_PLAINTEXT_MAXIMUM_BYTES)
    || plaintextLengthBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  const plaintextLength = Number(plaintextLengthBig);
  if (headerLength > input.byteLength - PAYLOAD_PREFIX_BYTES) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const headerEnd = PAYLOAD_PREFIX_BYTES + headerLength;
  const decodedHeader = decodePayloadHeader(input.subarray(PAYLOAD_PREFIX_BYTES, headerEnd));
  const header = decodedHeader.value;
  if (header.plaintextLength !== plaintextLength || header.chunkCount !== recordCount) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const records = [];
  let aggregate = 0;
  let offset = headerEnd;
  for (let index = 0; index < recordCount; index += 1) {
    checkCancelled(signal);
    if (offset > input.byteLength - RECORD_PREFIX_BYTES) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    const encodedIndex = view.getUint32(offset, false);
    const ciphertextLength = view.getUint32(offset + 4, false);
    offset += RECORD_PREFIX_BYTES;
    if (encodedIndex !== index || ciphertextLength > RECORD_MAXIMUM_BYTES) {
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const expected = index + 1 < recordCount
      ? RECORD_MAXIMUM_BYTES
      : plaintextLength - (RECORD_MAXIMUM_BYTES * (recordCount - 1));
    if (ciphertextLength !== expected) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    if (ciphertextLength + TAG_BYTES > input.byteLength - offset) {
      fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    const bodyEnd = offset + ciphertextLength + TAG_BYTES;
    const ciphertext = input.slice(offset, offset + ciphertextLength);
    const tag = input.slice(offset + ciphertextLength, bodyEnd);
    records.push(Object.freeze({ ciphertext, index, tag }));
    aggregate += ciphertextLength;
    offset = bodyEnd;
  }
  if (offset !== input.byteLength || aggregate !== plaintextLength) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const payloadIdentity = identity({
    bytes: input,
    digestProvider,
    profileId: V3_PAYLOAD_FRAME_PROFILE_ID,
    purpose: V3_DIGEST_PURPOSES.payloadId,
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

export function encodeExploratoryV3EnvelopeFrame({ envelopeBytes }) {
  if (!(envelopeBytes instanceof Uint8Array)) throw new TypeError('envelopeBytes must be Uint8Array');
  if (envelopeBytes.byteLength > CONTROL_MAXIMUM_BYTES) fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  readExploratoryV3EnvelopeDocument({ bytes: envelopeBytes });
  const output = new Uint8Array(ENVELOPE_PREFIX_BYTES + envelopeBytes.byteLength);
  const view = new DataView(output.buffer);
  output.set(ENVELOPE_MAGIC, 0);
  writeUnsigned(view, 4, 2, 1);
  writeUnsigned(view, 6, 2, 0);
  writeUnsigned(view, 8, 4, envelopeBytes.byteLength);
  output.set(envelopeBytes, ENVELOPE_PREFIX_BYTES);
  return output;
}

export function readExploratoryV3EnvelopeFrame({ bytes, digestProvider, signal }) {
  checkCancelled(signal);
  if (!(bytes instanceof Uint8Array)) throw new TypeError('bytes must be Uint8Array');
  if (bytes.byteLength > CONTROL_MAXIMUM_BYTES + ENVELOPE_PREFIX_BYTES) {
    fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (bytes.byteLength < ENVELOPE_PREFIX_BYTES) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  const input = Uint8Array.from(bytes);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  if (!bytesEqual(input.subarray(0, 4), ENVELOPE_MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  const declaredLength = view.getUint32(8, false);
  if (declaredLength > CONTROL_MAXIMUM_BYTES) fail(V3_QENC_ERROR_CODES.RESOURCE_LIMIT);
  if (declaredLength !== input.byteLength - ENVELOPE_PREFIX_BYTES) {
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  let document;
  try {
    document = readExploratoryV3EnvelopeDocument({
      bytes: input.subarray(ENVELOPE_PREFIX_BYTES),
    });
  } catch (error) {
    if (error instanceof V3ArchiveObjectError) {
      fail(error.code === V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
        ? V3_QENC_ERROR_CODES.RESOURCE_LIMIT
        : error.code === V3_ARCHIVE_OBJECT_ERROR_CODES.UNSUPPORTED_SUITE
          ? V3_QENC_ERROR_CODES.UNSUPPORTED_SUITE
          : V3_QENC_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
  const envelopeIdentity = identity({
    bytes: input,
    digestProvider,
    profileId: V3_ENVELOPE_FRAME_PROFILE_ID,
    purpose: V3_DIGEST_PURPOSES.envelopeId,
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
    if (!Number.isSafeInteger(value) || value < 0) fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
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
    fail(V3_QENC_ERROR_CODES.FORMAT_INVALID);
  }
  return fromHex(reference.digestValue);
}
