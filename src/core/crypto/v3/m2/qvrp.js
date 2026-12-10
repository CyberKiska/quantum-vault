import { fromHex, timingSafeEqual } from '../../bytes.js';
import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  V3DigestProfileError,
  compareV3TypedReferences,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrame,
  digestExploratoryV3HashFrameStreaming,
  encodeExploratoryV3HashFrame,
  validateV3TypedReference,
} from '../digest-profile.js';
import { decodeV3CanonicalJson } from '../format/canonical-json.js';
import { V3_DECODER_ERROR_CODES, V3DecoderError } from '../format/errors.js';
import {
  V3_M2_ERROR_CODES,
  V3M2Error,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  V3_BYTE_SOURCE_READ_MAXIMUM_BYTES,
  defineExploratoryV3ImmutableByteSource,
  isExploratoryV3ImmutableByteSource,
  isExploratoryV3StableSnapshotByteSource,
  readExploratoryV3ByteSource,
} from './byte-source.js';

export const V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES = 1_000_000_000;
export const V3_QVRP_HEADER_BYTES = 24;
export const V3_QVRP_MANIFEST_MAXIMUM_BYTES = 1_048_552;
export const V3_QVRP_ENTRY_MAXIMUM_COUNT = 4_096;
export const V3_QVRP_WIRE_MAXIMUM_BYTES = 17_179_869_184n;
export const V3_QVRP_LOCAL_MAXIMUM_BYTES = 8 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x52, 0x50]);
const ENTRY_FIELDS = Object.freeze(['digest', 'length', 'logicalName', 'mediaType']);
const MANIFEST_FIELDS = Object.freeze(['entries', 'profile', 'salt', 'schema', 'version']);
const SEGMENT = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const MEDIA_TYPE = /^[a-z0-9!#$%&'*+.^_`|~-]+\/[a-z0-9!#$%&'*+.^_`|~-]+$/;
const DEVICES = new Set([
  'AUX', 'CON', 'NUL', 'PRN',
  ...Array.from({ length: 9 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 9 }, (_, index) => `LPT${index + 1}`),
]);
const SOURCE_INTERNALS = new WeakMap();
const METADATA_ONLY_VALIDATIONS = new WeakSet();

function exactKeys(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== fields.length
    || fields.some((field) => !Object.hasOwn(value, field))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

function mapDecoder(error) {
  if (error instanceof V3DecoderError) {
    failV3M2(error.code === V3_DECODER_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  throw error;
}

function mapDigest(error) {
  if (error instanceof V3DigestProfileError) {
    if (error.code === V3_DIGEST_ERROR_CODES.CANCELLED) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    failV3M2(error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  throw error;
}

function reference(value, objectType) {
  let normalized;
  try { normalized = validateV3TypedReference(value); } catch (error) { mapDigest(error); }
  if (normalized.objectType !== objectType) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return normalized;
}

function insertPath(trie, segments) {
  let node = trie;
  for (const segment of segments) {
    if (node.terminal) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    let child = node.children.get(segment);
    if (!child) {
      child = { children: new Map(), terminal: false };
      node.children.set(segment, child);
    }
    node = child;
  }
  if (node.terminal || node.children.size !== 0) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  node.terminal = true;
}

function pathTrie() {
  return { children: new Map(), terminal: false };
}

function validatePath(name, exactPaths, foldedPaths) {
  if (typeof name !== 'string' || name.length < 1 || name.length > 1_024
    || [...name].some((character) => character.codePointAt(0) > 0x7f)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const segments = name.split('/');
  if (segments.length < 1 || segments.length > 32) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  for (const segment of segments) {
    if (!SEGMENT.test(segment) || DEVICES.has(segment.split('.')[0].toUpperCase())) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
  }
  insertPath(exactPaths, segments);
  insertPath(foldedPaths, segments.map(
    (segment) => segment.replace(/[A-Z]/g, (character) => character.toLowerCase()),
  ));
}

// The operator's private choice for one entry: a path under the representation path profile and an optional
// media type, validated exactly as a manifest entry is.
export function assertExploratoryV3PrivateEntryMetadata(metadata) {
  exactKeys(metadata, ['logicalName', 'mediaType']);
  validatePath(metadata.logicalName, pathTrie(), pathTrie());
  if (metadata.mediaType !== null
    && (typeof metadata.mediaType !== 'string' || metadata.mediaType.length > 127
      || !MEDIA_TYPE.test(metadata.mediaType))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({ logicalName: metadata.logicalName, mediaType: metadata.mediaType });
}

// The bounded product creator accepts a portable, case-unambiguous directory tree on APFS.
export function validateV3MultiEntryNames(entries) {
  if (!Array.isArray(entries) || entries.length < 2 || entries.length > 16) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  const exactPaths = pathTrie(), foldedPaths = pathTrie(), directories = new Map();
  for (const { logicalName, mediaType } of entries) {
    assertExploratoryV3PrivateEntryMetadata({ logicalName, mediaType });
    validatePath(logicalName, exactPaths, foldedPaths);
    let prefix = '';
    for (const segment of logicalName.split('/').slice(0, -1)) {
      prefix += segment + '/';
      const folded = prefix.toLowerCase();
      if (directories.has(folded) && directories.get(folded) !== prefix) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      directories.set(folded, prefix);
    }
  }
}

function validateManifest(manifest, manifestBytes) {
  exactKeys(manifest, MANIFEST_FIELDS);
  if (manifest.schema !== 'quantum-vault-private-representation-manifest/v3'
    || manifest.version !== 3
    || manifest.profile !== 'QV-PRIVATE-REPRESENTATION-v1'
    || typeof manifest.salt !== 'string'
    || !/^[0-9a-f]{64}$/.test(manifest.salt)
    || !Array.isArray(manifest.entries)
    || manifest.entries.length < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (manifest.entries.length > V3_QVRP_ENTRY_MAXIMUM_COUNT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (manifestBytes.byteLength > V3_QVRP_MANIFEST_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const exactPaths = pathTrie();
  const foldedPaths = pathTrie();
  let previousName = null;
  for (const entry of manifest.entries) {
    exactKeys(entry, ENTRY_FIELDS);
    if (!Number.isSafeInteger(entry.length) || entry.length < 0
      || BigInt(entry.length) > V3_QVRP_WIRE_MAXIMUM_BYTES) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    validatePath(entry.logicalName, exactPaths, foldedPaths);
    if (previousName !== null && entry.logicalName <= previousName) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    previousName = entry.logicalName;
    if (entry.mediaType !== null
      && (typeof entry.mediaType !== 'string'
        || entry.mediaType.length > 127
        || !MEDIA_TYPE.test(entry.mediaType))) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    reference(entry.digest, 'representation-entry');
  }
}

export function exploratoryV3EntryReference(bytes, digestProvider, signal) {
  checkV3M2Cancellation(signal);
  let digest;
  try {
    digest = digestExploratoryV3HashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
        Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
        Object.freeze({ id: 3, type: 'OCTETS', value: bytes }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationEntryId,
      signal,
    });
  } catch (error) { mapDigest(error); }
  checkV3M2Cancellation(signal);
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

function manifestReference(manifest, manifestBytes, digestProvider, signal) {
  let digest;
  try {
    digest = digestExploratoryV3HashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: manifest.profile }),
        Object.freeze({ id: 2, type: 'OCTETS', value: fromHex(manifest.salt) }),
        Object.freeze({ id: 3, type: 'CANONICAL_JCS', value: manifestBytes }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationManifestRef,
      signal,
    });
  } catch (error) { mapDigest(error); }
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationManifestRef,
  });
}

async function* sourceRangeChunks(source, offset, byteLength, signal) {
  let position = offset;
  const end = offset + byteLength;
  while (position < end) {
    const length = Number(
      end - position > BigInt(V3_BYTE_SOURCE_READ_MAXIMUM_BYTES)
        ? BigInt(V3_BYTE_SOURCE_READ_MAXIMUM_BYTES) : end - position,
    );
    const chunk = await readExploratoryV3ByteSource({
      length,
      offset: position,
      signal,
      source,
    });
    try { yield chunk; } finally { chunk.fill(0); }
    position += BigInt(length);
  }
}

async function sourceEntryReference({ byteLength, digestProvider, offset, signal, source }) {
  let digest;
  try {
    digest = await digestExploratoryV3HashFrameStreaming({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
        Object.freeze({ id: 2, type: 'UINT64', value: byteLength }),
        Object.freeze({
          byteLength,
          chunks: sourceRangeChunks(source, offset, byteLength, signal),
          id: 3,
          type: 'OCTETS',
        }),
      ]),
      purpose: V3_DIGEST_PURPOSES.representationEntryId,
      signal,
    });
  } catch (error) { mapDigest(error); }
  checkV3M2Cancellation(signal);
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
}

export function readExploratoryV3RepresentationManifest({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  let decoded;
  try {
    decoded = decodeV3CanonicalJson(bytes, {
      maximumArrayItems: V3_QVRP_ENTRY_MAXIMUM_COUNT,
      maximumBytes: V3_QVRP_MANIFEST_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: 5,
      maximumStringUtf8Bytes: 1_024,
    });
  } catch (error) { mapDecoder(error); }
  validateManifest(decoded.value, decoded.canonicalBytes);
  return disabledV3M2Result({
    get canonicalBytes() { return Uint8Array.from(decoded.canonicalBytes); },
    manifest: decoded.value,
    reference: manifestReference(decoded.value, decoded.canonicalBytes, digestProvider, signal),
  });
}

function writeU64(view, offset, value) {
  view.setBigUint64(offset, BigInt(value), false);
}

function preflight(input) {
  if (input.byteLength > V3_QVRP_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (input.byteLength < V3_QVRP_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const manifestLength = view.getUint32(8, false);
  const entryCount = view.getUint32(12, false);
  const aggregate = view.getBigUint64(16, false);
  if (manifestLength > V3_QVRP_MANIFEST_MAXIMUM_BYTES
    || entryCount > V3_QVRP_ENTRY_MAXIMUM_COUNT
    || aggregate > V3_QVRP_WIRE_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (entryCount < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const declared = BigInt(V3_QVRP_HEADER_BYTES) + BigInt(manifestLength)
    + (8n * BigInt(entryCount)) + aggregate;
  if (declared > V3_QVRP_WIRE_MAXIMUM_BYTES
    || declared > BigInt(V3_QVRP_LOCAL_MAXIMUM_BYTES)) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (declared !== BigInt(input.byteLength)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return { aggregate, entryCount, manifestLength, view };
}

function preflightSourceHeader(headerBytes, totalBytes) {
  const view = new DataView(
    headerBytes.buffer,
    headerBytes.byteOffset,
    headerBytes.byteLength,
  );
  const manifestLength = view.getUint32(8, false);
  const entryCount = view.getUint32(12, false);
  const aggregate = view.getBigUint64(16, false);
  if (manifestLength > V3_QVRP_MANIFEST_MAXIMUM_BYTES
    || entryCount > V3_QVRP_ENTRY_MAXIMUM_COUNT
    || aggregate > V3_QVRP_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (manifestLength < 1 || entryCount < 1) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const declared = BigInt(V3_QVRP_HEADER_BYTES) + BigInt(manifestLength)
    + (8n * BigInt(entryCount)) + aggregate;
  if (declared > V3_QVRP_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (declared !== totalBytes) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return { aggregate, entryCount, manifestLength, view };
}

function validationSinkTotal(value) {
  let total;
  try { total = BigInt(value); } catch { failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID); }
  if ((typeof value !== 'bigint' && !Number.isSafeInteger(value))
    || total < 0n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (total > V3_QVRP_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  return total;
}

function checkValidationSinkCancellation(baseSignal, callSignal) {
  checkV3M2Cancellation(baseSignal);
  if (callSignal !== baseSignal) checkV3M2Cancellation(callSignal);
}

function normalizeValidationSinkFailure(error) {
  if (error instanceof V3M2Error) return error;
  if (error instanceof V3DigestProfileError) {
    if (error.code === V3_DIGEST_ERROR_CODES.CANCELLED) {
      return new V3M2Error(V3_M2_ERROR_CODES.CANCELLED);
    }
    return new V3M2Error(error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return new V3M2Error(V3_M2_ERROR_CODES.OPERATION_FAILED);
}

function wipeValidationSinkParser(state) {
  for (const value of [
    state.headerBytes,
    state.manifestBytes,
    state.canonicalManifest,
    state.entryLengthPrefix,
  ]) {
    try { value?.fill(0); } catch { /* detached internal validation buffer */ }
  }
  state.headerBytes = undefined;
  state.manifestBytes = undefined;
  state.canonicalManifest = undefined;
  state.entryLengthPrefix = undefined;
  state.entryDigest = undefined;
}

function latchValidationSinkFailure(state, error, baseSignal, callSignal) {
  try { checkValidationSinkCancellation(baseSignal, callSignal); } catch (cancelled) {
    state.terminal = 'failed';
    wipeValidationSinkParser(state);
    throw cancelled;
  }
  const normalized = normalizeValidationSinkFailure(error);
  if (normalized.code === V3_M2_ERROR_CODES.CANCELLED) {
    state.terminal = 'failed';
    wipeValidationSinkParser(state);
    throw normalized;
  }
  if (state.latchedError === undefined) state.latchedError = normalized;
  state.phase = 'discard';
  wipeValidationSinkParser(state);
}

function createEntryDigestState(digestProvider, byteLength, signal) {
  const prefix = encodeExploratoryV3HashFrame({
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: byteLength }),
      Object.freeze({ id: 3, type: 'OCTETS', value: new Uint8Array() }),
    ]),
    purpose: V3_DIGEST_PURPOSES.representationEntryId,
  });
  new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength)
    .setBigUint64(prefix.byteLength - 8, byteLength, false);
  try {
    checkV3M2Cancellation(signal);
    const stream = digestProvider.createStream({ signal });
    checkV3M2Cancellation(signal);
    stream.update(prefix);
    checkV3M2Cancellation(signal);
    return stream;
  } finally { prefix.fill(0); }
}

function finishValidationSinkEntry(state, signal) {
  checkV3M2Cancellation(signal);
  let digest;
  let computed;
  try {
    checkV3M2Cancellation(signal);
    digest = state.entryDigest.finalize();
    checkV3M2Cancellation(signal);
    requireUnsharedBytes(digest, 64);
    computed = createExploratoryV3TypedReference({
      digest,
      purpose: V3_DIGEST_PURPOSES.representationEntryId,
    });
  } finally { digest?.fill(0); }
  if (!compareV3TypedReferences(
    computed,
    state.manifest.entries[state.entryIndex].digest,
  )) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
  state.aggregate += state.entryLength;
  state.entryDigest = undefined;
  state.entryIndex += 1;
  state.entryLength = 0n;
  state.entryRemaining = 0n;
  if (state.entryIndex === state.header.entryCount) {
    if (state.aggregate !== state.header.aggregate) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    state.phase = 'done';
    return;
  }
  state.entryLengthPrefix = new Uint8Array(8);
  state.entryLengthPrefixBytes = 0;
  state.phase = 'entry-prefix';
}

function parseValidationSinkManifest(state) {
  if (state.metadataOnly !== undefined) {
    const released = state.metadataOnly.onControlBuffered(Object.freeze({
      byteLength: V3_QVRP_HEADER_BYTES + state.manifestBytes.byteLength,
    }));
    if (released !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  let decoded;
  try {
    decoded = decodeV3CanonicalJson(state.manifestBytes, {
      maximumArrayItems: V3_QVRP_ENTRY_MAXIMUM_COUNT,
      maximumBytes: V3_QVRP_MANIFEST_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: 5,
      maximumStringUtf8Bytes: 1_024,
    });
  } catch (error) { mapDecoder(error); }
  validateManifest(decoded.value, decoded.canonicalBytes);
  if (decoded.value.entries.length !== state.header.entryCount) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  state.manifest = decoded.value;
  state.canonicalManifest = state.metadataOnly === undefined
    ? Uint8Array.from(decoded.canonicalBytes) : decoded.canonicalBytes;
  state.manifestBytes.fill(0);
  state.manifestBytes = undefined;
  state.entryLengthPrefix = new Uint8Array(8);
  state.phase = 'entry-prefix';
}

function rebuildValidationSinkControl(state) {
  const controlBytes = new Uint8Array(
    V3_QVRP_HEADER_BYTES + state.canonicalManifest.byteLength,
  );
  controlBytes.set(MAGIC);
  const view = new DataView(controlBytes.buffer);
  view.setUint16(4, 1, false);
  view.setUint16(6, 0, false);
  view.setUint32(8, state.canonicalManifest.byteLength, false);
  view.setUint32(12, state.header.entryCount, false);
  view.setBigUint64(16, state.header.aggregate, false);
  controlBytes.set(state.canonicalManifest, V3_QVRP_HEADER_BYTES);
  return controlBytes;
}

function parseValidationSinkHeader(state) {
  const header = preflightSourceHeader(state.headerBytes, state.totalByteLength);
  if (!timingSafeEqual(state.headerBytes.subarray(0, 4), MAGIC)
    || header.view.getUint16(4, false) !== 1
    || header.view.getUint16(6, false) !== 0) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  state.header = Object.freeze({
    aggregate: header.aggregate,
    entryCount: header.entryCount,
    manifestLength: header.manifestLength,
  });
  state.headerBytes.fill(0);
  state.headerBytes = undefined;
  state.manifestBytes = new Uint8Array(header.manifestLength);
  state.phase = 'manifest';
}

function processValidationSinkBytes(state, bytes, signal) {
  let cursor = 0;
  while (cursor < bytes.byteLength) {
    checkV3M2Cancellation(signal);
    if (state.phase === 'done') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    if (state.phase === 'header') {
      const take = Math.min(
        bytes.byteLength - cursor,
        V3_QVRP_HEADER_BYTES - state.headerBytesWritten,
      );
      state.headerBytes.set(bytes.subarray(cursor, cursor + take), state.headerBytesWritten);
      state.headerBytesWritten += take;
      state.processed += BigInt(take);
      cursor += take;
      if (state.headerBytesWritten === V3_QVRP_HEADER_BYTES) parseValidationSinkHeader(state);
      continue;
    }
    if (state.phase === 'manifest') {
      const take = Math.min(
        bytes.byteLength - cursor,
        state.manifestBytes.byteLength - state.manifestBytesWritten,
      );
      state.manifestBytes.set(bytes.subarray(cursor, cursor + take), state.manifestBytesWritten);
      state.manifestBytesWritten += take;
      state.processed += BigInt(take);
      cursor += take;
      if (state.manifestBytesWritten === state.manifestBytes.byteLength) {
        parseValidationSinkManifest(state);
      }
      continue;
    }
    if (state.phase === 'entry-prefix') {
      const take = Math.min(
        bytes.byteLength - cursor,
        8 - state.entryLengthPrefixBytes,
      );
      state.entryLengthPrefix.set(
        bytes.subarray(cursor, cursor + take),
        state.entryLengthPrefixBytes,
      );
      state.entryLengthPrefixBytes += take;
      state.processed += BigInt(take);
      cursor += take;
      if (state.entryLengthPrefixBytes !== 8) continue;
      const byteLength = new DataView(
        state.entryLengthPrefix.buffer,
        state.entryLengthPrefix.byteOffset,
        state.entryLengthPrefix.byteLength,
      ).getBigUint64(0, false);
      state.entryLengthPrefix.fill(0);
      state.entryLengthPrefix = undefined;
      if (byteLength !== BigInt(state.manifest.entries[state.entryIndex].length)
        || byteLength > state.totalByteLength - state.processed) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      state.entryLength = byteLength;
      state.entryRemaining = byteLength;
      state.entryDigest = createEntryDigestState(state.digestProvider, byteLength, signal);
      state.phase = 'entry-body';
      if (byteLength === 0n) finishValidationSinkEntry(state, signal);
      continue;
    }
    if (state.phase === 'entry-body') {
      const take = Number(state.entryRemaining > BigInt(bytes.byteLength - cursor)
        ? BigInt(bytes.byteLength - cursor) : state.entryRemaining);
      const part = bytes.subarray(cursor, cursor + take);
      checkV3M2Cancellation(signal);
      state.entryDigest.update(part);
      checkV3M2Cancellation(signal);
      state.entryRemaining -= BigInt(take);
      state.processed += BigInt(take);
      cursor += take;
      if (state.entryRemaining === 0n) finishValidationSinkEntry(state, signal);
      continue;
    }
    failV3M2(V3_M2_ERROR_CODES.OPERATION_FAILED);
  }
}

export function createExploratoryV3QvrpValidationSink({
  digestProvider,
  metadataOnly,
  replayExpectedValidation,
  signal: baseSignal,
  totalByteLength,
}) {
  checkV3M2Cancellation(baseSignal);
  const total = validationSinkTotal(totalByteLength);
  let normalizedMetadataOnly;
  if (metadataOnly !== undefined && replayExpectedValidation !== undefined) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (metadataOnly !== undefined) {
    exactKeys(metadataOnly, [
      'expectedRepresentationReference',
      'onControlBuffered',
      'onControlRebuilt',
    ]);
    if (typeof metadataOnly.onControlBuffered !== 'function'
      || typeof metadataOnly.onControlRebuilt !== 'function') {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    normalizedMetadataOnly = Object.freeze({
      expectedRepresentationReference: reference(
        metadataOnly.expectedRepresentationReference,
        'representation-manifest',
      ),
      onControlBuffered: metadataOnly.onControlBuffered,
      onControlRebuilt: metadataOnly.onControlRebuilt,
    });
  } else if (replayExpectedValidation !== undefined) {
    exactKeys(replayExpectedValidation, [
      'expectedRepresentationReference',
      'onControlBuffered',
    ]);
    if (typeof replayExpectedValidation.onControlBuffered !== 'function') {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    normalizedMetadataOnly = Object.freeze({
      expectedRepresentationReference: reference(
        replayExpectedValidation.expectedRepresentationReference,
        'representation-manifest',
      ),
      onControlBuffered: replayExpectedValidation.onControlBuffered,
      onControlRebuilt: undefined,
    });
  }
  const state = {
    aggregate: 0n,
    canonicalManifest: undefined,
    digestProvider,
    entryDigest: undefined,
    entryIndex: 0,
    entryLength: 0n,
    entryLengthPrefix: undefined,
    entryLengthPrefixBytes: 0,
    entryRemaining: 0n,
    header: undefined,
    headerBytes: new Uint8Array(V3_QVRP_HEADER_BYTES),
    headerBytesWritten: 0,
    latchedError: total < BigInt(V3_QVRP_HEADER_BYTES)
      ? new V3M2Error(V3_M2_ERROR_CODES.FORMAT_INVALID) : undefined,
    manifest: undefined,
    manifestBytes: undefined,
    manifestBytesWritten: 0,
    metadataOnly: normalizedMetadataOnly,
    phase: total < BigInt(V3_QVRP_HEADER_BYTES) ? 'discard' : 'header',
    processed: 0n,
    received: 0n,
    result: undefined,
    terminal: undefined,
    totalByteLength: total,
  };
  if (state.phase === 'discard') wipeValidationSinkParser(state);

  async function write({ bytes, offset, signal }) {
    checkValidationSinkCancellation(baseSignal, signal);
    if (state.terminal !== undefined
      || !Number.isSafeInteger(offset)
      || offset < 0
      || BigInt(offset) !== state.received) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    requireUnsharedBytes(bytes);
    if (bytes.byteLength < 1
      || bytes.byteLength > V3_BYTE_SOURCE_READ_MAXIMUM_BYTES
      || state.received + BigInt(bytes.byteLength) > state.totalByteLength) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    const snapshot = state.metadataOnly === undefined ? Uint8Array.from(bytes) : bytes;
    try {
      if (state.latchedError === undefined) {
        try { processValidationSinkBytes(state, snapshot, signal ?? baseSignal); }
        catch (error) { latchValidationSinkFailure(state, error, baseSignal, signal); }
      }
      state.received += BigInt(snapshot.byteLength);
      return true;
    } finally {
      if (state.metadataOnly === undefined) snapshot.fill(0);
    }
  }

  async function finish({ signal } = {}) {
    checkValidationSinkCancellation(baseSignal, signal);
    if (state.terminal === 'finished') return state.result;
    if (state.terminal !== undefined || state.received !== state.totalByteLength) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    if (state.latchedError !== undefined) {
      state.terminal = 'failed';
      throw state.latchedError;
    }
    if (state.phase !== 'done' || state.processed !== state.totalByteLength) {
      state.terminal = 'failed';
      wipeValidationSinkParser(state);
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    const representationReference = manifestReference(
      state.manifest,
      state.canonicalManifest,
      state.digestProvider,
      signal ?? baseSignal,
    );
    if (state.metadataOnly !== undefined && !compareV3TypedReferences(
      representationReference,
      state.metadataOnly.expectedRepresentationReference,
    )) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    const metrics = Object.freeze({
      aggregateEntryBytes: Number(state.header.aggregate),
      entryCount: state.header.entryCount,
      manifestBytes: state.header.manifestLength,
      streamBytes: Number(state.totalByteLength),
    });
    if (state.metadataOnly !== undefined) {
      if (state.metadataOnly.onControlRebuilt !== undefined) {
        let rebuiltControl;
        try {
          rebuiltControl = rebuildValidationSinkControl(state);
          if (state.metadataOnly.onControlRebuilt(rebuiltControl) !== true) {
            failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
          }
          rebuiltControl = undefined;
        } finally {
          try { rebuiltControl?.fill(0); } catch { /* detached rebuilt control */ }
        }
      }
      state.result = disabledV3M2Result({
        manifest: state.manifest,
        metrics,
        representationReference,
      });
      METADATA_ONLY_VALIDATIONS.add(state.result);
    } else {
      const resultManifestBytes = Uint8Array.from(state.canonicalManifest);
      state.result = disabledV3M2Result({
        manifest: state.manifest,
        get manifestBytes() { return Uint8Array.from(resultManifestBytes); },
        metrics,
        representationReference,
      });
    }
    state.terminal = 'finished';
    return state.result;
  }

  async function rollback() {
    if (state.terminal !== 'rolled-back') {
      wipeValidationSinkParser(state);
      state.terminal = 'rolled-back';
    }
    return true;
  }

  return disabledV3M2Result({ finish, rollback, write });
}

export function isExploratoryV3MetadataOnlyQvrpValidation(value) {
  return METADATA_ONLY_VALIDATIONS.has(value);
}

export async function readExploratoryV3QvrpSource({ source, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3ImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(V3_QVRP_HEADER_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_QVRP_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const headerBytes = await readExploratoryV3ByteSource({
    length: V3_QVRP_HEADER_BYTES,
    offset: 0n,
    signal,
    source,
  });
  let manifestBytes;
  try {
    const header = preflightSourceHeader(headerBytes, source.byteLength);
    if (!timingSafeEqual(headerBytes.subarray(0, 4), MAGIC)
      || header.view.getUint16(4, false) !== 1
      || header.view.getUint16(6, false) !== 0) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    manifestBytes = await readExploratoryV3ByteSource({
      length: header.manifestLength,
      offset: BigInt(V3_QVRP_HEADER_BYTES),
      signal,
      source,
    });
    let decoded;
    try {
      decoded = decodeV3CanonicalJson(manifestBytes, {
        maximumArrayItems: V3_QVRP_ENTRY_MAXIMUM_COUNT,
        maximumBytes: V3_QVRP_MANIFEST_MAXIMUM_BYTES,
        maximumDepth: 4,
        maximumObjectMembers: 5,
        maximumStringUtf8Bytes: 1_024,
      });
    } catch (error) { mapDecoder(error); }
    validateManifest(decoded.value, decoded.canonicalBytes);
    if (decoded.value.entries.length !== header.entryCount) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }

    const entryRanges = [];
    let aggregate = 0n;
    let offset = BigInt(V3_QVRP_HEADER_BYTES + header.manifestLength);
    for (let index = 0; index < header.entryCount; index += 1) {
      checkV3M2Cancellation(signal);
      const prefix = await readExploratoryV3ByteSource({
        length: 8,
        offset,
        signal,
        source,
      });
      let byteLength;
      try {
        byteLength = new DataView(
          prefix.buffer,
          prefix.byteOffset,
          prefix.byteLength,
        ).getBigUint64(0, false);
      } finally { prefix.fill(0); }
      offset += 8n;
      if (byteLength !== BigInt(decoded.value.entries[index].length)
        || byteLength > source.byteLength - offset) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      const computed = await sourceEntryReference({
        byteLength,
        digestProvider,
        offset,
        signal,
        source,
      });
      if (!compareV3TypedReferences(computed, decoded.value.entries[index].digest)) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      }
      entryRanges.push(Object.freeze({ byteLength, index, offset }));
      aggregate += byteLength;
      offset += byteLength;
    }
    if (offset !== source.byteLength || aggregate !== header.aggregate) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }

    const canonicalManifest = Uint8Array.from(decoded.canonicalBytes);
    const result = disabledV3M2Result({
      manifest: decoded.value,
      get manifestBytes() { return Uint8Array.from(canonicalManifest); },
      metrics: Object.freeze({
        aggregateEntryBytes: Number(header.aggregate),
        entryCount: header.entryCount,
        manifestBytes: header.manifestLength,
        streamBytes: Number(source.byteLength),
      }),
      representationReference: manifestReference(
        decoded.value,
        decoded.canonicalBytes,
        digestProvider,
        signal,
      ),
    });
    SOURCE_INTERNALS.set(result, Object.freeze({ entryRanges, source }));
    return result;
  } finally {
    headerBytes.fill(0);
    manifestBytes?.fill(0);
  }
}

function entryView(source, range) {
  return defineExploratoryV3ImmutableByteSource({
    byteLength: range.byteLength,
    read: ({ length, offset, signal }) => readExploratoryV3ByteSource({
      length,
      offset: range.offset + offset,
      signal,
      source,
    }),
  });
}

export function withExploratoryV3ValidatedQvrpEntrySources({
  consume,
  qvrp,
  signal,
}) {
  checkV3M2Cancellation(signal);
  if (typeof consume !== 'function' || !SOURCE_INTERNALS.has(qvrp)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const internal = SOURCE_INTERNALS.get(qvrp);
  const entries = internal.entryRanges.map((range) => Object.freeze({
    byteLength: range.byteLength,
    index: range.index,
    logicalName: qvrp.manifest.entries[range.index].logicalName,
    mediaType: qvrp.manifest.entries[range.index].mediaType,
    source: entryView(internal.source, range),
  }));
  checkV3M2Cancellation(signal);
  return consume(Object.freeze(entries));
}

export function readExploratoryV3Qvrp({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  if (bytes.byteLength > V3_QVRP_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  return readOwnedQvrp(Uint8Array.from(bytes), digestProvider, signal);
}

function readOwnedQvrp(input, digestProvider, signal) {
  let decoded;
  try {
    checkV3M2Cancellation(signal);
    const header = preflight(input);
    if (!timingSafeEqual(input.subarray(0, 4), MAGIC)
      || header.view.getUint16(4, false) !== 1
      || header.view.getUint16(6, false) !== 0) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    const manifestEnd = V3_QVRP_HEADER_BYTES + header.manifestLength;
    const manifestBytes = input.subarray(V3_QVRP_HEADER_BYTES, manifestEnd);
    try {
      decoded = decodeV3CanonicalJson(manifestBytes, {
        maximumArrayItems: V3_QVRP_ENTRY_MAXIMUM_COUNT,
        maximumBytes: V3_QVRP_MANIFEST_MAXIMUM_BYTES,
        maximumDepth: 4,
        maximumObjectMembers: 5,
        maximumStringUtf8Bytes: 1_024,
      });
    } catch (error) { mapDecoder(error); }
    validateManifest(decoded.value, decoded.canonicalBytes);
    if (decoded.value.entries.length !== header.entryCount) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    const entries = [];
    let offset = manifestEnd;
    let aggregate = 0n;
    for (let index = 0; index < header.entryCount; index += 1) {
      checkV3M2Cancellation(signal);
      if (offset > input.byteLength - 8) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      const length = header.view.getBigUint64(offset, false);
      offset += 8;
      if (length !== BigInt(decoded.value.entries[index].length)
        || length > BigInt(input.byteLength - offset)) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      const end = offset + Number(length);
      const entryBytes = input.subarray(offset, end);
      entries.push(entryBytes);
      const computed = exploratoryV3EntryReference(entryBytes, digestProvider, signal);
      if (!compareV3TypedReferences(computed, decoded.value.entries[index].digest)) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      }
      aggregate += length;
      offset = end;
    }
    if (offset !== input.byteLength || aggregate !== header.aggregate) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    const representationReference = manifestReference(
      decoded.value, decoded.canonicalBytes, digestProvider, signal,
    );
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(input); },
      dispose() { input.fill(0); },
      get entries() { return entries.map((entry) => Uint8Array.from(entry)); },
      manifest: decoded.value,
      get manifestBytes() { return Uint8Array.from(manifestBytes); },
      metrics: Object.freeze({
        aggregateEntryBytes: Number(header.aggregate),
        entryCount: header.entryCount,
        manifestBytes: header.manifestLength,
        streamBytes: input.byteLength,
      }),
      representationReference,
    });
  } catch (error) {
    input.fill(0);
    throw error;
  } finally {
    decoded?.canonicalBytes.fill(0);
  }
}

// A bounded, borrowed view of the exact wire bytes. Only the control prefix is
// retained; the entry comes from the verified source on every consuming pass.
export async function withExploratoryV3SingleEntryQvrpSource({ source, privateMetadata, salt, digestProvider, signal }, consume) {
  checkV3M2Cancellation(signal);
  const metadata = assertExploratoryV3PrivateEntryMetadata(privateMetadata);
  if (typeof consume !== 'function' || typeof salt !== 'string' || !/^[0-9a-f]{64}$/.test(salt)
    || !isExploratoryV3StableSnapshotByteSource(source, digestProvider)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (source.byteLength > BigInt(V3_STREAMED_CREATION_MAXIMUM_ENTRY_BYTES)) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  const digest = await sourceEntryReference({ source, byteLength: source.byteLength, offset: 0n, digestProvider, signal });
  const manifest = { entries: [{ ...metadata, length: Number(source.byteLength), digest }], profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt, schema: 'quantum-vault-private-representation-manifest/v3', version: 3 };
  const manifestBytes = canonicalizeJsonToBytes(manifest);
  let prefix, expectedPlaintextSha3_512, active = true;
  try {
    const representationRootRef = readExploratoryV3RepresentationManifest({ bytes: manifestBytes, digestProvider, signal }).reference;
    prefix = new Uint8Array(V3_QVRP_HEADER_BYTES + manifestBytes.length + 8);
    prefix.set(MAGIC);
    const view = new DataView(prefix.buffer);
    view.setUint16(4, 1);
    view.setUint32(8, manifestBytes.length);
    view.setUint32(12, 1);
    writeU64(view, 16, source.byteLength);
    prefix.set(manifestBytes, V3_QVRP_HEADER_BYTES);
    writeU64(view, prefix.length - 8, source.byteLength);
    const byteLength = BigInt(prefix.length) + source.byteLength;
    const representation = defineExploratoryV3ImmutableByteSource({ byteLength, async read({ offset, length, signal: readSignal }) {
      if (!active) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      const at = Number(offset);
      const controlBytes = Math.max(0, Math.min(length, prefix.length - at));
      if (controlBytes === length) return prefix.slice(at, at + length);
      const chunk = await readExploratoryV3ByteSource({ source, signal: readSignal,
        offset: BigInt(at + controlBytes - prefix.length), length: length - controlBytes });
      if (!active) { chunk.fill(0); failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED); }
      if (!controlBytes) return chunk;
      try {
        const out = new Uint8Array(length);
        out.set(prefix.subarray(at));
        out.set(chunk, controlBytes);
        return out;
      } finally { chunk.fill(0); }
    } });
    const hash = digestProvider.createStream({ signal });
    hash.update(prefix);
    for await (const chunk of sourceRangeChunks(source, 0n, source.byteLength, signal)) hash.update(chunk);
    expectedPlaintextSha3_512 = requireUnsharedBytes(hash.finalize(), 64);
    const result = await consume(Object.freeze({ source: representation, representationRootRef, expectedPlaintextSha3_512 }));
    checkV3M2Cancellation(signal);
    return result;
  } finally {
    active = false;
    prefix?.fill(0);
    manifestBytes.fill(0);
    expectedPlaintextSha3_512?.fill(0);
  }
}

export function writeExploratoryV3Qvrp({ digestProvider, entries, manifest, signal }) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(entries)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  let manifestBytes;
  try { manifestBytes = canonicalizeJsonToBytes(manifest); } catch { failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID); }
  validateManifest(manifest, manifestBytes);
  if (entries.length !== manifest.entries.length) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const snapshots = [];
  let aggregate = 0;
  try {
    for (const entry of entries) snapshots.push(Uint8Array.from(requireUnsharedBytes(entry)));
    for (let index = 0; index < snapshots.length; index += 1) {
      checkV3M2Cancellation(signal);
      const entry = snapshots[index];
      if (entry.byteLength !== manifest.entries[index].length
        || !compareV3TypedReferences(
          exploratoryV3EntryReference(entry, digestProvider, signal), manifest.entries[index].digest,
        )) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      aggregate += entry.byteLength;
    }
    const total = V3_QVRP_HEADER_BYTES + manifestBytes.byteLength + (8 * entries.length) + aggregate;
    if (!Number.isSafeInteger(total) || total > V3_QVRP_LOCAL_MAXIMUM_BYTES) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    const output = new Uint8Array(total);
    const view = new DataView(output.buffer);
    output.set(MAGIC);
    view.setUint16(4, 1, false);
    view.setUint16(6, 0, false);
    view.setUint32(8, manifestBytes.byteLength, false);
    view.setUint32(12, entries.length, false);
    writeU64(view, 16, aggregate);
    output.set(manifestBytes, V3_QVRP_HEADER_BYTES);
    let offset = V3_QVRP_HEADER_BYTES + manifestBytes.byteLength;
    for (const entry of snapshots) {
      writeU64(view, offset, entry.byteLength);
      offset += 8;
      output.set(entry, offset);
      offset += entry.byteLength;
    }
    return readOwnedQvrp(output, digestProvider, signal);
  } finally {
    for (const snapshot of snapshots) snapshot.fill(0);
    manifestBytes.fill(0);
  }
}
