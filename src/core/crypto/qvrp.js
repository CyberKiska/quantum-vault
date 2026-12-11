import { fromHex, timingSafeEqual } from './bytes.js';
import { canonicalizeJsonToBytes } from './manifest/jcs.js';
import {
  DIGEST_ERROR_CODES,
  DIGEST_PURPOSES,
  DigestProfileError,
  compareTypedReferences,
  createTypedReference,
  digestHashFrame,
  digestHashFrameStreaming,
  encodeHashFrame,
  validateTypedReference,
} from './digest-profile.js';
import { decodeCanonicalJson } from './format/canonical-json.js';
import { DECODER_ERROR_CODES, DecoderError } from './format/errors.js';
import {
  ERROR_CODES,
  QvError,
  checkCancellation,
  disabledResult,
  failQv,
  requireUnsharedBytes,
} from './common.js';
import {
  BYTE_SOURCE_READ_MAXIMUM_BYTES,
  defineImmutableByteSource,
  isImmutableByteSource,
  isStableSnapshotByteSource,
  readByteSource,
  withPrefixedByteSource,
} from './byte-source.js';

export const STREAMED_CREATION_MAXIMUM_ENTRY_BYTES = 1_000_000_000;
export const QVRP_HEADER_BYTES = 24;
export const QVRP_MANIFEST_MAXIMUM_BYTES = 1_048_552;
export const QVRP_ENTRY_MAXIMUM_COUNT = 4_096;
export const QVRP_WIRE_MAXIMUM_BYTES = 17_179_869_184n;
export const QVRP_LOCAL_MAXIMUM_BYTES = 8 * 1024 * 1024;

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
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
}

function mapDecoder(error) {
  if (error instanceof DecoderError) {
    failQv(error.code === DECODER_ERROR_CODES.RESOURCE_LIMIT
      ? ERROR_CODES.RESOURCE_LIMIT : ERROR_CODES.FORMAT_INVALID);
  }
  throw error;
}

function mapDigest(error) {
  if (error instanceof DigestProfileError) {
    if (error.code === DIGEST_ERROR_CODES.CANCELLED) {
      failQv(ERROR_CODES.CANCELLED);
    }
    failQv(error.code === DIGEST_ERROR_CODES.RESOURCE_LIMIT
      ? ERROR_CODES.RESOURCE_LIMIT : ERROR_CODES.FORMAT_INVALID);
  }
  throw error;
}

function reference(value, objectType) {
  let normalized;
  try { normalized = validateTypedReference(value); } catch (error) { mapDigest(error); }
  if (normalized.objectType !== objectType) failQv(ERROR_CODES.FORMAT_INVALID);
  return normalized;
}

function insertPath(trie, segments) {
  let node = trie;
  for (const segment of segments) {
    if (node.terminal) failQv(ERROR_CODES.FORMAT_INVALID);
    let child = node.children.get(segment);
    if (!child) {
      child = { children: new Map(), terminal: false };
      node.children.set(segment, child);
    }
    node = child;
  }
  if (node.terminal || node.children.size !== 0) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  node.terminal = true;
}

function pathTrie() {
  return { children: new Map(), terminal: false };
}

function validatePath(name, exactPaths, foldedPaths) {
  if (typeof name !== 'string' || name.length < 1 || name.length > 1_024
    || [...name].some((character) => character.codePointAt(0) > 0x7f)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  const segments = name.split('/');
  if (segments.length < 1 || segments.length > 32) failQv(ERROR_CODES.FORMAT_INVALID);
  for (const segment of segments) {
    if (!SEGMENT.test(segment) || DEVICES.has(segment.split('.')[0].toUpperCase())) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
  }
  insertPath(exactPaths, segments);
  insertPath(foldedPaths, segments.map(
    (segment) => segment.replace(/[A-Z]/g, (character) => character.toLowerCase()),
  ));
}

// The operator's private choice for one entry: a path under the representation path profile and an optional
// media type, validated exactly as a manifest entry is.
export function assertPrivateEntryMetadata(metadata) {
  exactKeys(metadata, ['logicalName', 'mediaType']);
  validatePath(metadata.logicalName, pathTrie(), pathTrie());
  if (metadata.mediaType !== null
    && (typeof metadata.mediaType !== 'string' || metadata.mediaType.length > 127
      || !MEDIA_TYPE.test(metadata.mediaType))) failQv(ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({ logicalName: metadata.logicalName, mediaType: metadata.mediaType });
}

// The bounded product creator accepts a portable, case-unambiguous directory tree on APFS.
export function validateMultiEntryNames(entries) {
  if (!Array.isArray(entries) || entries.length < 2 || entries.length > 16) failQv(ERROR_CODES.RESOURCE_LIMIT);
  const exactPaths = pathTrie(), foldedPaths = pathTrie(), directories = new Map();
  for (const { logicalName, mediaType } of entries) {
    assertPrivateEntryMetadata({ logicalName, mediaType });
    validatePath(logicalName, exactPaths, foldedPaths);
    let prefix = '';
    for (const segment of logicalName.split('/').slice(0, -1)) {
      prefix += segment + '/';
      const folded = prefix.toLowerCase();
      if (directories.has(folded) && directories.get(folded) !== prefix) failQv(ERROR_CODES.FORMAT_INVALID);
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
    || manifest.entries.length < 1) failQv(ERROR_CODES.FORMAT_INVALID);
  if (manifest.entries.length > QVRP_ENTRY_MAXIMUM_COUNT) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  if (manifestBytes.byteLength > QVRP_MANIFEST_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  const exactPaths = pathTrie();
  const foldedPaths = pathTrie();
  let previousName = null;
  for (const entry of manifest.entries) {
    exactKeys(entry, ENTRY_FIELDS);
    if (!Number.isSafeInteger(entry.length) || entry.length < 0
      || BigInt(entry.length) > QVRP_WIRE_MAXIMUM_BYTES) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
    validatePath(entry.logicalName, exactPaths, foldedPaths);
    if (previousName !== null && entry.logicalName <= previousName) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
    previousName = entry.logicalName;
    if (entry.mediaType !== null
      && (typeof entry.mediaType !== 'string'
        || entry.mediaType.length > 127
        || !MEDIA_TYPE.test(entry.mediaType))) failQv(ERROR_CODES.FORMAT_INVALID);
    reference(entry.digest, 'representation-entry');
  }
}

export function entryReference(bytes, digestProvider, signal) {
  checkCancellation(signal);
  let digest;
  try {
    digest = digestHashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
        Object.freeze({ id: 2, type: 'UINT64', value: bytes.byteLength }),
        Object.freeze({ id: 3, type: 'OCTETS', value: bytes }),
      ]),
      purpose: DIGEST_PURPOSES.representationEntryId,
      signal,
    });
  } catch (error) { mapDigest(error); }
  checkCancellation(signal);
  return createTypedReference({
    digest,
    purpose: DIGEST_PURPOSES.representationEntryId,
  });
}

function manifestReference(manifest, manifestBytes, digestProvider, signal) {
  let digest;
  try {
    digest = digestHashFrame({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: manifest.profile }),
        Object.freeze({ id: 2, type: 'OCTETS', value: fromHex(manifest.salt) }),
        Object.freeze({ id: 3, type: 'CANONICAL_JCS', value: manifestBytes }),
      ]),
      purpose: DIGEST_PURPOSES.representationManifestRef,
      signal,
    });
  } catch (error) { mapDigest(error); }
  return createTypedReference({
    digest,
    purpose: DIGEST_PURPOSES.representationManifestRef,
  });
}

async function* sourceRangeChunks(source, offset, byteLength, signal) {
  let position = offset;
  const end = offset + byteLength;
  while (position < end) {
    const length = Number(
      end - position > BigInt(BYTE_SOURCE_READ_MAXIMUM_BYTES)
        ? BigInt(BYTE_SOURCE_READ_MAXIMUM_BYTES) : end - position,
    );
    const chunk = await readByteSource({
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
    digest = await digestHashFrameStreaming({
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
      purpose: DIGEST_PURPOSES.representationEntryId,
      signal,
    });
  } catch (error) { mapDigest(error); }
  checkCancellation(signal);
  return createTypedReference({
    digest,
    purpose: DIGEST_PURPOSES.representationEntryId,
  });
}

export function readRepresentationManifest({ bytes, digestProvider, signal }) {
  checkCancellation(signal);
  requireUnsharedBytes(bytes);
  let decoded;
  try {
    decoded = decodeCanonicalJson(bytes, {
      maximumArrayItems: QVRP_ENTRY_MAXIMUM_COUNT,
      maximumBytes: QVRP_MANIFEST_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: 5,
      maximumStringUtf8Bytes: 1_024,
    });
  } catch (error) { mapDecoder(error); }
  validateManifest(decoded.value, decoded.canonicalBytes);
  return disabledResult({
    get canonicalBytes() { return Uint8Array.from(decoded.canonicalBytes); },
    manifest: decoded.value,
    reference: manifestReference(decoded.value, decoded.canonicalBytes, digestProvider, signal),
  });
}

function writeU64(view, offset, value) {
  view.setBigUint64(offset, BigInt(value), false);
}

function preflight(input) {
  if (input.byteLength > QVRP_LOCAL_MAXIMUM_BYTES) failQv(ERROR_CODES.RESOURCE_LIMIT);
  if (input.byteLength < QVRP_HEADER_BYTES) failQv(ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const manifestLength = view.getUint32(8, false);
  const entryCount = view.getUint32(12, false);
  const aggregate = view.getBigUint64(16, false);
  if (manifestLength > QVRP_MANIFEST_MAXIMUM_BYTES
    || entryCount > QVRP_ENTRY_MAXIMUM_COUNT
    || aggregate > QVRP_WIRE_MAXIMUM_BYTES) failQv(ERROR_CODES.RESOURCE_LIMIT);
  if (entryCount < 1) failQv(ERROR_CODES.FORMAT_INVALID);
  const declared = BigInt(QVRP_HEADER_BYTES) + BigInt(manifestLength)
    + (8n * BigInt(entryCount)) + aggregate;
  if (declared > QVRP_WIRE_MAXIMUM_BYTES
    || declared > BigInt(QVRP_LOCAL_MAXIMUM_BYTES)) failQv(ERROR_CODES.RESOURCE_LIMIT);
  if (declared !== BigInt(input.byteLength)) failQv(ERROR_CODES.FORMAT_INVALID);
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
  if (manifestLength > QVRP_MANIFEST_MAXIMUM_BYTES
    || entryCount > QVRP_ENTRY_MAXIMUM_COUNT
    || aggregate > QVRP_WIRE_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  if (manifestLength < 1 || entryCount < 1) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  const declared = BigInt(QVRP_HEADER_BYTES) + BigInt(manifestLength)
    + (8n * BigInt(entryCount)) + aggregate;
  if (declared > QVRP_WIRE_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  if (declared !== totalBytes) failQv(ERROR_CODES.FORMAT_INVALID);
  return { aggregate, entryCount, manifestLength, view };
}

function validationSinkTotal(value) {
  let total;
  try { total = BigInt(value); } catch { failQv(ERROR_CODES.FORMAT_INVALID); }
  if ((typeof value !== 'bigint' && !Number.isSafeInteger(value))
    || total < 0n) failQv(ERROR_CODES.FORMAT_INVALID);
  if (total > QVRP_WIRE_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  return total;
}

function checkValidationSinkCancellation(baseSignal, callSignal) {
  checkCancellation(baseSignal);
  if (callSignal !== baseSignal) checkCancellation(callSignal);
}

function normalizeValidationSinkFailure(error) {
  if (error instanceof QvError) return error;
  if (error instanceof DigestProfileError) {
    if (error.code === DIGEST_ERROR_CODES.CANCELLED) {
      return new QvError(ERROR_CODES.CANCELLED);
    }
    return new QvError(error.code === DIGEST_ERROR_CODES.RESOURCE_LIMIT
      ? ERROR_CODES.RESOURCE_LIMIT : ERROR_CODES.FORMAT_INVALID);
  }
  return new QvError(ERROR_CODES.OPERATION_FAILED);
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
  if (normalized.code === ERROR_CODES.CANCELLED) {
    state.terminal = 'failed';
    wipeValidationSinkParser(state);
    throw normalized;
  }
  if (state.latchedError === undefined) state.latchedError = normalized;
  state.phase = 'discard';
  wipeValidationSinkParser(state);
}

function createEntryDigestState(digestProvider, byteLength, signal) {
  const prefix = encodeHashFrame({
    fields: Object.freeze([
      Object.freeze({ id: 1, type: 'ASCII_ID', value: 'QV-REPRESENTATION-ENTRY-BYTES-v1' }),
      Object.freeze({ id: 2, type: 'UINT64', value: byteLength }),
      Object.freeze({ id: 3, type: 'OCTETS', value: new Uint8Array() }),
    ]),
    purpose: DIGEST_PURPOSES.representationEntryId,
  });
  new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength)
    .setBigUint64(prefix.byteLength - 8, byteLength, false);
  try {
    checkCancellation(signal);
    const stream = digestProvider.createStream({ signal });
    checkCancellation(signal);
    stream.update(prefix);
    checkCancellation(signal);
    return stream;
  } finally { prefix.fill(0); }
}

function finishValidationSinkEntry(state, signal) {
  checkCancellation(signal);
  let digest;
  let computed;
  try {
    checkCancellation(signal);
    digest = state.entryDigest.finalize();
    checkCancellation(signal);
    requireUnsharedBytes(digest, 64);
    computed = createTypedReference({
      digest,
      purpose: DIGEST_PURPOSES.representationEntryId,
    });
  } finally { digest?.fill(0); }
  if (!compareTypedReferences(
    computed,
    state.manifest.entries[state.entryIndex].digest,
  )) failQv(ERROR_CODES.FIXITY_FAILED);
  state.aggregate += state.entryLength;
  state.entryDigest = undefined;
  state.entryIndex += 1;
  state.entryLength = 0n;
  state.entryRemaining = 0n;
  if (state.entryIndex === state.header.entryCount) {
    if (state.aggregate !== state.header.aggregate) {
      failQv(ERROR_CODES.FORMAT_INVALID);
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
      byteLength: QVRP_HEADER_BYTES + state.manifestBytes.byteLength,
    }));
    if (released !== true) failQv(ERROR_CODES.STAGING_FAILED);
  }
  let decoded;
  try {
    decoded = decodeCanonicalJson(state.manifestBytes, {
      maximumArrayItems: QVRP_ENTRY_MAXIMUM_COUNT,
      maximumBytes: QVRP_MANIFEST_MAXIMUM_BYTES,
      maximumDepth: 4,
      maximumObjectMembers: 5,
      maximumStringUtf8Bytes: 1_024,
    });
  } catch (error) { mapDecoder(error); }
  validateManifest(decoded.value, decoded.canonicalBytes);
  if (decoded.value.entries.length !== state.header.entryCount) {
    failQv(ERROR_CODES.FORMAT_INVALID);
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
    QVRP_HEADER_BYTES + state.canonicalManifest.byteLength,
  );
  controlBytes.set(MAGIC);
  const view = new DataView(controlBytes.buffer);
  view.setUint16(4, 1, false);
  view.setUint16(6, 0, false);
  view.setUint32(8, state.canonicalManifest.byteLength, false);
  view.setUint32(12, state.header.entryCount, false);
  view.setBigUint64(16, state.header.aggregate, false);
  controlBytes.set(state.canonicalManifest, QVRP_HEADER_BYTES);
  return controlBytes;
}

function parseValidationSinkHeader(state) {
  const header = preflightSourceHeader(state.headerBytes, state.totalByteLength);
  if (!timingSafeEqual(state.headerBytes.subarray(0, 4), MAGIC)
    || header.view.getUint16(4, false) !== 1
    || header.view.getUint16(6, false) !== 0) {
    failQv(ERROR_CODES.FORMAT_INVALID);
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
    checkCancellation(signal);
    if (state.phase === 'done') failQv(ERROR_CODES.FORMAT_INVALID);
    if (state.phase === 'header') {
      const take = Math.min(
        bytes.byteLength - cursor,
        QVRP_HEADER_BYTES - state.headerBytesWritten,
      );
      state.headerBytes.set(bytes.subarray(cursor, cursor + take), state.headerBytesWritten);
      state.headerBytesWritten += take;
      state.processed += BigInt(take);
      cursor += take;
      if (state.headerBytesWritten === QVRP_HEADER_BYTES) parseValidationSinkHeader(state);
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
        failQv(ERROR_CODES.FORMAT_INVALID);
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
      checkCancellation(signal);
      state.entryDigest.update(part);
      checkCancellation(signal);
      state.entryRemaining -= BigInt(take);
      state.processed += BigInt(take);
      cursor += take;
      if (state.entryRemaining === 0n) finishValidationSinkEntry(state, signal);
      continue;
    }
    failQv(ERROR_CODES.OPERATION_FAILED);
  }
}

export function createQvrpValidationSink({
  digestProvider,
  metadataOnly,
  replayExpectedValidation,
  signal: baseSignal,
  totalByteLength,
}) {
  checkCancellation(baseSignal);
  const total = validationSinkTotal(totalByteLength);
  let normalizedMetadataOnly;
  if (metadataOnly !== undefined && replayExpectedValidation !== undefined) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (metadataOnly !== undefined) {
    exactKeys(metadataOnly, [
      'expectedRepresentationReference',
      'onControlBuffered',
      'onControlRebuilt',
    ]);
    if (typeof metadataOnly.onControlBuffered !== 'function'
      || typeof metadataOnly.onControlRebuilt !== 'function') {
      failQv(ERROR_CODES.FORMAT_INVALID);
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
      failQv(ERROR_CODES.FORMAT_INVALID);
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
    headerBytes: new Uint8Array(QVRP_HEADER_BYTES),
    headerBytesWritten: 0,
    latchedError: total < BigInt(QVRP_HEADER_BYTES)
      ? new QvError(ERROR_CODES.FORMAT_INVALID) : undefined,
    manifest: undefined,
    manifestBytes: undefined,
    manifestBytesWritten: 0,
    metadataOnly: normalizedMetadataOnly,
    phase: total < BigInt(QVRP_HEADER_BYTES) ? 'discard' : 'header',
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
      failQv(ERROR_CODES.STAGING_FAILED);
    }
    requireUnsharedBytes(bytes);
    if (bytes.byteLength < 1
      || bytes.byteLength > BYTE_SOURCE_READ_MAXIMUM_BYTES
      || state.received + BigInt(bytes.byteLength) > state.totalByteLength) {
      failQv(ERROR_CODES.STAGING_FAILED);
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
      failQv(ERROR_CODES.STAGING_FAILED);
    }
    if (state.latchedError !== undefined) {
      state.terminal = 'failed';
      throw state.latchedError;
    }
    if (state.phase !== 'done' || state.processed !== state.totalByteLength) {
      state.terminal = 'failed';
      wipeValidationSinkParser(state);
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
    const representationReference = manifestReference(
      state.manifest,
      state.canonicalManifest,
      state.digestProvider,
      signal ?? baseSignal,
    );
    if (state.metadataOnly !== undefined && !compareTypedReferences(
      representationReference,
      state.metadataOnly.expectedRepresentationReference,
    )) failQv(ERROR_CODES.FIXITY_FAILED);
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
            failQv(ERROR_CODES.STAGING_FAILED);
          }
          rebuiltControl = undefined;
        } finally {
          try { rebuiltControl?.fill(0); } catch { /* detached rebuilt control */ }
        }
      }
      state.result = disabledResult({
        manifest: state.manifest,
        metrics,
        representationReference,
      });
      METADATA_ONLY_VALIDATIONS.add(state.result);
    } else {
      const resultManifestBytes = Uint8Array.from(state.canonicalManifest);
      state.result = disabledResult({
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

  return disabledResult({ finish, rollback, write });
}

export function isMetadataOnlyQvrpValidation(value) {
  return METADATA_ONLY_VALIDATIONS.has(value);
}

export async function readQvrpSource({ source, digestProvider, signal }) {
  checkCancellation(signal);
  if (!isImmutableByteSource(source)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(QVRP_HEADER_BYTES)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > QVRP_WIRE_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  const headerBytes = await readByteSource({
    length: QVRP_HEADER_BYTES,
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
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
    manifestBytes = await readByteSource({
      length: header.manifestLength,
      offset: BigInt(QVRP_HEADER_BYTES),
      signal,
      source,
    });
    let decoded;
    try {
      decoded = decodeCanonicalJson(manifestBytes, {
        maximumArrayItems: QVRP_ENTRY_MAXIMUM_COUNT,
        maximumBytes: QVRP_MANIFEST_MAXIMUM_BYTES,
        maximumDepth: 4,
        maximumObjectMembers: 5,
        maximumStringUtf8Bytes: 1_024,
      });
    } catch (error) { mapDecoder(error); }
    validateManifest(decoded.value, decoded.canonicalBytes);
    if (decoded.value.entries.length !== header.entryCount) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }

    const entryRanges = [];
    let aggregate = 0n;
    let offset = BigInt(QVRP_HEADER_BYTES + header.manifestLength);
    for (let index = 0; index < header.entryCount; index += 1) {
      checkCancellation(signal);
      const prefix = await readByteSource({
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
        failQv(ERROR_CODES.FORMAT_INVALID);
      }
      const computed = await sourceEntryReference({
        byteLength,
        digestProvider,
        offset,
        signal,
        source,
      });
      if (!compareTypedReferences(computed, decoded.value.entries[index].digest)) {
        failQv(ERROR_CODES.FIXITY_FAILED);
      }
      entryRanges.push(Object.freeze({ byteLength, index, offset }));
      aggregate += byteLength;
      offset += byteLength;
    }
    if (offset !== source.byteLength || aggregate !== header.aggregate) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }

    const canonicalManifest = Uint8Array.from(decoded.canonicalBytes);
    const result = disabledResult({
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
  return defineImmutableByteSource({
    byteLength: range.byteLength,
    read: ({ length, offset, signal }) => readByteSource({
      length,
      offset: range.offset + offset,
      signal,
      source,
    }),
  });
}

export function withValidatedQvrpEntrySources({
  consume,
  qvrp,
  signal,
}) {
  checkCancellation(signal);
  if (typeof consume !== 'function' || !SOURCE_INTERNALS.has(qvrp)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  const internal = SOURCE_INTERNALS.get(qvrp);
  const entries = internal.entryRanges.map((range) => Object.freeze({
    byteLength: range.byteLength,
    index: range.index,
    logicalName: qvrp.manifest.entries[range.index].logicalName,
    mediaType: qvrp.manifest.entries[range.index].mediaType,
    source: entryView(internal.source, range),
  }));
  checkCancellation(signal);
  return consume(Object.freeze(entries));
}

export function readQvrp({ bytes, digestProvider, signal }) {
  checkCancellation(signal);
  requireUnsharedBytes(bytes);
  if (bytes.byteLength > QVRP_LOCAL_MAXIMUM_BYTES) failQv(ERROR_CODES.RESOURCE_LIMIT);
  return readOwnedQvrp(Uint8Array.from(bytes), digestProvider, signal);
}

function readOwnedQvrp(input, digestProvider, signal) {
  let decoded;
  try {
    checkCancellation(signal);
    const header = preflight(input);
    if (!timingSafeEqual(input.subarray(0, 4), MAGIC)
      || header.view.getUint16(4, false) !== 1
      || header.view.getUint16(6, false) !== 0) failQv(ERROR_CODES.FORMAT_INVALID);
    const manifestEnd = QVRP_HEADER_BYTES + header.manifestLength;
    const manifestBytes = input.subarray(QVRP_HEADER_BYTES, manifestEnd);
    try {
      decoded = decodeCanonicalJson(manifestBytes, {
        maximumArrayItems: QVRP_ENTRY_MAXIMUM_COUNT,
        maximumBytes: QVRP_MANIFEST_MAXIMUM_BYTES,
        maximumDepth: 4,
        maximumObjectMembers: 5,
        maximumStringUtf8Bytes: 1_024,
      });
    } catch (error) { mapDecoder(error); }
    validateManifest(decoded.value, decoded.canonicalBytes);
    if (decoded.value.entries.length !== header.entryCount) failQv(ERROR_CODES.FORMAT_INVALID);
    const entries = [];
    let offset = manifestEnd;
    let aggregate = 0n;
    for (let index = 0; index < header.entryCount; index += 1) {
      checkCancellation(signal);
      if (offset > input.byteLength - 8) failQv(ERROR_CODES.FORMAT_INVALID);
      const length = header.view.getBigUint64(offset, false);
      offset += 8;
      if (length !== BigInt(decoded.value.entries[index].length)
        || length > BigInt(input.byteLength - offset)) {
        failQv(ERROR_CODES.FORMAT_INVALID);
      }
      const end = offset + Number(length);
      const entryBytes = input.subarray(offset, end);
      entries.push(entryBytes);
      const computed = entryReference(entryBytes, digestProvider, signal);
      if (!compareTypedReferences(computed, decoded.value.entries[index].digest)) {
        failQv(ERROR_CODES.FIXITY_FAILED);
      }
      aggregate += length;
      offset = end;
    }
    if (offset !== input.byteLength || aggregate !== header.aggregate) {
      failQv(ERROR_CODES.FORMAT_INVALID);
    }
    const representationReference = manifestReference(
      decoded.value, decoded.canonicalBytes, digestProvider, signal,
    );
    return disabledResult({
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
export async function withSingleEntryQvrpSource({ source, privateMetadata, salt, digestProvider, signal }, consume) {
  checkCancellation(signal);
  const metadata = assertPrivateEntryMetadata(privateMetadata);
  if (typeof consume !== 'function' || typeof salt !== 'string' || !/^[0-9a-f]{64}$/.test(salt)
    || !isStableSnapshotByteSource(source, digestProvider)) failQv(ERROR_CODES.FORMAT_INVALID);
  if (source.byteLength > BigInt(STREAMED_CREATION_MAXIMUM_ENTRY_BYTES)) failQv(ERROR_CODES.RESOURCE_LIMIT);
  const digest = await sourceEntryReference({ source, byteLength: source.byteLength, offset: 0n, digestProvider, signal });
  const manifest = { entries: [{ ...metadata, length: Number(source.byteLength), digest }], profile: 'QV-PRIVATE-REPRESENTATION-v1',
    salt, schema: 'quantum-vault-private-representation-manifest/v3', version: 3 };
  const manifestBytes = canonicalizeJsonToBytes(manifest);
  let prefix, expectedPlaintextSha3_512;
  try {
    const representationRootRef = readRepresentationManifest({ bytes: manifestBytes, digestProvider, signal }).reference;
    prefix = new Uint8Array(QVRP_HEADER_BYTES + manifestBytes.length + 8);
    prefix.set(MAGIC);
    const view = new DataView(prefix.buffer);
    view.setUint16(4, 1);
    view.setUint32(8, manifestBytes.length);
    view.setUint32(12, 1);
    writeU64(view, 16, source.byteLength);
    prefix.set(manifestBytes, QVRP_HEADER_BYTES);
    writeU64(view, prefix.length - 8, source.byteLength);
    const hash = digestProvider.createStream({ signal });
    hash.update(prefix);
    for await (const chunk of sourceRangeChunks(source, 0n, source.byteLength, signal)) hash.update(chunk);
    expectedPlaintextSha3_512 = requireUnsharedBytes(hash.finalize(), 64);
    return await withPrefixedByteSource({ prefix, source, signal },
      representation => consume(Object.freeze({ source: representation, representationRootRef, expectedPlaintextSha3_512 })));
  } finally {
    prefix?.fill(0);
    manifestBytes.fill(0);
    expectedPlaintextSha3_512?.fill(0);
  }
}

export function writeQvrp({ digestProvider, entries, manifest, signal }) {
  checkCancellation(signal);
  if (!Array.isArray(entries)) failQv(ERROR_CODES.FORMAT_INVALID);
  let manifestBytes;
  try { manifestBytes = canonicalizeJsonToBytes(manifest); } catch { failQv(ERROR_CODES.FORMAT_INVALID); }
  validateManifest(manifest, manifestBytes);
  if (entries.length !== manifest.entries.length) failQv(ERROR_CODES.FORMAT_INVALID);
  const snapshots = [];
  let aggregate = 0;
  try {
    for (const entry of entries) snapshots.push(Uint8Array.from(requireUnsharedBytes(entry)));
    for (let index = 0; index < snapshots.length; index += 1) {
      checkCancellation(signal);
      const entry = snapshots[index];
      if (entry.byteLength !== manifest.entries[index].length
        || !compareTypedReferences(
          entryReference(entry, digestProvider, signal), manifest.entries[index].digest,
        )) failQv(ERROR_CODES.FIXITY_FAILED);
      aggregate += entry.byteLength;
    }
    const total = QVRP_HEADER_BYTES + manifestBytes.byteLength + (8 * entries.length) + aggregate;
    if (!Number.isSafeInteger(total) || total > QVRP_LOCAL_MAXIMUM_BYTES) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
    const output = new Uint8Array(total);
    const view = new DataView(output.buffer);
    output.set(MAGIC);
    view.setUint16(4, 1, false);
    view.setUint16(6, 0, false);
    view.setUint32(8, manifestBytes.byteLength, false);
    view.setUint32(12, entries.length, false);
    writeU64(view, 16, aggregate);
    output.set(manifestBytes, QVRP_HEADER_BYTES);
    let offset = QVRP_HEADER_BYTES + manifestBytes.byteLength;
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
