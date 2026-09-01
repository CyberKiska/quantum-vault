import {
  V3_M2_ERROR_CODES,
  V3M2Error,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';

export const V3_BYTE_SOURCE_READ_MAXIMUM_BYTES = 1_048_576;
export const V3_BYTE_SOURCE_MAXIMUM_BYTES = 0xffff_ffff_ffff_ffffn;

const READERS = new WeakMap();
const STABLE_SNAPSHOT_SOURCES = new WeakSet();

function unsignedLength(value) {
  if (typeof value !== 'bigint' && !Number.isSafeInteger(value)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const length = BigInt(value);
  if (length < 0n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (length > V3_BYTE_SOURCE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  return length;
}

export function defineExploratoryV3ImmutableByteSource({ byteLength, read }) {
  const length = unsignedLength(byteLength);
  if (typeof read !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const source = disabledV3M2Result({
    byteLength: length,
    immutable: true,
    seekable: true,
  });
  READERS.set(source, read);
  return source;
}

export function defineExploratoryV3MonotonicByteSource({ byteLength, read }) {
  const length = unsignedLength(byteLength);
  if (typeof read !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const source = disabledV3M2Result({
    byteLength: length,
    immutable: true,
    monotonic: true,
    seekable: false,
  });
  READERS.set(source, read);
  return source;
}

export function isExploratoryV3ImmutableByteSource(value) {
  return READERS.has(value);
}

export function isExploratoryV3SeekableImmutableByteSource(value) {
  return READERS.has(value)
    && value?.immutable === true
    && value?.seekable === true;
}

// Operational recovery accepts only sources whose storage lifetime and bytes
// are owned by this module. Generic callback sources remain available for
// bounded structural inspection and adversarial mutation tests, but a caller's
// unverified immutability assertion is not an authorization boundary.
export function isExploratoryV3StableSnapshotByteSource(value) {
  return isExploratoryV3SeekableImmutableByteSource(value)
    && STABLE_SNAPSHOT_SOURCES.has(value);
}

export function sliceExploratoryV3ImmutableByteSource({ byteLength, offset, source }) {
  if (!isExploratoryV3SeekableImmutableByteSource(source)
    || typeof offset !== 'bigint'
    || offset < 0n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const length = unsignedLength(byteLength);
  if (offset + length > source.byteLength) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const slice = defineExploratoryV3ImmutableByteSource({
    byteLength: length,
    read: ({ length: readLength, offset: readOffset, signal }) => (
      readExploratoryV3ByteSource({
        length: readLength,
        offset: offset + readOffset,
        signal,
        source,
      })
    ),
  });
  if (STABLE_SNAPSHOT_SOURCES.has(source)) STABLE_SNAPSHOT_SOURCES.add(slice);
  return slice;
}

export async function readExploratoryV3ByteSource({ length, offset, signal, source }) {
  checkV3M2Cancellation(signal);
  if (!READERS.has(source)
    || typeof offset !== 'bigint'
    || offset < 0n
    || !Number.isSafeInteger(length)
    || length < 1
    || length > V3_BYTE_SOURCE_READ_MAXIMUM_BYTES
    || offset + BigInt(length) > source.byteLength) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  let output;
  let snapshot;
  try {
    output = await READERS.get(source)(Object.freeze({ length, offset, signal }));
    checkV3M2Cancellation(signal);
    requireUnsharedBytes(output, length);
    snapshot = Uint8Array.from(output);
    output.fill(0);
    return snapshot;
  } catch (error) {
    if (signal?.aborted === true
      || (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.CANCELLED)) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    try { output?.fill(0); } catch { /* detached source output */ }
    try { snapshot?.fill(0); } catch { /* detached snapshot */ }
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

export function createExploratoryV3MemoryByteSource(bytes) {
  requireUnsharedBytes(bytes);
  const chunks = [];
  for (let offset = 0; offset < bytes.byteLength;
    offset += V3_BYTE_SOURCE_READ_MAXIMUM_BYTES) {
    chunks.push(bytes.slice(
      offset,
      Math.min(bytes.byteLength, offset + V3_BYTE_SOURCE_READ_MAXIMUM_BYTES),
    ));
  }
  const source = defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(bytes.byteLength),
    read: ({ length, offset }) => {
      const output = new Uint8Array(length);
      let copied = 0;
      let position = Number(offset);
      while (copied < length) {
        const chunkIndex = Math.floor(position / V3_BYTE_SOURCE_READ_MAXIMUM_BYTES);
        const chunkOffset = position % V3_BYTE_SOURCE_READ_MAXIMUM_BYTES;
        const take = Math.min(length - copied, chunks[chunkIndex].byteLength - chunkOffset);
        output.set(chunks[chunkIndex].subarray(chunkOffset, chunkOffset + take), copied);
        copied += take;
        position += take;
      }
      return output;
    },
  });
  STABLE_SNAPSHOT_SOURCES.add(source);
  return source;
}
