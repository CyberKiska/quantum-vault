import { sourceRecoveryLimits } from './recovery-resource-limits.js';
import { timingSafeEqual, toHex } from '../../bytes.js';
import { assertV3ExploratoryDigestProvider } from '../providers/digest-operation.js';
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
const VERIFIED_SOURCES = new WeakMap();
const SNAPSHOT_BLOCK_BYTES = 64 * 1024;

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

// A raw callback cannot grant itself snapshot status. The reader owns memory
// snapshots, or verifies every requested range against its initial block hashes.
export function isExploratoryV3StableSnapshotByteSource(value, digestProvider) {
  if (STABLE_SNAPSHOT_SOURCES.has(value)) return true;
  const binding = VERIFIED_SOURCES.get(value);
  return binding !== undefined && binding.provider === digestProvider
    && binding.oneShot === digestProvider.oneShot && binding.createStream === digestProvider.createStream;
}

// The source can change or disappear at any point. Each range is copied from
// the same bounded buffer that was just hashed; a separate check-then-read
// would reintroduce a race. Retain only 64 bytes of digest per 64 KiB block.
export function createExploratoryV3VerifiedSnapshotByteSource(args) {
  return verifySnapshot(args, BigInt(sourceRecoveryLimits(args.resourceProfile).carrier), true);
}

// A creator-owned QVFR can exceed the capsule admission cap. Its checked
// ranges do not confer external capsule snapshot admission.
export function verifyExploratoryV3CreatorFragmentSource(args) {
  return verifySnapshot(args, 513n * 1024n * 1024n, false);
}

async function verifySnapshot({ source, digestProvider, signal }, maximumBytes, admitCapsule) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3SeekableImmutableByteSource(source)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (source.byteLength > maximumBytes) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  assertV3ExploratoryDigestProvider(digestProvider);
  if (!Object.isFrozen(digestProvider) || !['oneShot', 'createStream'].every((key) =>
    Object.hasOwn(Object.getOwnPropertyDescriptor(digestProvider, key), 'value'))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const { oneShot, createStream } = digestProvider;
  const stream = createStream.call(digestProvider, { signal });
  const size = Number(source.byteLength);
  const blocks = Math.ceil(size / SNAPSHOT_BLOCK_BYTES);
  const hashesPerPage = V3_BYTE_SOURCE_READ_MAXIMUM_BYTES / 64;
  const pages = Array.from({ length: Math.ceil(blocks / hashesPerPage) },
    (_, i) => new Uint8Array(Math.min(hashesPerPage, blocks - i * hashesPerPage) * 64));
  const blockHash = index => {
    const start = (index % hashesPerPage) * 64;
    return pages[Math.floor(index / hashesPerPage)].subarray(start, start + 64);
  };
  const blockLength = (start) => Math.min(size - start, SNAPSHOT_BLOCK_BYTES);
  for (let start = 0; start < size; start += SNAPSHOT_BLOCK_BYTES) {
    const block = await readExploratoryV3ByteSource({ length: blockLength(start), offset: BigInt(start), signal, source });
    try {
      stream.update(block);
      const hash = oneShot.call(digestProvider, block, { signal });
      blockHash(start / SNAPSHOT_BLOCK_BYTES).set(requireUnsharedBytes(hash, 64));
    } finally { block.fill(0); }
    if ((!admitCapsule || size > 17 * 1024 * 1024) && (start + blockLength(start)) % (4 * 1024 * 1024) === 0) {
      await new Promise(resolve => setTimeout(resolve, 0));
      checkV3M2Cancellation(signal);
    }
  }
  checkV3M2Cancellation(signal);
  const fileDigest = toHex(requireUnsharedBytes(stream.finalize(), 64));
  const snapshot = defineExploratoryV3ImmutableByteSource({
    byteLength: source.byteLength,
    async read({ length, offset, signal: readSignal }) {
      const output = new Uint8Array(length);
      let copied = 0;
      try {
        while (copied < length) {
          const position = Number(offset) + copied;
          const index = Math.floor(position / SNAPSHOT_BLOCK_BYTES);
          const start = index * SNAPSHOT_BLOCK_BYTES;
          const block = await readExploratoryV3ByteSource({
            length: blockLength(start), offset: BigInt(start), signal: readSignal, source,
          });
          try {
            const observed = oneShot.call(digestProvider, block, { signal: readSignal });
            if (!timingSafeEqual(requireUnsharedBytes(observed, 64), blockHash(index))) {
              failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
            }
            const within = position - start;
            const take = Math.min(length - copied, block.length - within);
            output.set(block.subarray(within, within + take), copied);
            copied += take;
          } finally { block.fill(0); }
        }
        return output;
      } catch (error) {
        output.fill(0);
        throw error;
      }
    },
  });
  checkV3M2Cancellation(signal);
  if (admitCapsule) VERIFIED_SOURCES.set(snapshot, { provider: digestProvider, oneShot, createStream });
  return Object.freeze({ source: snapshot, sha3_512: fileDigest });
}

// The caller retains ownership of its prefix. The scoped source owns a small
// copy and falls through to the held tail for all remaining ranges.
export async function withExploratoryV3PrefixedByteSource({ prefix, source, signal }, consume) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(prefix);
  if (prefix.length > V3_BYTE_SOURCE_READ_MAXIMUM_BYTES || !isExploratoryV3SeekableImmutableByteSource(source)
    || typeof consume !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const control = Uint8Array.from(prefix);
  let active = true;
  try {
    const joined = defineExploratoryV3ImmutableByteSource({ byteLength: BigInt(control.length) + source.byteLength,
      async read({ offset, length, signal: readSignal }) {
        if (!active) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        const controlBytes = offset < BigInt(control.length) ? Math.min(length, control.length - Number(offset)) : 0;
        if (controlBytes === length) return control.slice(Number(offset), Number(offset) + length);
        const bytes = await readExploratoryV3ByteSource({ source, signal: readSignal,
          offset: offset + BigInt(controlBytes - control.length), length: length - controlBytes });
        if (!active) { bytes.fill(0); failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED); }
        if (!controlBytes) return bytes;
        try {
          const out = new Uint8Array(length);
          out.set(control.subarray(Number(offset)));
          out.set(bytes, controlBytes);
          return out;
        } finally { bytes.fill(0); }
      } });
    const result = await consume(joined);
    checkV3M2Cancellation(signal);
    return result;
  } finally { active = false; control.fill(0); }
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
  if (VERIFIED_SOURCES.has(source)) VERIFIED_SOURCES.set(slice, VERIFIED_SOURCES.get(source));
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
    // Stable sources are constructed here. Each read returns a fresh private
    // allocation, including a slice delegated to another stable reader.
    if (STABLE_SNAPSHOT_SOURCES.has(source)) return output;
    snapshot = Uint8Array.from(output);
    output.fill(0);
    return snapshot;
  } catch (error) {
    try { output?.fill(0); } catch { /* detached source output */ }
    try { snapshot?.fill(0); } catch { /* detached snapshot */ }
    if (signal?.aborted === true
      || (error instanceof V3M2Error && error.code === V3_M2_ERROR_CODES.CANCELLED)) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

export function createExploratoryV3MemoryByteSource(bytes) {
  requireUnsharedBytes(bytes);
  const chunks = [];
  for (let offset = 0; offset < bytes.byteLength;
    offset += V3_BYTE_SOURCE_READ_MAXIMUM_BYTES) {
    chunks.push(Uint8Array.from(bytes.subarray(
      offset,
      Math.min(bytes.byteLength, offset + V3_BYTE_SOURCE_READ_MAXIMUM_BYTES),
    )));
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
