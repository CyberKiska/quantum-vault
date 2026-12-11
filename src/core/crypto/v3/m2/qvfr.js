import { checkLargeRecoveryAdmission } from './recovery-resource-limits.js';
import { V3_QVCS_HEADER_BYTES, V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES, V3_QVCS_PADDING_CAPACITIES } from './qvcs-geometry.js';
import { timingSafeEqual, toHex } from '../../bytes.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  compareV3TypedReferences,
  V3DigestProfileError,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrameStreaming,
  validateV3TypedReference,
} from '../digest-profile.js';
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
  isExploratoryV3SeekableImmutableByteSource,
  readExploratoryV3ByteSource,
  verifyExploratoryV3CreatorFragmentSource,
} from './byte-source.js';

import { readExploratoryV3PayloadFrameSource } from '../qenc/framing.js';

export const V3_QVFR_HEADER_BYTES = 36;
export const V3_QVFR_SYMBOL_BYTES = 4_096;
export const V3_QVFR_PROFILE_ID = 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1';
export const V3_QVFR_ORIGINAL_MAXIMUM_BYTES = 17_181_311_000n;
export const V3_QVFR_BLOCK_MAXIMUM_COUNT = 2_097_329n;
export const V3_QVFR_WIRE_MAXIMUM_BYTES = 8_590_659_620n;
export const V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES = 8 * 1024 * 1024;
export const V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES = 8 * 1024 * 1024;
export const V3_QVFR_LOCAL_RETAINED_FRAGMENT_MAXIMUM_BYTES = 9 * 1024 * 1024;
export const V3_QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS = 64n * 1024n * 1024n;
export const V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES = 1024 * 1024;
export const V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES = 9 * 1024 * 1024;
export const V3_QVFR_TENTATIVE_OUTPUT_STATUS = 'exploratory-disabled';

const MAGIC = new Uint8Array([0x51, 0x56, 0x46, 0x52]);
const INTERNALS = new WeakMap();

// Branch-free on both operands: masks replace the tests on secret bits. Constant-flow in the source, not a
// constant-time claim: the JavaScript engine's code generation is not controlled here.
export function multiplyExploratoryV3ReedSolomonField(left, right) {
  let a = left;
  let b = right;
  let result = 0;
  for (let index = 0; index < 8; index += 1) {
    result ^= a & -(b & 1);
    a = ((a << 1) & 0xff) ^ (0x1d & -(a >>> 7));
    b >>>= 1;
  }
  return result;
}
const multiply = multiplyExploratoryV3ReedSolomonField;

function power(value, exponent) {
  let result = 1;
  let base = value;
  let remaining = exponent;
  while (remaining > 0) {
    if (remaining & 1) result = multiply(result, base);
    base = multiply(base, base);
    remaining >>>= 1;
  }
  return result;
}

function inverse(value) {
  if (value === 0) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return power(value, 254);
}

function parseHeader(bytes, {
  enforceLocalMaximum = true,
  totalBytes = BigInt(bytes.byteLength),
} = {}) {
  if (bytes.byteLength < V3_QVFR_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if ((enforceLocalMaximum && totalBytes > BigInt(V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES))
    || totalBytes > V3_QVFR_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const originalLength = view.getBigUint64(20, false);
  const blockCount = view.getBigUint64(28, false);
  const declaredTotal = BigInt(V3_QVFR_HEADER_BYTES) + (blockCount * BigInt(V3_QVFR_SYMBOL_BYTES));
  if (originalLength > V3_QVFR_ORIGINAL_MAXIMUM_BYTES
    || blockCount > V3_QVFR_BLOCK_MAXIMUM_COUNT
    || declaredTotal > V3_QVFR_WIRE_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0
    || view.getUint16(8, false) !== 1
    || view.getUint8(13) !== 8
    || view.getUint16(14, false) !== 0
    || view.getUint32(16, false) !== V3_QVFR_SYMBOL_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const fragmentIndex = view.getUint8(10);
  const recoveryCount = view.getUint8(11);
  const fragmentCount = view.getUint8(12);
  if (recoveryCount < 2
    || recoveryCount >= fragmentCount
    || fragmentCount < 3
    || fragmentIndex >= fragmentCount
    || originalLength < 1n) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const sourceBlockBytes = BigInt(recoveryCount * V3_QVFR_SYMBOL_BYTES);
  const expectedBlocks = (originalLength + sourceBlockBytes - 1n) / sourceBlockBytes;
  if (blockCount !== expectedBlocks || declaredTotal !== totalBytes) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({
    blockCount: Number(blockCount),
    fragmentCount,
    fragmentIndex,
    originalLength: Number(originalLength),
    recoveryCount,
    totalBytes: Number(totalBytes),
  });
}

function snapshotChunks(bytes) {
  const chunks = [];
  for (let offset = 0; offset < bytes.byteLength; offset += V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES) {
    chunks.push(Uint8Array.from(bytes.subarray(
      offset,
      Math.min(bytes.byteLength, offset + V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES),
    )));
  }
  return chunks;
}

function byteAt(chunks, offset) {
  const chunkIndex = Math.floor(offset / V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES);
  return chunks[chunkIndex][offset % V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES];
}

function sourceForChunks(chunks, totalBytes) {
  return defineExploratoryV3ImmutableByteSource({
    byteLength: BigInt(totalBytes),
    read: ({ length, offset }) => {
      const output = new Uint8Array(length);
      let copied = 0;
      let position = Number(offset);
      while (copied < length) {
        const chunkIndex = Math.floor(position / V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES);
        const chunkOffset = position % V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES;
        const take = Math.min(
          length - copied,
          chunks[chunkIndex].byteLength - chunkOffset,
        );
        output.set(chunks[chunkIndex].subarray(chunkOffset, chunkOffset + take), copied);
        copied += take;
        position += take;
      }
      return output;
    },
  });
}

function chunksEqual(left, right, signal) {
  if (left.totalBytes !== right.totalBytes) return false;
  let difference = 0;
  for (let offset = 0; offset < left.totalBytes; offset += 1) {
    checkV3M2Cancellation(signal);
    difference |= byteAt(left.chunks, offset) ^ byteAt(right.chunks, offset);
  }
  return difference === 0;
}

function bodyByte(internal, offset) {
  return byteAt(internal.chunks, V3_QVFR_HEADER_BYTES + offset);
}

async function fragmentCommitment(internal, parsed, digestProvider, signal) {
  let digest;
  try {
    digest = await digestExploratoryV3HashFrameStreaming({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: V3_QVFR_PROFILE_ID }),
        Object.freeze({ id: 2, type: 'UINT64', value: parsed.fragmentIndex }),
        Object.freeze({ id: 3, type: 'UINT64', value: parsed.totalBytes }),
        Object.freeze({
          byteLength: BigInt(parsed.totalBytes),
          chunks: internal.chunks,
          id: 4,
          type: 'OCTETS',
        }),
      ]),
      purpose: V3_DIGEST_PURPOSES.fragmentCommitment,
      signal,
    });
  } catch (error) {
    if (error instanceof V3DigestProfileError) {
      failV3M2(error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT
        ? V3_M2_ERROR_CODES.RESOURCE_LIMIT : V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    throw error;
  }
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.fragmentCommitment,
  });
}

async function* exactSourceChunks(source, signal) {
  for (let offset = 0n; offset < source.byteLength;) {
    const length = Number(
      source.byteLength - offset > BigInt(V3_BYTE_SOURCE_READ_MAXIMUM_BYTES)
        ? BigInt(V3_BYTE_SOURCE_READ_MAXIMUM_BYTES) : source.byteLength - offset,
    );
    const chunk = await readExploratoryV3ByteSource({ length, offset, signal, source });
    try { yield chunk; } finally { chunk.fill(0); }
    offset += BigInt(length);
  }
}

async function sourceFragmentCommitment(source, parsed, digestProvider, signal) {
  let digest;
  try {
    digest = await digestExploratoryV3HashFrameStreaming({
      digestProvider,
      fields: Object.freeze([
        Object.freeze({ id: 1, type: 'ASCII_ID', value: V3_QVFR_PROFILE_ID }),
        Object.freeze({ id: 2, type: 'UINT64', value: parsed.fragmentIndex }),
        Object.freeze({ id: 3, type: 'UINT64', value: parsed.totalBytes }),
        Object.freeze({
          byteLength: source.byteLength,
          chunks: exactSourceChunks(source, signal),
          id: 4,
          type: 'OCTETS',
        }),
      ]),
      purpose: V3_DIGEST_PURPOSES.fragmentCommitment,
      signal,
    });
  } catch (error) {
    if (error instanceof V3DigestProfileError) {
      // The frame schema and exact chunk lengths were fixed by this reader
      // after validating the QVFR header. A rejected iterator read here is a
      // failed storage transaction, not evidence of malformed capsule bytes.
      if (error.code === V3_DIGEST_ERROR_CODES.CANCELLED) failV3M2(V3_M2_ERROR_CODES.CANCELLED);
      if (error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    throw error;
  }
  return createExploratoryV3TypedReference({
    digest,
    purpose: V3_DIGEST_PURPOSES.fragmentCommitment,
  });
}

function sourceResult(parsed, source, fragmentReference, headerBytes, legacyChunks = undefined) {
  const result = disabledV3M2Result({ ...parsed, fragmentReference });
  INTERNALS.set(result, Object.freeze({
    ...(legacyChunks === undefined ? {} : { chunks: legacyChunks }),
    headerBytes: Uint8Array.from(headerBytes),
    source,
    totalBytes: parsed.totalBytes,
  }));
  return result;
}

export async function readExploratoryV3QvfrSource({ source, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength < BigInt(V3_QVFR_HEADER_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_QVFR_WIRE_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const header = await readExploratoryV3ByteSource({
    length: V3_QVFR_HEADER_BYTES,
    offset: 0n,
    signal,
    source,
  });
  try {
    const parsed = parseHeader(header, {
      enforceLocalMaximum: false,
      totalBytes: source.byteLength,
    });
    const fragmentReference = digestProvider
      ? await sourceFragmentCommitment(source, parsed, digestProvider, signal) : null;
    return sourceResult(parsed, source, fragmentReference, header);
  } finally { header.fill(0); }
}

export function admitExploratoryV3AuthenticatedQvfrSource({
  fragmentReference,
  headerBytes,
  signal,
  source,
}) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3SeekableImmutableByteSource(source)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  requireUnsharedBytes(headerBytes, V3_QVFR_HEADER_BYTES);
  let reference;
  try { reference = validateV3TypedReference(fragmentReference); } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (reference.objectType !== 'payload-fragment') {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const parsed = parseHeader(headerBytes, {
    enforceLocalMaximum: false,
    totalBytes: source.byteLength,
  });
  return sourceResult(parsed, source, Object.freeze({ ...reference }), headerBytes);
}

export async function readExploratoryV3Qvfr({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const parsed = parseHeader(bytes);
  const chunks = snapshotChunks(bytes);
  const source = sourceForChunks(chunks, bytes.byteLength);
  const internal = Object.freeze({
    chunks,
    headerBytes: chunks[0].slice(0, V3_QVFR_HEADER_BYTES),
    source,
    totalBytes: bytes.byteLength,
  });
  let fragmentReference = null;
  try {
    if (digestProvider) fragmentReference = await fragmentCommitment(internal, parsed, digestProvider, signal);
  } catch (error) {
    wipeFragmentStorage(internal);
    throw error;
  }
  const result = disabledV3M2Result({
    ...parsed,
    get bodyChunks() {
      const body = [];
      let remaining = parsed.totalBytes - V3_QVFR_HEADER_BYTES;
      let offset = 0;
      while (remaining > 0) {
        const length = Math.min(remaining, V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES);
        const chunk = new Uint8Array(length);
        for (let index = 0; index < length; index += 1) {
          chunk[index] = bodyByte(internal, offset + index);
        }
        body.push(chunk);
        offset += length;
        remaining -= length;
      }
      return body;
    },
    fragmentReference,
    get frameChunks() { return internal.chunks.map((chunk) => Uint8Array.from(chunk)); },
  });
  INTERNALS.set(result, internal);
  return result;
}

function wipeFragmentStorage(internal) {
  internal.headerBytes.fill(0);
  for (const chunk of internal.chunks ?? []) chunk.fill(0);
}

export function disposeExploratoryV3Qvfr({ fragment }) {
  const internal = INTERNALS.get(fragment);
  if (!internal) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  wipeFragmentStorage(internal);
  INTERNALS.delete(fragment);
  return true;
}

function writeHeader(output, { blockCount, fragmentCount, fragmentIndex, originalLength, recoveryCount }) {
  const view = new DataView(output.buffer);
  output.set(MAGIC);
  view.setUint16(4, 1, false);
  view.setUint16(8, 1, false);
  view.setUint8(10, fragmentIndex);
  view.setUint8(11, recoveryCount);
  view.setUint8(12, fragmentCount);
  view.setUint8(13, 8);
  view.setUint32(16, V3_QVFR_SYMBOL_BYTES, false);
  view.setBigUint64(20, BigInt(originalLength), false);
  view.setBigUint64(28, BigInt(blockCount), false);
}

export async function writeExploratoryV3Qvfr({
  blockCount,
  body,
  digestProvider,
  fragmentCount,
  fragmentIndex,
  originalLength,
  recoveryCount,
  signal,
}) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(body);
  if (![blockCount, fragmentCount, fragmentIndex, originalLength, recoveryCount]
    .every(Number.isSafeInteger)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const total = V3_QVFR_HEADER_BYTES + body.byteLength;
  if (total > V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const output = new Uint8Array(total);
  writeHeader(output, { blockCount, fragmentCount, fragmentIndex, originalLength, recoveryCount });
  output.set(body, V3_QVFR_HEADER_BYTES);
  try {
    return await readExploratoryV3Qvfr({ bytes: output, digestProvider, signal });
  } finally {
    output.fill(0);
  }
}

export async function writeExploratoryV3QvfrSet({
  digestProvider,
  fragmentCount,
  recoveryCount,
  signal,
  source,
}) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(source);
  if (!Number.isSafeInteger(recoveryCount)
    || !Number.isSafeInteger(fragmentCount)
    || recoveryCount < 2
    || recoveryCount >= fragmentCount
    || fragmentCount > 255
    || source.byteLength < 1) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (source.byteLength > V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const blockCount = Math.ceil(source.byteLength / (recoveryCount * V3_QVFR_SYMBOL_BYTES));
  const bodyBytes = blockCount * V3_QVFR_SYMBOL_BYTES;
  if (V3_QVFR_HEADER_BYTES + bodyBytes > V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES
    || bodyBytes * fragmentCount > V3_QVFR_LOCAL_RETAINED_FRAGMENT_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const tracker = createTracker(signal);
  const generator = generatorMatrix(recoveryCount, fragmentCount, tracker);
  const fragments = [];
  try {
    for (let fragmentIndex = 0; fragmentIndex < fragmentCount; fragmentIndex += 1) {
      const body = new Uint8Array(bodyBytes);
      try {
        for (let block = 0; block < blockCount; block += 1) {
          for (let offset = 0; offset < V3_QVFR_SYMBOL_BYTES; offset += 1) {
            let value = 0;
            for (let symbol = 0; symbol < recoveryCount; symbol += 1) {
              tracker.tick();
              const sourceOffset = (block * recoveryCount * V3_QVFR_SYMBOL_BYTES)
                + (symbol * V3_QVFR_SYMBOL_BYTES) + offset;
              value ^= multiply(
                sourceOffset < source.byteLength ? source[sourceOffset] : 0,
                generator[symbol][fragmentIndex],
              );
            }
            body[(block * V3_QVFR_SYMBOL_BYTES) + offset] = value;
            if (tracker.needsYield) await tracker.yield();
          }
        }
        fragments.push(await writeExploratoryV3Qvfr({
          blockCount,
          body,
          digestProvider,
          fragmentCount,
          fragmentIndex,
          originalLength: source.byteLength,
          recoveryCount,
          signal,
        }));
      } finally {
        body.fill(0);
      }
    }
    return Object.freeze(fragments);
  } catch (error) {
    for (const fragment of fragments) disposeExploratoryV3Qvfr({ fragment });
    throw error;
  }
}

const creationBudgets = new WeakSet();

// Public geometry before keys, randomness or temporary storage. Allow the two
// bounded control regions, final partial stripe and exact record overhead.
export function planExploratoryV3StreamedCreation({ entryBytes, fragmentCount: n, recoveryCount: k, custody = 'transparent', paddingFloorClassId }) {
  if (!Number.isSafeInteger(entryBytes) || entryBytes < 0 || entryBytes > 1_000_000_000
    || !Number.isSafeInteger(k) || !Number.isSafeInteger(n) || k < 2 || k >= n || n > 16) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const qvrp = entryBytes + 1_048_576 + 8;
  const qvpl = 24 + 1_048_576 + qvrp + 24 * Math.ceil(qvrp / 1_048_576);
  const blocks = Math.ceil(qvpl / (V3_QVFR_SYMBOL_BYTES * k));
  const fragment = V3_QVFR_HEADER_BYTES + blocks * V3_QVFR_SYMBOL_BYTES;
  let carrier = fragment + 1_048_576 + 16;
  let sealedStores = 0;
  if (custody === 'owner-key' || custody === 'distinct-custodian') {
    const required = BigInt(fragment + 1_048_576 + 184);
    const smallest = V3_QVCS_PADDING_CAPACITIES.findIndex(length => length >= required);
    const floor = paddingFloorClassId ?? 1;
    const padded = V3_QVCS_PADDING_CAPACITIES[Math.max(floor - 1, smallest)];
    if (smallest < 0 || !Number.isSafeInteger(floor) || floor < 1 || padded === undefined || padded > 512n * 1024n ** 2n) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    carrier = V3_QVCS_HEADER_BYTES + Number(padded) + 24 * Math.ceil(Number(padded) / V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
    sealedStores = custody === 'owner-key' ? n : 2 * n;
  } else if (custody !== 'transparent' || paddingFloorClassId !== undefined) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  const rsWork = BigInt(blocks * V3_QVFR_SYMBOL_BYTES * k * n + 2 * k ** 3 + k * k * n);
  const budget = Object.freeze({ entryBytes, k, n, qvpl, fragment, carrier, rsWork,
    spoolBytes: qvpl + n * fragment + sealedStores * carrier, maximumStores: n + 1 + sealedStores });
  creationBudgets.add(budget);
  return budget;
}

export function isExploratoryV3StreamedCreationBudget(value) {
  return creationBudgets.has(value);
}

const encodedFragmentSources = new WeakSet();
export function isExploratoryV3EncodedFragmentSource(source) {
  return encodedFragmentSources.has(source);
}

// This writer is a private staging primitive. It verifies each fragment's
// readback and removes all temporary stores after the consumer returns.
export async function withExploratoryV3EncodedQvfrSet({ source, expectedPayloadRef, digestProvider,
  fragmentCount: n, recoveryCount: k, creationBudget, openTemporaryFragment, consume, signal }) {
  checkV3M2Cancellation(signal);
  if (!isExploratoryV3SeekableImmutableByteSource(source)
    || !Number.isSafeInteger(n) || !Number.isSafeInteger(k) || k < 2 || k >= n || n > 255
    || typeof openTemporaryFragment !== 'function' || typeof consume !== 'function') failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const sourceBlockBytes = k * V3_QVFR_SYMBOL_BYTES;
  const blocks = (source.byteLength + BigInt(sourceBlockBytes) - 1n) / BigInt(sourceBlockBytes);
  const fragmentBytes = BigInt(V3_QVFR_HEADER_BYTES) + blocks * BigInt(V3_QVFR_SYMBOL_BYTES);
  const work = blocks * BigInt(V3_QVFR_SYMBOL_BYTES * k * n) + BigInt(2 * k ** 3 + k * k * n);
  if (creationBudget !== undefined) {
    if (!creationBudgets.has(creationBudget) || creationBudget.n !== n || creationBudget.k !== k
      || source.byteLength > BigInt(creationBudget.qvpl) || fragmentBytes > BigInt(creationBudget.fragment)
      || work > creationBudget.rsWork) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  } else if (n > 6 || source.byteLength > 1025n * 1024n ** 2n
    || fragmentBytes * BigInt(n) > 2n ** 31n || work > 2n ** 32n) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  const parsedPayload = await readExploratoryV3PayloadFrameSource({ source, digestProvider, signal });
  if (!compareV3TypedReferences(parsedPayload.reference, expectedPayloadRef)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
  const matrix = generatorMatrix(k, n, createTracker(signal));
  const stripeBlocks = Math.floor((256 * 1024) / sourceBlockBytes);
  const sourceDigest = parsedPayload.sourceSha3_512;
  const stores = [], fragments = [], revocations = [];
  async function retire(index) {
    const store = stores[index];
    if (!store) return;
    stores[index] = undefined;
    revocations[index]?.();
    if (await store.remove() !== true) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  try {
    for (let index = 0; index < n; index++) {
      checkV3M2Cancellation(signal);
      const store = await openTemporaryFragment({ index, byteLength: Number(fragmentBytes), signal });
      stores.push(store);
      const header = new Uint8Array(V3_QVFR_HEADER_BYTES);
      writeHeader(header, { originalLength: Number(source.byteLength), blockCount: Number(blocks),
        fragmentCount: n, recoveryCount: k, fragmentIndex: index });
      const written = digestProvider.createStream({ signal }), reread = digestProvider.createStream({ signal });
      async function emit(bytes) {
        checkV3M2Cancellation(signal);
        written.update(bytes);
        const copy = Uint8Array.from(bytes);
        try {
          if (await store.write(copy) !== true || !timingSafeEqual(copy, bytes)) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        } finally { copy.fill(0); }
      }
      await emit(header);
      let sinceYield = 0;
      for (let block = 0; block < Number(blocks); block += stripeBlocks) {
        checkV3M2Cancellation(signal);
        const count = Math.min(stripeBlocks, Number(blocks) - block);
        const offset = block * sourceBlockBytes;
        const length = Math.min(count * sourceBlockBytes, Number(source.byteLength) - offset);
        const input = await readExploratoryV3ByteSource({ length, offset: BigInt(offset), source, signal });
        let output;
        try {
          reread.update(input);
          output = new Uint8Array(count * V3_QVFR_SYMBOL_BYTES);
          for (let row = 0; row < count; row++) {
            const dest = output.subarray(row * V3_QVFR_SYMBOL_BYTES, (row + 1) * V3_QVFR_SYMBOL_BYTES);
            if (index < k) {
              const start = row * sourceBlockBytes + index * V3_QVFR_SYMBOL_BYTES;
              dest.set(input.subarray(start, start + V3_QVFR_SYMBOL_BYTES));
            } else {
              for (let i = 0; i < k; i++) {
                const coefficient = matrix[i][index];
                const start = row * sourceBlockBytes + i * V3_QVFR_SYMBOL_BYTES;
                const used = Math.min(V3_QVFR_SYMBOL_BYTES, input.length - start);
                for (let j = 0; j < used; j++) dest[j] ^= multiply(input[start + j], coefficient);
              }
            }
          }
          await emit(output);
        } finally { input.fill(0); output?.fill(0); }
        sinceYield += count * sourceBlockBytes;
        if (sinceYield >= 1048576) {
          sinceYield = 0;
          await new Promise(resolve => setTimeout(resolve, 0));
          checkV3M2Cancellation(signal);
        }
      }
      const initialDigest = requireUnsharedBytes(reread.finalize(), 64);
      if (!timingSafeEqual(initialDigest, sourceDigest)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      checkV3M2Cancellation(signal);
      const stored = await store.finish();
      if (stored?.byteLength !== fragmentBytes) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      const snapshot = await verifyExploratoryV3CreatorFragmentSource({ source: stored, digestProvider, signal });
      if (snapshot.sha3_512 !== toHex(requireUnsharedBytes(written.finalize(), 64))) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      // Readers may use the verified range source only while the caller's
      // private stores are still live.
      let verifiedSource = snapshot.source;
      const checked = defineExploratoryV3ImmutableByteSource({ byteLength: fragmentBytes, async read(args) {
        if (!verifiedSource) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
        const bytes = await readExploratoryV3ByteSource({ ...args, source: verifiedSource });
        if (!verifiedSource) { bytes.fill(0); failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED); }
        return bytes;
      } });
      const fragment = await readExploratoryV3QvfrSource({ source: checked, digestProvider, signal });
      if (fragment.fragmentIndex !== index || fragment.recoveryCount !== k || fragment.fragmentCount !== n
        || fragment.originalLength !== Number(source.byteLength)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      encodedFragmentSources.add(checked);
      revocations[index] = () => { verifiedSource = undefined; encodedFragmentSources.delete(checked); };
      fragments.push(Object.freeze({ source: checked, fragmentReference: fragment.fragmentReference,
        totalBytes: fragment.totalBytes, index }));
    }
    checkV3M2Cancellation(signal);
    const result = await consume(Object.freeze(fragments), retire);
    checkV3M2Cancellation(signal);
    return result;
  } finally {
    let removed = true;
    for (let index = stores.length - 1; index >= 0; index--) {
      try { await retire(index); } catch { removed = false; }
    }
    if (!removed) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

function matrix(rows, columns) {
  return Array.from({ length: rows }, () => new Uint8Array(columns));
}

function multiplyMatrices(left, right, tracker) {
  const output = matrix(left.length, right[0].length);
  for (let row = 0; row < left.length; row += 1) {
    for (let column = 0; column < right[0].length; column += 1) {
      let value = 0;
      for (let inner = 0; inner < right.length; inner += 1) {
        tracker.tick();
        value ^= multiply(left[row][inner], right[inner][column]);
      }
      output[row][column] = value;
    }
  }
  return output;
}

function invertMatrix(input, tracker) {
  const size = input.length;
  const augmented = input.map((row, index) => {
    const result = new Uint8Array(size * 2);
    result.set(row);
    result[size + index] = 1;
    return result;
  });
  for (let column = 0; column < size; column += 1) {
    let pivot = column;
    while (pivot < size && augmented[pivot][column] === 0) pivot += 1;
    if (pivot === size) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    [augmented[column], augmented[pivot]] = [augmented[pivot], augmented[column]];
    const scale = inverse(augmented[column][column]);
    for (let offset = 0; offset < size * 2; offset += 1) {
      tracker.tick();
      augmented[column][offset] = multiply(augmented[column][offset], scale);
    }
    for (let row = 0; row < size; row += 1) {
      if (row === column) continue;
      const factor = augmented[row][column];
      for (let offset = 0; offset < size * 2; offset += 1) {
        tracker.tick();
        augmented[row][offset] ^= multiply(factor, augmented[column][offset]);
      }
    }
  }
  return augmented.map((row) => row.slice(size));
}

function generatorMatrix(recoveryCount, fragmentCount, tracker) {
  const vandermonde = matrix(recoveryCount, fragmentCount);
  for (let row = 0; row < recoveryCount; row += 1) {
    for (let column = 0; column < fragmentCount; column += 1) {
      vandermonde[row][column] = power(2, (row * column) % 255);
    }
  }
  const square = vandermonde.map((row) => row.slice(0, recoveryCount));
  return multiplyMatrices(invertMatrix(square, tracker), vandermonde, tracker);
}

function createTracker(signal) {
  let actualUnits = 0;
  let sinceYield = 0;
  return {
    get actualUnits() { return actualUnits; },
    get needsYield() { return sinceYield >= 1_048_576; },
    tick() {
      checkV3M2Cancellation(signal);
      actualUnits += 1;
      sinceYield += 1;
    },
    async yield() {
      sinceYield = 0;
      await new Promise((resolve) => setTimeout(resolve, 0));
      checkV3M2Cancellation(signal);
    },
  };
}

function outputChunks(length) {
  const chunks = [];
  for (let offset = 0; offset < length; offset += V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES) {
    chunks.push(new Uint8Array(Math.min(
      V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES, length - offset,
    )));
  }
  return chunks;
}

function outputSet(chunks, offset, value) {
  chunks[Math.floor(offset / V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES)]
    [offset % V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES] = value;
}

function outputGet(chunks, offset, length) {
  if (offset >= length) return 0;
  return chunks[Math.floor(offset / V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES)]
    [offset % V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES];
}

export async function withExploratoryV3ReconstructedQvpl({
  authenticatedFragments,
  consume,
  maximumRsWorkUnits = V3_QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS,
  signal,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(authenticatedFragments)
    || typeof consume !== 'function'
    || (typeof maximumRsWorkUnits !== 'bigint' && !Number.isSafeInteger(maximumRsWorkUnits))
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter
        || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (authenticatedFragments.length > 255) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  const parsed = [];
  let declaredRetainedBytes = 0;
  for (const candidate of authenticatedFragments) {
    const preview = INTERNALS.has(candidate)
      ? candidate
      : parseHeader(requireUnsharedBytes(candidate));
    declaredRetainedBytes += preview.totalBytes - V3_QVFR_HEADER_BYTES;
    if (declaredRetainedBytes > V3_QVFR_LOCAL_RETAINED_FRAGMENT_MAXIMUM_BYTES) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
    parsed.push(INTERNALS.has(candidate)
      ? candidate : await readExploratoryV3Qvfr({ bytes: candidate, signal }));
  }
  if (parsed.length < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const first = parsed[0];
  const unique = new Map();
  let retainedBytes = 0;
  for (const candidate of parsed) {
    checkV3M2Cancellation(signal);
    if (candidate.recoveryCount !== first.recoveryCount
      || candidate.fragmentCount !== first.fragmentCount
      || candidate.originalLength !== first.originalLength
      || candidate.blockCount !== first.blockCount) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    const internal = INTERNALS.get(candidate);
    const existing = unique.get(candidate.fragmentIndex);
    if (existing && !chunksEqual(INTERNALS.get(existing), internal, signal)) {
      failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    }
    if (!existing) {
      unique.set(candidate.fragmentIndex, candidate);
      retainedBytes += candidate.totalBytes - V3_QVFR_HEADER_BYTES;
    }
  }
  const ordered = [...unique.values()].sort((left, right) => left.fragmentIndex - right.fragmentIndex);
  if (ordered.length < first.recoveryCount) {
    failV3M2(V3_M2_ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE);
  }
  if (first.originalLength > V3_QVFR_LOCAL_ORIGINAL_MAXIMUM_BYTES
    || retainedBytes > V3_QVFR_LOCAL_RETAINED_FRAGMENT_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const chargedWorkUnits = (BigInt(first.blockCount) * 4_096n
    * BigInt(first.recoveryCount) * BigInt(ordered.length))
    + (2n * BigInt(first.recoveryCount) ** 3n);
  const workLimit = BigInt(maximumRsWorkUnits);
  if (workLimit < 0n || chargedWorkUnits > workLimit) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const tracker = createTracker(signal);
  const generator = generatorMatrix(first.recoveryCount, first.fragmentCount, tracker);
  const basis = ordered.slice(0, first.recoveryCount);
  const selected = matrix(first.recoveryCount, first.recoveryCount);
  for (let row = 0; row < first.recoveryCount; row += 1) {
    for (let column = 0; column < first.recoveryCount; column += 1) {
      selected[row][column] = generator[row][basis[column].fragmentIndex];
    }
  }
  const decoding = invertMatrix(selected, tracker);
  const staged = outputChunks(first.originalLength);
  let tailMismatch = 0;
  try {
    for (let block = 0; block < first.blockCount; block += 1) {
      for (let offset = 0; offset < V3_QVFR_SYMBOL_BYTES; offset += 1) {
        const received = basis.map((fragment) => bodyByte(
          INTERNALS.get(fragment), (block * V3_QVFR_SYMBOL_BYTES) + offset,
        ));
        for (let symbol = 0; symbol < first.recoveryCount; symbol += 1) {
          let value = 0;
          for (let index = 0; index < first.recoveryCount; index += 1) {
            tracker.tick();
            value ^= multiply(received[index], decoding[index][symbol]);
          }
          const sourceOffset = (block * first.recoveryCount * V3_QVFR_SYMBOL_BYTES)
            + (symbol * V3_QVFR_SYMBOL_BYTES) + offset;
          if (sourceOffset < first.originalLength) outputSet(staged, sourceOffset, value);
          else tailMismatch |= value;
        }
        if (tracker.needsYield) await tracker.yield();
      }
    }
    if (tailMismatch !== 0) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    let mismatch = 0;
    let extraBodyComparisons = 0;
    const extras = ordered.slice(first.recoveryCount);
    for (const extra of extras) {
      for (let block = 0; block < first.blockCount; block += 1) {
        for (let offset = 0; offset < V3_QVFR_SYMBOL_BYTES; offset += 1) {
          let expected = 0;
          for (let symbol = 0; symbol < first.recoveryCount; symbol += 1) {
            tracker.tick();
            const sourceOffset = (block * first.recoveryCount * V3_QVFR_SYMBOL_BYTES)
              + (symbol * V3_QVFR_SYMBOL_BYTES) + offset;
            expected ^= multiply(
              outputGet(staged, sourceOffset, first.originalLength),
              generator[symbol][extra.fragmentIndex],
            );
          }
          mismatch |= expected ^ bodyByte(
            INTERNALS.get(extra), (block * V3_QVFR_SYMBOL_BYTES) + offset,
          );
          extraBodyComparisons += 1;
          if (tracker.needsYield) await tracker.yield();
        }
      }
    }
    if (testOnlyWorkCounter !== undefined) {
      testOnlyWorkCounter.actualMatrixWorkUnits = tracker.actualUnits;
      testOnlyWorkCounter.chargedWorkUnits = chargedWorkUnits;
      testOnlyWorkCounter.extraBodyComparisons = extraBodyComparisons;
      testOnlyWorkCounter.extraFragments = extras.length;
    }
    if (mismatch !== 0) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    checkV3M2Cancellation(signal);
    const callbackChunks = staged.map((chunk) => Uint8Array.from(chunk));
    try {
      return consume(callbackChunks, Object.freeze({
        basisIndices: Object.freeze(basis.map((fragment) => fragment.fragmentIndex)),
        chargedWorkUnits,
        extraBodyComparisons,
        extraFragments: extras.length,
        originalLength: first.originalLength,
      }));
    } finally {
      for (const chunk of callbackChunks) chunk.fill(0);
      for (const chunk of staged) chunk.fill(0);
    }
  } catch (error) {
    for (const chunk of staged) chunk.fill(0);
    throw error;
  }
}

const TENTATIVE_OUTPUT_FIELDS = Object.freeze([
  'conformingBytesEnabled', 'operationallyEnabled', 'plaintextReleaseEnabled',
  'productionEligible', 'releaseEligible', 'rollback', 'stage', 'status',
]);

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
}

export function defineExploratoryV3QvfrTentativeOutputOperations({ rollback, stage }) {
  if (typeof rollback !== 'function' || typeof stage !== 'function') {
    throw new TypeError('QVFR tentative-output operations must be functions');
  }
  return disabledV3M2Result({ rollback, stage });
}

function normalizeTentativeOutputOperations(operations) {
  exactKeys(operations, TENTATIVE_OUTPUT_FIELDS);
  if (operations.status !== V3_QVFR_TENTATIVE_OUTPUT_STATUS
    || operations.conformingBytesEnabled !== false
    || operations.operationallyEnabled !== false
    || operations.plaintextReleaseEnabled !== false
    || operations.productionEligible !== false
    || operations.releaseEligible !== false
    || typeof operations.rollback !== 'function'
    || typeof operations.stage !== 'function') {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return operations;
}

function createSecretScratch() {
  let liveBytes = 0;
  let peakBytes = 0;
  const held = new WeakSet();
  return {
    get peakBytes() { return peakBytes; },
    allocate(length) {
      if (!Number.isSafeInteger(length)
        || length < 1
        || length > V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES
        || liveBytes + length > V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES) {
        failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
      }
      const value = new Uint8Array(length);
      held.add(value);
      liveBytes += length;
      peakBytes = Math.max(peakBytes, liveBytes);
      return value;
    },
    hold(value) {
      requireUnsharedBytes(value);
      if (held.has(value)
        || value.byteLength > V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES
        || liveBytes + value.byteLength > V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES) {
        try { value.fill(0); } catch { /* detached input */ }
        failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
      }
      held.add(value);
      liveBytes += value.byteLength;
      peakBytes = Math.max(peakBytes, liveBytes);
      return value;
    },
    release(value) {
      if (!(value instanceof Uint8Array) || !held.has(value)) return;
      held.delete(value);
      liveBytes -= value.byteLength;
      try { value.fill(0); } catch { /* detached buffer */ }
    },
  };
}

async function fragmentSourcesEqual(left, right, scratch, signal, maximum = V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES) {
  const leftInternal = INTERNALS.get(left);
  const rightInternal = INTERNALS.get(right);
  if (leftInternal.source.byteLength !== rightInternal.source.byteLength) return false;
  if (leftInternal.source === rightInternal.source) return true;
  if (leftInternal.source.byteLength > BigInt(maximum)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  let difference = 0;
  let bytesSinceYield = 0;
  for (let offset = 0n; offset < leftInternal.source.byteLength;) {
    const remaining = leftInternal.source.byteLength - offset;
    const length = Number(remaining > BigInt(V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES)
      ? BigInt(V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES) : remaining);
    const leftBytes = scratch.hold(await readExploratoryV3ByteSource({
      length, offset, signal, source: leftInternal.source,
    }));
    let rightBytes;
    try {
      rightBytes = scratch.hold(await readExploratoryV3ByteSource({
        length, offset, signal, source: rightInternal.source,
      }));
      for (let index = 0; index < length; index += 1) {
        difference |= leftBytes[index] ^ rightBytes[index];
      }
    } finally {
      scratch.release(rightBytes);
      scratch.release(leftBytes);
    }
    offset += BigInt(length);
    bytesSinceYield += length * 2;
    if (bytesSinceYield >= 4 * 1024 * 1024) {
      bytesSinceYield = 0;
      await new Promise((resolve) => setTimeout(resolve, 0));
      checkV3M2Cancellation(signal);
    }
  }
  return difference === 0;
}

async function normalizeStreamingFragment(candidate, signal) {
  if (INTERNALS.has(candidate)) return candidate;
  if (isExploratoryV3SeekableImmutableByteSource(candidate)) {
    return readExploratoryV3QvfrSource({ source: candidate, signal });
  }
  return readExploratoryV3Qvfr({ bytes: requireUnsharedBytes(candidate), signal });
}

function recordLength(totalBytes, recordIndex) {
  const start = BigInt(recordIndex) * BigInt(V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES);
  const remaining = totalBytes - start;
  return Number(remaining > BigInt(V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES)
    ? BigInt(V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES) : remaining);
}

function directExtraCoefficients(decoding, generator, extraIndex, tracker) {
  const coefficients = new Uint8Array(decoding.length);
  for (let basisIndex = 0; basisIndex < decoding.length; basisIndex += 1) {
    let value = 0;
    for (let symbol = 0; symbol < decoding.length; symbol += 1) {
      tracker.tick();
      value ^= multiply(decoding[basisIndex][symbol], generator[symbol][extraIndex]);
    }
    coefficients[basisIndex] = value;
  }
  return coefficients;
}

async function rollbackTentative(operations, output) {
  if (output === undefined) return;
  try {
    if (await operations.rollback({ output }) !== true) {
      failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
  } catch {
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
}

export async function withExploratoryV3StreamedReconstructedQvpl({
  authenticatedFragments,
  largeAdmission,
  consume,
  maximumRsWorkUnits = V3_QVFR_DEFAULT_MAXIMUM_RS_WORK_UNITS,
  operations: candidateOperations,
  signal,
  testOnlyWorkCounter,
}) {
  checkV3M2Cancellation(signal);
  if (!Array.isArray(authenticatedFragments)
    || typeof consume !== 'function'
    || (typeof maximumRsWorkUnits !== 'bigint' && !Number.isSafeInteger(maximumRsWorkUnits))
    || (testOnlyWorkCounter !== undefined
      && (!testOnlyWorkCounter || typeof testOnlyWorkCounter !== 'object'
        || Array.isArray(testOnlyWorkCounter)))) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (authenticatedFragments.length > 255) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (largeAdmission !== undefined) {
    checkLargeRecoveryAdmission(largeAdmission);
    if (authenticatedFragments.length > 16 || BigInt(maximumRsWorkUnits) > largeAdmission.maximumRsWorkUnits) {
      failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    }
  }
  const operations = normalizeTentativeOutputOperations(candidateOperations);
  const parsed = [];
  for (const candidate of authenticatedFragments) {
    parsed.push(await normalizeStreamingFragment(candidate, signal));
  }
  if (parsed.length < 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const first = parsed[0];
  if (largeAdmission && (first.fragmentCount > 16 || first.originalLength > largeAdmission.qvpl)) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  const scratch = createSecretScratch();
  const unique = new Map();
  for (const candidate of parsed) {
    checkV3M2Cancellation(signal);
    if (candidate.recoveryCount !== first.recoveryCount
      || candidate.fragmentCount !== first.fragmentCount
      || candidate.originalLength !== first.originalLength
      || candidate.blockCount !== first.blockCount
      || candidate.totalBytes !== first.totalBytes) {
      failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    }
    const existing = unique.get(candidate.fragmentIndex);
    if (existing && !(await fragmentSourcesEqual(existing, candidate, scratch, signal, largeAdmission?.spoolFileBytes))) {
      failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    }
    if (!existing) unique.set(candidate.fragmentIndex, candidate);
  }
  const ordered = [...unique.values()].sort((left, right) => (
    left.fragmentIndex - right.fragmentIndex
  ));
  if (ordered.length < first.recoveryCount) {
    failV3M2(V3_M2_ERROR_CODES.INSUFFICIENT_FRAGMENT_COVERAGE);
  }
  const basis = ordered.slice(0, first.recoveryCount);
  const extras = ordered.slice(first.recoveryCount);
  const maximumRecordBytes = Math.min(
    first.totalBytes, V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  );
  const maximumOutputRecordBytes = Math.min(
    first.originalLength, V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  );
  const stripeBytes = basis.length * V3_QVFR_SYMBOL_BYTES;
  const liveInputRanges = basis.length + (extras.length ? 1 : 0);
  let inputRangeBytes = maximumRecordBytes;
  let scratchPreflight = stripeBytes + maximumOutputRecordBytes
    + maximumRecordBytes + liveInputRanges * inputRangeBytes;
  if (largeAdmission) {
    for (;;) {
      // A spool read decrypts a whole record and snapshots it. The range
      // returned from that spool is also snapshotted by the scoped byte source.
      const readBytes = 2 * maximumRecordBytes + 2 * maximumOutputRecordBytes
        + (liveInputRanges + 1) * inputRangeBytes;
      // While the generator yields, its basis ranges remain live. Staging
      // holds the emitted record, input snapshot, assembly record, two
      // encryptAndStoreRecord copies and WebCrypto's encryption input.
      const stageBytes = 6 * maximumOutputRecordBytes + basis.length * inputRangeBytes;
      scratchPreflight = stripeBytes + Math.max(readBytes, stageBytes);
      if (scratchPreflight <= V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES
        || inputRangeBytes < 2 * V3_QVFR_SYMBOL_BYTES) break;
      inputRangeBytes = Math.floor(inputRangeBytes / 2);
    }
  }
  if (!Number.isSafeInteger(scratchPreflight)
    || scratchPreflight > V3_QVFR_TRACKED_SECRET_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const chargedWorkUnits = (BigInt(first.blockCount) * 4_096n
    * BigInt(first.recoveryCount) * BigInt(ordered.length))
    + (2n * BigInt(first.recoveryCount) ** 3n);
  let workLimit;
  try { workLimit = BigInt(maximumRsWorkUnits); } catch {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (workLimit < 0n || chargedWorkUnits > workLimit) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const tracker = createTracker(signal);
  const generator = generatorMatrix(first.recoveryCount, first.fragmentCount, tracker);
  const selected = matrix(first.recoveryCount, first.recoveryCount);
  for (let row = 0; row < first.recoveryCount; row += 1) {
    for (let column = 0; column < first.recoveryCount; column += 1) {
      selected[row][column] = generator[row][basis[column].fragmentIndex];
    }
  }
  const decoding = invertMatrix(selected, tracker);
  const directExtras = new Map(extras.map((extra) => [
    extra.fragmentIndex,
    directExtraCoefficients(decoding, generator, extra.fragmentIndex, tracker),
  ]));
  const sourceRecordCount = Math.ceil(
    first.totalBytes / inputRangeBytes,
  );
  const outputRecordCount = Math.ceil(
    first.originalLength / V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES,
  );
  let mismatch = 0;
  let tailMismatch = 0;
  let extraBodyComparisons = 0;
  let sourceRecordReads = 0;
  let streamCompleted = false;

  async function* reconstructedRecords() {
    let outputOffset = 0n;
    let outputRecord = scratch.allocate(recordLength(BigInt(first.originalLength), 0));
    let outputRecordOffset = 0;
    let blockOutput = scratch.allocate(first.recoveryCount * V3_QVFR_SYMBOL_BYTES);
    try {
      for (let sourceRecordIndex = 0; sourceRecordIndex < sourceRecordCount;
        sourceRecordIndex += 1) {
        checkV3M2Cancellation(signal);
        const start = sourceRecordIndex * inputRangeBytes;
        const inputLength = Math.min(first.totalBytes - start, inputRangeBytes);
        const inputOffset = BigInt(start);
        const basisRecords = [];
        try {
          for (const fragment of basis) {
            const bytes = scratch.hold(await readExploratoryV3ByteSource({
              length: inputLength,
              offset: inputOffset,
              signal,
              source: INTERNALS.get(fragment).source,
            }));
            if (sourceRecordIndex === 0 && !timingSafeEqual(
              bytes.subarray(0, V3_QVFR_HEADER_BYTES),
              INTERNALS.get(fragment).headerBytes,
            )) {
              scratch.release(bytes);
              failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
            }
            basisRecords.push(bytes);
            sourceRecordReads += 1;
          }
          const bodyStart = inputOffset < BigInt(V3_QVFR_HEADER_BYTES)
            ? BigInt(V3_QVFR_HEADER_BYTES) : inputOffset;
          const bodyEnd = inputOffset + BigInt(inputLength);
          const localBodyStart = Number(bodyStart - inputOffset);
          const bodyLength = Number(bodyEnd - bodyStart);
          const bodyOffsetStart = bodyStart - BigInt(V3_QVFR_HEADER_BYTES);
          for (let index = 0; index < bodyLength; index += 1) {
            const bodyOffset = bodyOffsetStart + BigInt(index);
            const withinBlock = Number(bodyOffset % BigInt(V3_QVFR_SYMBOL_BYTES));
            for (let symbol = 0; symbol < first.recoveryCount; symbol += 1) {
              let value = 0;
              for (let basisIndex = 0; basisIndex < basis.length; basisIndex += 1) {
                tracker.tick();
                value ^= multiply(
                  basisRecords[basisIndex][localBodyStart + index],
                  decoding[basisIndex][symbol],
                );
              }
              blockOutput[(symbol * V3_QVFR_SYMBOL_BYTES) + withinBlock] = value;
            }
            if (withinBlock === V3_QVFR_SYMBOL_BYTES - 1) {
              const blockIndex = bodyOffset / BigInt(V3_QVFR_SYMBOL_BYTES);
              const blockStart = blockIndex
                * BigInt(first.recoveryCount * V3_QVFR_SYMBOL_BYTES);
              const remaining = BigInt(first.originalLength) - blockStart;
              const validLength = Number(remaining > BigInt(blockOutput.byteLength)
                ? BigInt(blockOutput.byteLength) : remaining);
              for (let tail = validLength; tail < blockOutput.byteLength; tail += 1) {
                tailMismatch |= blockOutput[tail];
              }
              let copied = 0;
              while (copied < validLength) {
                const take = Math.min(
                  validLength - copied,
                  outputRecord.byteLength - outputRecordOffset,
                );
                outputRecord.set(blockOutput.subarray(copied, copied + take), outputRecordOffset);
                copied += take;
                outputRecordOffset += take;
                outputOffset += BigInt(take);
                if (outputRecordOffset === outputRecord.byteLength) {
                  const emitted = outputRecord;
                  outputRecord = undefined;
                  outputRecordOffset = 0;
                  try { yield emitted; } finally { scratch.release(emitted); }
                  if (outputOffset < BigInt(first.originalLength)) {
                    outputRecord = scratch.allocate(recordLength(
                      BigInt(first.originalLength),
                      Number(outputOffset / BigInt(V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES)),
                    ));
                  }
                }
              }
              blockOutput.fill(0);
            }
            if (tracker.needsYield) await tracker.yield();
          }
          for (const extra of extras) {
            const extraRecord = scratch.hold(await readExploratoryV3ByteSource({
              length: inputLength,
              offset: inputOffset,
              signal,
              source: INTERNALS.get(extra).source,
            }));
            sourceRecordReads += 1;
            try {
              if (sourceRecordIndex === 0 && !timingSafeEqual(
                extraRecord.subarray(0, V3_QVFR_HEADER_BYTES),
                INTERNALS.get(extra).headerBytes,
              )) failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
              const coefficients = directExtras.get(extra.fragmentIndex);
              for (let index = 0; index < bodyLength; index += 1) {
                let expected = 0;
                for (let basisIndex = 0; basisIndex < basis.length; basisIndex += 1) {
                  tracker.tick();
                  expected ^= multiply(
                    basisRecords[basisIndex][localBodyStart + index],
                    coefficients[basisIndex],
                  );
                }
                mismatch |= expected ^ extraRecord[localBodyStart + index];
                extraBodyComparisons += 1;
                if (tracker.needsYield) await tracker.yield();
              }
            } finally { scratch.release(extraRecord); }
          }
        } finally {
          for (const bytes of basisRecords) scratch.release(bytes);
        }
      }
      if (outputOffset !== BigInt(first.originalLength)
        || outputRecord !== undefined
        || outputRecordOffset !== 0) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      streamCompleted = true;
    } finally {
      scratch.release(outputRecord);
      scratch.release(blockOutput);
    }
  }

  let output;
  let result;
  let primaryError;
  const reconstructionSource = reconstructedRecords();
  try {
    try {
      output = await operations.stage(Object.freeze({
        expectedByteLength: BigInt(first.originalLength),
        signal,
        source: reconstructionSource,
      }));
      checkV3M2Cancellation(signal);
      if (!streamCompleted
        || ((typeof output !== 'object' && typeof output !== 'function') || output === null)) {
        failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
      }
      if (testOnlyWorkCounter !== undefined) {
        testOnlyWorkCounter.actualMatrixWorkUnits = tracker.actualUnits;
        testOnlyWorkCounter.chargedWorkUnits = chargedWorkUnits;
        testOnlyWorkCounter.extraBodyComparisons = extraBodyComparisons;
        testOnlyWorkCounter.extraFragments = extras.length;
        testOnlyWorkCounter.outputRecordCount = outputRecordCount;
        testOnlyWorkCounter.peakTrackedSecretBytes = scratch.peakBytes;
        testOnlyWorkCounter.sourceRecordReads = sourceRecordReads;
        testOnlyWorkCounter.scratchPreflightBytes = scratchPreflight;
      }
      if (tailMismatch !== 0 || mismatch !== 0) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      }
      result = await consume(output, Object.freeze({
        basisIndices: Object.freeze(basis.map((fragment) => fragment.fragmentIndex)),
        chargedWorkUnits,
        extraBodyComparisons,
        extraFragments: extras.length,
        originalLength: first.originalLength,
        outputRecordCount,
        peakTrackedSecretBytes: scratch.peakBytes,
        sourceRecordReads,
        scratchPreflightBytes: scratchPreflight,
      }));
    } catch (error) {
      primaryError = error;
    }
    try { await reconstructionSource.return(); } catch {
      primaryError = new V3M2Error(V3_M2_ERROR_CODES.STAGING_FAILED);
    }
    await rollbackTentative(operations, output);
  } catch (error) {
    throw error;
  }
  if (primaryError) {
    if (signal?.aborted === true
      || (primaryError instanceof V3M2Error
        && primaryError.code === V3_M2_ERROR_CODES.CANCELLED)) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    if (primaryError instanceof V3M2Error) throw primaryError;
    failV3M2(V3_M2_ERROR_CODES.STAGING_FAILED);
  }
  return result;
}

export const V3_QVFR_TEST_ONLY_FIELD = Object.freeze({ inverse, multiply });
