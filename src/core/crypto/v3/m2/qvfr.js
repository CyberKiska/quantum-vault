import { timingSafeEqual } from '../../bytes.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  V3DigestProfileError,
  createExploratoryV3TypedReference,
  digestExploratoryV3HashFrameStreaming,
} from '../digest-profile.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';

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

const MAGIC = new Uint8Array([0x51, 0x56, 0x46, 0x52]);
const INTERNALS = new WeakMap();

function multiply(left, right) {
  let a = left;
  let b = right;
  let result = 0;
  for (let index = 0; index < 8; index += 1) {
    if (b & 1) result ^= a;
    const high = a & 0x80;
    a = (a << 1) & 0xff;
    if (high) a ^= 0x1d;
    b >>>= 1;
  }
  return result;
}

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

function parseHeader(bytes) {
  if (bytes.byteLength < V3_QVFR_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (bytes.byteLength > V3_QVFR_LOCAL_FRAGMENT_MAXIMUM_BYTES
    || BigInt(bytes.byteLength) > V3_QVFR_WIRE_MAXIMUM_BYTES) {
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
  if (blockCount !== expectedBlocks || declaredTotal !== BigInt(bytes.byteLength)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({
    blockCount: Number(blockCount),
    fragmentCount,
    fragmentIndex,
    originalLength: Number(originalLength),
    recoveryCount,
    totalBytes: bytes.byteLength,
  });
}

function snapshotChunks(bytes) {
  const chunks = [];
  for (let offset = 0; offset < bytes.byteLength; offset += V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES) {
    chunks.push(bytes.slice(
      offset,
      Math.min(bytes.byteLength, offset + V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES),
    ));
  }
  return chunks;
}

function byteAt(chunks, offset) {
  const chunkIndex = Math.floor(offset / V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES);
  return chunks[chunkIndex][offset % V3_QVFR_MAXIMUM_SINGLE_ALLOCATION_BYTES];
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

export async function readExploratoryV3Qvfr({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const parsed = parseHeader(bytes);
  const internal = Object.freeze({ chunks: snapshotChunks(bytes), totalBytes: bytes.byteLength });
  const fragmentReference = digestProvider
    ? await fragmentCommitment(internal, parsed, digestProvider, signal) : null;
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
  output.set(body, V3_QVFR_HEADER_BYTES);
  return readExploratoryV3Qvfr({ bytes: output, digestProvider, signal });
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
      try {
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
    for (const fragment of fragments) {
      for (const chunk of fragment.frameChunks) chunk.fill(0);
    }
    throw error;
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

export const V3_QVFR_TEST_ONLY_FIELD = Object.freeze({ inverse, multiply });
