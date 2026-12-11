import { defineImmutableByteSource, isSeekableImmutableByteSource, readByteSource } from './byte-source.js';
import { timingSafeEqual } from './bytes.js';
import {
  ERROR_CODES,
  checkCancellation,
  disabledResult,
  failQv,
  requireUnsharedBytes,
} from './common.js';
import {
  QVCS_LOCAL_MAXIMUM_BYTES,
  QVCS_PADDING_CAPACITIES,
} from './qvcs.js';

export const QVSP_PRELUDE_BYTES = 184;
export const QVSP_FIXED_PRELUDE_BYTES = 176;
export const QVSP_LOCAL_MAXIMUM_BYTES = 16 * 1024 * 1024;
export const QVSP_STREAMED_INNER_LOCAL_MAXIMUM_BYTES =
  QVSP_LOCAL_MAXIMUM_BYTES - QVSP_PRELUDE_BYTES;

const MAGIC = new Uint8Array([0x51, 0x56, 0x53, 0x50]);
const ZERO_32 = new Uint8Array(32);
const ZERO_64 = new Uint8Array(64);

function bytes(value, length) {
  return requireUnsharedBytes(value, length);
}

function zero(bytesValue, signal) {
  let mismatch = 0;
  for (let offset = 0; offset < bytesValue.byteLength; offset += 4_096) {
    checkCancellation(signal);
    const end = Math.min(bytesValue.byteLength, offset + 4_096);
    for (let index = offset; index < end; index += 1) mismatch |= bytesValue[index];
  }
  return mismatch === 0;
}

function capacityFor(length) {
  const match = QVCS_PADDING_CAPACITIES.find((capacity) => capacity === BigInt(length));
  if (match === undefined) failQv(ERROR_CODES.FORMAT_INVALID);
  return QVCS_PADDING_CAPACITIES.indexOf(match) + 1;
}

// The smallest padding class that holds the sealed plaintext of an inner capsule of this length.
function smallestClass(innerCapsuleLength, maximum) {
  if (!Number.isSafeInteger(innerCapsuleLength) || innerCapsuleLength < 0) failQv(ERROR_CODES.FORMAT_INVALID);
  const required = BigInt(QVSP_PRELUDE_BYTES) + BigInt(innerCapsuleLength);
  const index = QVCS_PADDING_CAPACITIES.findIndex((capacity) => capacity >= required);
  if (index < 0 || QVCS_PADDING_CAPACITIES[index] > BigInt(maximum)) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  return index + 1;
}

export function qvspPaddedSizeClassFor(innerCapsuleLength) {
  return smallestClass(innerCapsuleLength, QVSP_LOCAL_MAXIMUM_BYTES);
}

export function qvspCreatorSizeClassFor(innerCapsuleLength) {
  return smallestClass(innerCapsuleLength, 512 * 1024 * 1024);
}

function validateBinding(kind, participantSetReferenceDigest, participantId) {
  if (kind === 0) {
    if (!timingSafeEqual(participantSetReferenceDigest, ZERO_64)
      || !timingSafeEqual(participantId, ZERO_32)) failQv(ERROR_CODES.CONTEXT_MISMATCH);
    return;
  }
  if (kind !== 1) failQv(ERROR_CODES.FORMAT_INVALID);
}

function parsePrelude(prelude, totalBytes) {
  const view = new DataView(prelude.buffer, prelude.byteOffset, prelude.byteLength);
  if (!timingSafeEqual(prelude.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0
    || view.getUint16(8, false) !== 3
    || view.getUint16(10, false) !== 1
    || view.getUint16(12, false) !== 1
    || prelude[15] !== 0) failQv(ERROR_CODES.FORMAT_INVALID);
  const innerCapsuleLength = view.getBigUint64(176, false);
  if (innerCapsuleLength < 1n
    || innerCapsuleLength > BigInt(totalBytes - QVSP_PRELUDE_BYTES)) {
    failQv(ERROR_CODES.FORMAT_INVALID);
  }
  const participantBindingKind = prelude[14];
  const recipientPublicKeyReferenceDigest = prelude.slice(16, 80);
  const participantSetReferenceDigest = prelude.slice(80, 144);
  const participantId = prelude.slice(144, 176);
  validateBinding(participantBindingKind, participantSetReferenceDigest, participantId);
  return Object.freeze({
    innerCapsuleLength: Number(innerCapsuleLength),
    participantBindingKind,
    participantId,
    participantSetReferenceDigest,
    recipientPublicKeyReferenceDigest,
  });
}

function resultFrom({ innerCapsuleBytes, parsed, paddedPlaintextLength, paddedSizeClassId }) {
  return disabledResult({
    get innerCapsuleBytes() { return Uint8Array.from(innerCapsuleBytes); },
    dispose() { innerCapsuleBytes.fill(0); },
    innerCapsuleLength: parsed.innerCapsuleLength,
    paddedPlaintextLength,
    paddedSizeClassId,
    paddingValidated: true,
    participantBinding: Object.freeze({
      participantBindingKind: parsed.participantBindingKind,
      get participantId() { return Uint8Array.from(parsed.participantId); },
      get participantSetReferenceDigest() {
        return Uint8Array.from(parsed.participantSetReferenceDigest);
      },
      get recipientPublicKeyReferenceDigest() {
        return Uint8Array.from(parsed.recipientPublicKeyReferenceDigest);
      },
    }),
    standaloneFramingValidated: true,
  });
}

export function createQvspStreamCollector({ signal, totalBytes }) {
  checkCancellation(signal);
  if (!Number.isSafeInteger(totalBytes)
    || totalBytes < QVSP_PRELUDE_BYTES
    || totalBytes > QVSP_LOCAL_MAXIMUM_BYTES) failQv(ERROR_CODES.RESOURCE_LIMIT);
  const paddedSizeClassId = capacityFor(totalBytes);
  const prelude = new Uint8Array(QVSP_PRELUDE_BYTES);
  const innerChunks = [];
  let innerRetained = 0;
  let offset = 0;
  let paddingMismatch = 0;
  let parsed = null;
  let finalized = false;

  function push(chunk) {
    checkCancellation(signal);
    if (finalized) failQv(ERROR_CODES.FORMAT_INVALID);
    requireUnsharedBytes(chunk);
    if (chunk.byteLength > 1_048_576 || chunk.byteLength > totalBytes - offset) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
    const start = offset;
    const end = offset + chunk.byteLength;
    if (start < QVSP_PRELUDE_BYTES) {
      const copyEnd = Math.min(end, QVSP_PRELUDE_BYTES);
      prelude.set(chunk.subarray(0, copyEnd - start), start);
      if (copyEnd === QVSP_PRELUDE_BYTES) {
        parsed = parsePrelude(prelude, totalBytes);
        if (parsed.innerCapsuleLength > QVSP_STREAMED_INNER_LOCAL_MAXIMUM_BYTES) {
          failQv(ERROR_CODES.RESOURCE_LIMIT);
        }
      }
    }
    if (parsed !== null) {
      const innerStart = QVSP_PRELUDE_BYTES;
      const innerEnd = innerStart + parsed.innerCapsuleLength;
      const overlapStart = Math.max(start, innerStart);
      const overlapEnd = Math.min(end, innerEnd);
      if (overlapStart < overlapEnd) {
        const retained = Uint8Array.from(chunk.subarray(overlapStart - start, overlapEnd - start));
        innerRetained += retained.byteLength;
        innerChunks.push(retained);
      }
      const paddingStart = Math.max(start, innerEnd);
      if (paddingStart < end) {
        for (let index = paddingStart - start; index < chunk.byteLength; index += 1) {
          paddingMismatch |= chunk[index];
        }
      }
    }
    offset = end;
  }

  function finish() {
    checkCancellation(signal);
    if (finalized || offset !== totalBytes || parsed === null
      || innerRetained !== parsed.innerCapsuleLength
      || paddingMismatch !== 0) failQv(ERROR_CODES.FORMAT_INVALID);
    finalized = true;
    const innerCapsuleBytes = new Uint8Array(parsed.innerCapsuleLength);
    let innerOffset = 0;
    for (const chunk of innerChunks) {
      innerCapsuleBytes.set(chunk, innerOffset);
      innerOffset += chunk.byteLength;
      chunk.fill(0);
    }
    prelude.fill(0);
    return resultFrom({ innerCapsuleBytes, paddedPlaintextLength: totalBytes, paddedSizeClassId, parsed });
  }

  function rollback() {
    finalized = true;
    prelude.fill(0);
    for (const chunk of innerChunks) chunk.fill(0);
  }

  return Object.freeze({ finish, push, rollback });
}

export function createQvspStreamRouter({ consumeInner, signal, totalBytes }) {
  checkCancellation(signal);
  if (typeof consumeInner !== 'function'
    || !Number.isSafeInteger(totalBytes)
    || totalBytes < QVSP_PRELUDE_BYTES) failQv(ERROR_CODES.FORMAT_INVALID);
  const paddedSizeClassId = capacityFor(totalBytes);
  const prelude = new Uint8Array(QVSP_PRELUDE_BYTES);
  let finalized = false;
  let innerReceived = 0;
  let offset = 0;
  let paddingMismatch = 0;
  let parsed = null;

  async function push(chunk) {
    checkCancellation(signal);
    if (finalized) failQv(ERROR_CODES.FORMAT_INVALID);
    requireUnsharedBytes(chunk);
    if (chunk.byteLength < 1
      || chunk.byteLength > 1_048_576
      || chunk.byteLength > totalBytes - offset) {
      failQv(ERROR_CODES.RESOURCE_LIMIT);
    }
    const start = offset;
    const end = start + chunk.byteLength;
    if (start < QVSP_PRELUDE_BYTES) {
      const copyEnd = Math.min(end, QVSP_PRELUDE_BYTES);
      prelude.set(chunk.subarray(0, copyEnd - start), start);
      if (copyEnd === QVSP_PRELUDE_BYTES) parsed = parsePrelude(prelude, totalBytes);
    }
    if (parsed !== null) {
      const innerStart = QVSP_PRELUDE_BYTES;
      const innerEnd = innerStart + parsed.innerCapsuleLength;
      const overlapStart = Math.max(start, innerStart);
      const overlapEnd = Math.min(end, innerEnd);
      if (overlapStart < overlapEnd) {
        const routed = Uint8Array.from(chunk.subarray(overlapStart - start, overlapEnd - start));
        try {
          const accepted = await consumeInner(routed, Object.freeze({
            innerCapsuleLength: parsed.innerCapsuleLength,
            offset: innerReceived,
          }));
          checkCancellation(signal);
          if (accepted !== true) failQv(ERROR_CODES.STAGING_FAILED);
        } finally { routed.fill(0); }
        innerReceived += overlapEnd - overlapStart;
      }
      const paddingStart = Math.max(start, innerEnd);
      if (paddingStart < end) {
        for (let index = paddingStart - start; index < chunk.byteLength; index += 1) {
          paddingMismatch |= chunk[index];
        }
      }
    }
    offset = end;
    return true;
  }

  function finish() {
    checkCancellation(signal);
    if (finalized || parsed === null || offset !== totalBytes
      || innerReceived !== parsed.innerCapsuleLength
      || paddingMismatch !== 0) failQv(ERROR_CODES.FORMAT_INVALID);
    finalized = true;
    const result = disabledResult({
      innerCapsuleLength: parsed.innerCapsuleLength,
      paddedPlaintextLength: totalBytes,
      paddedSizeClassId,
      paddingValidated: true,
      participantBinding: Object.freeze({
        participantBindingKind: parsed.participantBindingKind,
        get participantId() { return Uint8Array.from(parsed.participantId); },
        get participantSetReferenceDigest() {
          return Uint8Array.from(parsed.participantSetReferenceDigest);
        },
        get recipientPublicKeyReferenceDigest() {
          return Uint8Array.from(parsed.recipientPublicKeyReferenceDigest);
        },
      }),
      routedWithoutRetention: true,
      standaloneFramingValidated: true,
    });
    prelude.fill(0);
    return result;
  }

  function rollback() {
    finalized = true;
    prelude.fill(0);
  }

  return Object.freeze({ finish, push, rollback });
}

export function readQvsp({ bytes: input, signal }) {
  checkCancellation(signal);
  requireUnsharedBytes(input);
  if (input.byteLength > QVSP_LOCAL_MAXIMUM_BYTES
    || input.byteLength > QVCS_LOCAL_MAXIMUM_BYTES) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  if (input.byteLength < QVSP_PRELUDE_BYTES) failQv(ERROR_CODES.FORMAT_INVALID);
  const paddedSizeClassId = capacityFor(input.byteLength);
  const parsed = parsePrelude(input.subarray(0, QVSP_PRELUDE_BYTES), input.byteLength);
  const innerEnd = QVSP_PRELUDE_BYTES + parsed.innerCapsuleLength;
  if (!zero(input.subarray(innerEnd), signal)) failQv(ERROR_CODES.FORMAT_INVALID);
  const innerCapsuleBytes = Uint8Array.from(input.subarray(QVSP_PRELUDE_BYTES, innerEnd));
  return resultFrom({ innerCapsuleBytes, paddedPlaintextLength: input.byteLength, paddedSizeClassId, parsed });
}

// `paddedSizeClassId` may name a larger class than the smallest fit, so that siblings and reseals share one size.
function writeQvspPrelude(output, innerLength, participantBindingKind, recipientPublicKeyReferenceDigest, participantSetReferenceDigest, participantId) {
  const view = new DataView(output.buffer);
  output.set(MAGIC);
  view.setUint16(4, 1, false);
  view.setUint16(8, 3, false);
  view.setUint16(10, 1, false);
  view.setUint16(12, 1, false);
  output[14] = participantBindingKind;
  output.set(recipientPublicKeyReferenceDigest, 16);
  output.set(participantSetReferenceDigest, 80);
  output.set(participantId, 144);
  view.setBigUint64(176, BigInt(innerLength), false);
}

export function createQvspCreationSource({ innerCapsuleSource: inner, paddedSizeClassId,
  participantBindingKind, participantId, participantSetReferenceDigest, recipientPublicKeyReferenceDigest, signal }) {
  checkCancellation(signal);
  if (!isSeekableImmutableByteSource(inner) || inner.byteLength < 1n || inner.byteLength > 512n * 1024n ** 2n) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  const innerLength = Number(inner.byteLength);
  const smallest = qvspCreatorSizeClassFor(innerLength);
  const classId = paddedSizeClassId ?? smallest;
  const capacity = QVCS_PADDING_CAPACITIES[classId - 1];
  if (!Number.isSafeInteger(classId) || classId < smallest || capacity === undefined || capacity > 512n * 1024n ** 2n) {
    failQv(ERROR_CODES.RESOURCE_LIMIT);
  }
  bytes(recipientPublicKeyReferenceDigest, 64);
  bytes(participantSetReferenceDigest, 64);
  bytes(participantId, 32);
  validateBinding(participantBindingKind, participantSetReferenceDigest, participantId);
  const prefix = new Uint8Array(QVSP_PRELUDE_BYTES);
  writeQvspPrelude(prefix, innerLength, participantBindingKind, recipientPublicKeyReferenceDigest, participantSetReferenceDigest, participantId);
  let active = true;
  const source = defineImmutableByteSource({ byteLength: capacity, async read({ length, offset, signal: readSignal }) {
    if (!active) failQv(ERROR_CODES.STAGING_FAILED);
    const start = Number(offset), end = start + length;
    const innerStart = Math.max(start, prefix.length), innerEnd = Math.min(end, prefix.length + innerLength);
    const output = new Uint8Array(length);
    try {
      if (start < prefix.length) output.set(prefix.subarray(start, Math.min(end, prefix.length)));
      if (innerEnd > innerStart) {
        const part = await readByteSource({ source: inner, length: innerEnd - innerStart,
          offset: BigInt(innerStart - prefix.length), signal: readSignal });
        try { if (!active) failQv(ERROR_CODES.STAGING_FAILED); output.set(part, innerStart - start); }
        finally { part.fill(0); }
      }
      return output;
    } catch (error) { output.fill(0); throw error; }
  } });
  return Object.freeze({ source, paddedSizeClassId: classId, dispose() { active = false; prefix.fill(0); } });
}

export function writeQvsp({
  innerCapsuleBytes: innerInput,
  paddedSizeClassId,
  participantBindingKind,
  participantId: participantInput,
  participantSetReferenceDigest: participantSetInput,
  recipientPublicKeyReferenceDigest: recipientInput,
  signal,
}) {
  checkCancellation(signal);
  requireUnsharedBytes(innerInput);
  const recipientPublicKeyReferenceDigest = Uint8Array.from(bytes(recipientInput, 64));
  const participantSetReferenceDigest = Uint8Array.from(bytes(participantSetInput, 64));
  const participantId = Uint8Array.from(bytes(participantInput, 32));
  validateBinding(participantBindingKind, participantSetReferenceDigest, participantId);
  const smallest = qvspPaddedSizeClassFor(innerInput.byteLength);
  const classId = paddedSizeClassId ?? smallest;
  if (!Number.isSafeInteger(classId) || classId < 1) failQv(ERROR_CODES.FORMAT_INVALID);
  if (classId < smallest || classId > QVCS_PADDING_CAPACITIES.length) failQv(ERROR_CODES.RESOURCE_LIMIT);
  const capacity = QVCS_PADDING_CAPACITIES[classId - 1];
  if (capacity > BigInt(QVSP_LOCAL_MAXIMUM_BYTES)) failQv(ERROR_CODES.RESOURCE_LIMIT);
  const output = new Uint8Array(Number(capacity));
  writeQvspPrelude(output, innerInput.length, participantBindingKind, recipientPublicKeyReferenceDigest, participantSetReferenceDigest, participantId);
  output.set(innerInput, QVSP_PRELUDE_BYTES);
  try {
    const parsed = readQvsp({ bytes: output, signal });
    parsed.dispose();
    return disabledResult({
      get bytes() { return Uint8Array.from(output); },
      dispose() { output.fill(0); },
      innerCapsuleLength: parsed.innerCapsuleLength,
      paddedPlaintextLength: parsed.paddedPlaintextLength,
      paddedSizeClassId: parsed.paddedSizeClassId,
      selfChecked: true,
    });
  } catch (error) {
    output.fill(0);
    throw error;
  } finally {
    recipientPublicKeyReferenceDigest.fill(0);
    participantSetReferenceDigest.fill(0);
    participantId.fill(0);
  }
}
