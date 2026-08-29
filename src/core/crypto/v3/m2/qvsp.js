import { timingSafeEqual } from '../../bytes.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  V3_QVCS_LOCAL_MAXIMUM_BYTES,
  V3_QVCS_PADDING_CAPACITIES,
} from './qvcs.js';

export const V3_QVSP_PRELUDE_BYTES = 184;
export const V3_QVSP_FIXED_PRELUDE_BYTES = 176;
export const V3_QVSP_LOCAL_MAXIMUM_BYTES = 16 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x53, 0x50]);
const ZERO_32 = new Uint8Array(32);
const ZERO_64 = new Uint8Array(64);

function bytes(value, length) {
  return requireUnsharedBytes(value, length);
}

function zero(bytesValue, signal) {
  let mismatch = 0;
  for (let offset = 0; offset < bytesValue.byteLength; offset += 4_096) {
    checkV3M2Cancellation(signal);
    const end = Math.min(bytesValue.byteLength, offset + 4_096);
    for (let index = offset; index < end; index += 1) mismatch |= bytesValue[index];
  }
  return mismatch === 0;
}

function capacityFor(length) {
  const match = V3_QVCS_PADDING_CAPACITIES.find((capacity) => capacity === BigInt(length));
  if (match === undefined) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return V3_QVCS_PADDING_CAPACITIES.indexOf(match) + 1;
}

function validateBinding(kind, participantSetReferenceDigest, participantId) {
  if (kind === 0) {
    if (!timingSafeEqual(participantSetReferenceDigest, ZERO_64)
      || !timingSafeEqual(participantId, ZERO_32)) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    return;
  }
  if (kind !== 1) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
}

export function readExploratoryV3Qvsp({ bytes: input, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(input);
  if (input.byteLength > V3_QVSP_LOCAL_MAXIMUM_BYTES
    || input.byteLength > V3_QVCS_LOCAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (input.byteLength < V3_QVSP_PRELUDE_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const paddedSizeClassId = capacityFor(input.byteLength);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  if (!timingSafeEqual(input.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 1
    || view.getUint16(6, false) !== 0
    || view.getUint16(8, false) !== 3
    || view.getUint16(10, false) !== 1
    || view.getUint16(12, false) !== 1
    || input[15] !== 0) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const innerCapsuleLength = view.getBigUint64(176, false);
  if (innerCapsuleLength < 1n
    || innerCapsuleLength > BigInt(input.byteLength - V3_QVSP_PRELUDE_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const participantBindingKind = input[14];
  const recipientPublicKeyReferenceDigest = input.slice(16, 80);
  const participantSetReferenceDigest = input.slice(80, 144);
  const participantId = input.slice(144, 176);
  validateBinding(participantBindingKind, participantSetReferenceDigest, participantId);
  const innerEnd = V3_QVSP_PRELUDE_BYTES + Number(innerCapsuleLength);
  if (!zero(input.subarray(innerEnd), signal)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const innerCapsuleBytes = input.slice(V3_QVSP_PRELUDE_BYTES, innerEnd);
  return disabledV3M2Result({
    get innerCapsuleBytes() { return Uint8Array.from(innerCapsuleBytes); },
    innerCapsuleLength: Number(innerCapsuleLength),
    paddedPlaintextLength: input.byteLength,
    paddedSizeClassId,
    paddingValidated: true,
    participantBinding: Object.freeze({
      participantBindingKind,
      get participantId() { return Uint8Array.from(participantId); },
      get participantSetReferenceDigest() {
        return Uint8Array.from(participantSetReferenceDigest);
      },
      get recipientPublicKeyReferenceDigest() {
        return Uint8Array.from(recipientPublicKeyReferenceDigest);
      },
    }),
    standaloneFramingValidated: true,
  });
}

export function writeExploratoryV3Qvsp({
  innerCapsuleBytes: innerInput,
  participantBindingKind,
  participantId: participantInput,
  participantSetReferenceDigest: participantSetInput,
  recipientPublicKeyReferenceDigest: recipientInput,
  signal,
}) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(innerInput);
  const recipientPublicKeyReferenceDigest = Uint8Array.from(bytes(recipientInput, 64));
  const participantSetReferenceDigest = Uint8Array.from(bytes(participantSetInput, 64));
  const participantId = Uint8Array.from(bytes(participantInput, 32));
  validateBinding(participantBindingKind, participantSetReferenceDigest, participantId);
  const required = BigInt(V3_QVSP_PRELUDE_BYTES) + BigInt(innerInput.byteLength);
  const capacity = V3_QVCS_PADDING_CAPACITIES.find((candidate) => candidate >= required);
  if (capacity === undefined || capacity > BigInt(V3_QVSP_LOCAL_MAXIMUM_BYTES)) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const output = new Uint8Array(Number(capacity));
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
  view.setBigUint64(176, BigInt(innerInput.byteLength), false);
  output.set(innerInput, V3_QVSP_PRELUDE_BYTES);
  try {
    const parsed = readExploratoryV3Qvsp({ bytes: output, signal });
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(output); },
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
