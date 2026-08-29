import { timingSafeEqual } from '../../bytes.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import {
  V3_QVIC_WIRE_MAXIMUM_BYTES,
  readExploratoryV3Qvic,
  verifyExploratoryV3Qvic,
} from './qvic.js';

export const V3_QVCT_HEADER_BYTES = 16;
export const V3_QVCT_WIRE_MAXIMUM_BYTES = 8_659_898_445n;
export const V3_QVCT_LOCAL_MAXIMUM_BYTES = 17 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x54]);

export async function writeExploratoryV3Qvct({ innerCapsuleBytes: input, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  const inner = Uint8Array.from(requireUnsharedBytes(input));
  try {
    const total = V3_QVCT_HEADER_BYTES + inner.byteLength;
    if (inner.byteLength < 1 || BigInt(inner.byteLength) > V3_QVIC_WIRE_MAXIMUM_BYTES
      || BigInt(total) > V3_QVCT_WIRE_MAXIMUM_BYTES
      || total > V3_QVCT_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    await verifyExploratoryV3Qvic({ bytes: inner, carrierKind: 'qvct', digestProvider, signal });
    const output = new Uint8Array(total);
    output.set(MAGIC);
    const view = new DataView(output.buffer);
    view.setUint16(4, 3, false);
    view.setBigUint64(8, BigInt(inner.byteLength), false);
    output.set(inner, V3_QVCT_HEADER_BYTES);
    const parsed = await readExploratoryV3Qvct({ bytes: output, digestProvider, signal });
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(output); },
      innerCapsuleLength: parsed.innerCapsuleLength,
      selfChecked: true,
    });
  } finally {
    inner.fill(0);
  }
}

export async function readExploratoryV3Qvct({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  if (bytes.byteLength < V3_QVCT_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const innerCapsuleLength = view.getBigUint64(8, false);
  const total = BigInt(V3_QVCT_HEADER_BYTES) + innerCapsuleLength;
  if (innerCapsuleLength > V3_QVIC_WIRE_MAXIMUM_BYTES
    || total > V3_QVCT_WIRE_MAXIMUM_BYTES
    || bytes.byteLength > V3_QVCT_LOCAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 3
    || view.getUint16(6, false) !== 0
    || innerCapsuleLength === 0n
    || total !== BigInt(bytes.byteLength)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const innerCapsule = await readExploratoryV3Qvic({
    bytes: bytes.subarray(V3_QVCT_HEADER_BYTES),
    digestProvider,
    signal,
  });
  return disabledV3M2Result({
    disclosure: 'complete-inner-capsule-public',
    disclosureFloorEvaluated: false,
    innerCapsule,
    innerCapsuleLength: Number(innerCapsuleLength),
    standaloneFramingValidated: true,
  });
}
