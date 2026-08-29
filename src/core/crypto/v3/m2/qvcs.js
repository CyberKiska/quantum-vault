import { timingSafeEqual } from '../../bytes.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';

export const V3_QVCS_HEADER_BYTES = 1_668;
export const V3_QVCS_OUTER_CORE_BYTES = 1_636;
export const V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES = 1_048_576;
export const V3_QVCS_RECORD_MAXIMUM_COUNT = 12_288;
export const V3_QVCS_WIRE_MAXIMUM_BYTES = 12_885_198_468n;
export const V3_QVCS_LOCAL_MAXIMUM_BYTES = 17 * 1024 * 1024;
export const V3_QVCS_PADDING_CAPACITIES = Object.freeze([
  65_536n, 262_144n, 1_048_576n, 4_194_304n, 16_777_216n, 67_108_864n,
  268_435_456n, 536_870_912n, 1_073_741_824n, 2_147_483_648n,
  4_294_967_296n, 8_589_934_592n, 12_884_901_888n,
]);

const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x53]);

function parseHeader(bytes) {
  if (bytes.byteLength < V3_QVCS_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  if (bytes.byteLength > V3_QVCS_LOCAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const generation = view.getUint16(4, false);
  const flags = view.getUint16(6, false);
  const suiteCode = view.getUint16(8, false);
  const paddedSizeClassId = view.getUint16(10, false);
  const recordCount = view.getUint32(12, false);
  const recordPlaintextMaximum = view.getUint32(16, false);
  const paddedPlaintextLength = view.getBigUint64(20, false);
  const recordAreaLength = view.getBigUint64(28, false);
  const total = BigInt(V3_QVCS_HEADER_BYTES) + recordAreaLength;
  if (recordCount > V3_QVCS_RECORD_MAXIMUM_COUNT
    || paddedPlaintextLength > 12_884_901_888n
    || recordAreaLength > 12_885_196_800n
    || total > V3_QVCS_WIRE_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC) || flags !== 0) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (generation !== 3) failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_GENERATION);
  if (suiteCode !== 1) failV3M2(V3_M2_ERROR_CODES.UNSUPPORTED_SUITE);
  const capacity = V3_QVCS_PADDING_CAPACITIES[paddedSizeClassId - 1];
  if (capacity === undefined
    || paddedPlaintextLength !== capacity
    || recordCount < 1
    || recordPlaintextMaximum !== V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  const maximum = BigInt(V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
  const expectedCount = Number((paddedPlaintextLength + maximum - 1n) / maximum);
  if (recordCount !== expectedCount
    || recordAreaLength !== paddedPlaintextLength + (24n * BigInt(recordCount))
    || total !== BigInt(bytes.byteLength)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  return Object.freeze({
    paddedPlaintextLength: Number(paddedPlaintextLength),
    paddedSizeClassId,
    recordAreaLength: Number(recordAreaLength),
    recordCount,
    view,
  });
}

export function readExploratoryV3QvcsStructure({ bytes, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const header = parseHeader(bytes);
  const headerBytes = bytes.slice(0, V3_QVCS_HEADER_BYTES);
  const outerCoreBytes = headerBytes.slice(0, V3_QVCS_OUTER_CORE_BYTES);
  const mlKem1024Ciphertext = headerBytes.slice(36, 1_604);
  const carrierSalt = headerBytes.slice(1_604, 1_636);
  const keyCheck = headerBytes.slice(1_636, 1_668);
  const records = [];
  let offset = V3_QVCS_HEADER_BYTES;
  try {
    for (let index = 0; index < header.recordCount; index += 1) {
      checkV3M2Cancellation(signal);
      if (offset > bytes.byteLength - 8) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      const recordIndex = header.view.getUint32(offset, false);
      const ciphertextLength = header.view.getUint32(offset + 4, false);
      offset += 8;
      const expectedLength = index + 1 < header.recordCount
        ? V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
        : header.paddedPlaintextLength
          - (index * V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES);
      if (recordIndex !== index
        || ciphertextLength !== expectedLength
        || ciphertextLength < 1
        || ciphertextLength > V3_QVCS_RECORD_PLAINTEXT_MAXIMUM_BYTES
        || ciphertextLength > bytes.byteLength - offset - 16) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      const ciphertext = bytes.slice(offset, offset + ciphertextLength);
      offset += ciphertextLength;
      const tag = bytes.slice(offset, offset + 16);
      offset += 16;
      records.push({ ciphertext, ciphertextLength, index, tag });
    }
    if (offset !== bytes.byteLength) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  } catch (error) {
    headerBytes.fill(0);
    outerCoreBytes.fill(0);
    mlKem1024Ciphertext.fill(0);
    carrierSalt.fill(0);
    keyCheck.fill(0);
    for (const record of records) {
      record.ciphertext.fill(0);
      record.tag.fill(0);
    }
    throw error;
  }
  return disabledV3M2Result({
    authenticated: false,
    get carrierSalt() { return Uint8Array.from(carrierSalt); },
    get headerBytes() { return Uint8Array.from(headerBytes); },
    get keyCheck() { return Uint8Array.from(keyCheck); },
    get mlKem1024Ciphertext() { return Uint8Array.from(mlKem1024Ciphertext); },
    get outerCoreBytes() { return Uint8Array.from(outerCoreBytes); },
    paddedPlaintextLength: header.paddedPlaintextLength,
    paddedSizeClassId: header.paddedSizeClassId,
    plaintextParsed: false,
    providerCalls: 0,
    recordAreaLength: header.recordAreaLength,
    recordCount: header.recordCount,
    get records() { return Object.freeze(records.map((record) => Object.freeze({
      ciphertext: Uint8Array.from(record.ciphertext),
      ciphertextLength: record.ciphertextLength,
      index: record.index,
      tag: Uint8Array.from(record.tag),
    }))); },
    standaloneFramingValidated: true,
  });
}
