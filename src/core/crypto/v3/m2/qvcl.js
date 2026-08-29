import { timingSafeEqual } from '../../bytes.js';
import {
  compareV3TypedReferences,
} from '../digest-profile.js';
import {
  V3_ARCHIVE_OBJECT_ERROR_CODES,
  V3ArchiveObjectError,
} from '../archive-objects/common.js';
import {
  readExploratoryV3PackageSnapshot,
} from '../archive-objects/package-snapshot.js';
import {
  readExploratoryV3RecoveryClosure,
} from '../archive-objects/recovery-closure.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';

export const V3_QVCL_HEADER_BYTES = 28;
export const V3_QVCL_RECORD_MAXIMUM_COUNT = 4_094;
export const V3_QVCL_OBJECT_MAXIMUM_BYTES = 1_048_588;
export const V3_QVCL_AGGREGATE_OBJECT_MAXIMUM_BYTES = 67_108_864;
export const V3_QVCL_RECORD_AREA_MAXIMUM_BYTES = 67_141_616;
export const V3_QVCL_CONTROL_REGION_MAXIMUM_BYTES = 1_048_576;
export const V3_QVCL_WIRE_MAXIMUM_BYTES = 68_190_192;
export const V3_QVCL_LOCAL_MAXIMUM_BYTES = 8 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x4c]);

function mapControlError(error) {
  if (!(error instanceof V3ArchiveObjectError)) throw error;
  failV3M2(error.code === V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
    ? V3_M2_ERROR_CODES.RESOURCE_LIMIT
    : V3_M2_ERROR_CODES.FORMAT_INVALID);
}

function sameRoots(left, right) {
  return left.length === right.length && left.every((root, index) => (
    root.role === right[index].role
      && compareV3TypedReferences(root.reference, right[index].reference)
  ));
}

function sameInventory(left, right) {
  return left.length === right.length && left.every(
    (reference, index) => compareV3TypedReferences(reference, right[index]),
  );
}

function parseHeader(bytes) {
  if (bytes.byteLength < V3_QVCL_HEADER_BYTES) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const closureLength = view.getUint32(8, false);
  const snapshotLength = view.getUint32(12, false);
  const recordCount = view.getUint32(16, false);
  const recordAreaLength = view.getBigUint64(20, false);
  const controlEnd = BigInt(V3_QVCL_HEADER_BYTES) + BigInt(closureLength) + BigInt(snapshotLength);
  const total = controlEnd + recordAreaLength;

  if (recordCount > V3_QVCL_RECORD_MAXIMUM_COUNT
    || recordAreaLength > BigInt(V3_QVCL_RECORD_AREA_MAXIMUM_BYTES)
    || controlEnd > BigInt(V3_QVCL_CONTROL_REGION_MAXIMUM_BYTES)
    || total > BigInt(V3_QVCL_WIRE_MAXIMUM_BYTES)
    || bytes.byteLength > V3_QVCL_LOCAL_MAXIMUM_BYTES) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  if (!timingSafeEqual(bytes.subarray(0, 4), MAGIC)
    || view.getUint16(4, false) !== 3
    || view.getUint16(6, false) !== 0
    || closureLength === 0
    || snapshotLength === 0
    || total !== BigInt(bytes.byteLength)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({
    closureLength,
    recordAreaLength: Number(recordAreaLength),
    recordCount,
    snapshotLength,
  });
}

export function readExploratoryV3Qvcl({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  requireUnsharedBytes(bytes);
  const header = parseHeader(bytes);
  const closureStart = V3_QVCL_HEADER_BYTES;
  const snapshotStart = closureStart + header.closureLength;
  const recordsStart = snapshotStart + header.snapshotLength;
  const closureBytes = bytes.slice(closureStart, snapshotStart);
  const snapshotBytes = bytes.slice(snapshotStart, recordsStart);
  let closure;
  let snapshot;
  try {
    closure = readExploratoryV3RecoveryClosure({ bytes: closureBytes, digestProvider });
    checkV3M2Cancellation(signal);
    snapshot = readExploratoryV3PackageSnapshot({ bytes: snapshotBytes, digestProvider });
  } catch (error) {
    closureBytes.fill(0);
    snapshotBytes.fill(0);
    mapControlError(error);
  }
  if (snapshot.value.snapshotStage !== 'pre-acceptance'
    || snapshot.value.snapshotProfileId !== 'QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1'
    || snapshot.value.predecessorSnapshotRef !== null
    || header.recordCount !== snapshot.value.inventory.length
    || !sameInventory(closure.value.dependencies, snapshot.value.inventory)
    || !sameRoots(closure.value.requiredRoots, snapshot.value.criticalRoots)) {
    closureBytes.fill(0);
    snapshotBytes.fill(0);
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }

  const records = [];
  let aggregateObjectBytes = 0n;
  let offset = recordsStart;
  try {
    for (let index = 0; index < header.recordCount; index += 1) {
      checkV3M2Cancellation(signal);
      if (offset + 8 > bytes.byteLength) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      const length = new DataView(bytes.buffer, bytes.byteOffset + offset, 8)
        .getBigUint64(0, false);
      offset += 8;
      aggregateObjectBytes += length;
      if (length > BigInt(V3_QVCL_OBJECT_MAXIMUM_BYTES)
        || aggregateObjectBytes > BigInt(V3_QVCL_AGGREGATE_OBJECT_MAXIMUM_BYTES)) {
        failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
      }
      if (length === 0n || length > BigInt(bytes.byteLength - offset)) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
      const numberLength = Number(length);
      const recordBytes = bytes.slice(offset, offset + numberLength);
      offset += numberLength;
      records.push({ bytes: recordBytes, reference: snapshot.value.inventory[index] });
    }
    const actualArea = offset - recordsStart;
    if (offset !== bytes.byteLength || actualArea !== header.recordAreaLength) {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
  } catch (error) {
    for (const record of records) record.bytes.fill(0);
    closureBytes.fill(0);
    snapshotBytes.fill(0);
    throw error;
  }

  return disabledV3M2Result({
    aggregateObjectBytes: Number(aggregateObjectBytes),
    closure,
    get closureBytes() { return Uint8Array.from(closureBytes); },
    graphClosureEvaluated: false,
    inventoryIdentityEvaluated: false,
    inventoryRecordsSemanticallyValidated: false,
    recordAreaLength: header.recordAreaLength,
    recordCount: header.recordCount,
    get records() { return Object.freeze(records.map((record) => Object.freeze({
      bytes: Uint8Array.from(record.bytes),
      reference: record.reference,
    }))); },
    snapshot,
    get snapshotBytes() { return Uint8Array.from(snapshotBytes); },
    standaloneFramingValidated: true,
  });
}
