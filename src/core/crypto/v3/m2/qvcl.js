import { timingSafeEqual } from '../../bytes.js';
import {
  compareV3TypedReferences,
  V3_DIGEST_ERROR_CODES,
  V3DigestProfileError,
} from '../digest-profile.js';
import { readExploratoryV3ArchiveState } from '../archive-objects/archive-state.js';
import { readExploratoryV3CeremonyResult } from '../archive-objects/ceremony-result.js';
import { readExploratoryV3CustodyCohort } from '../archive-objects/custody-cohort.js';
import { readExploratoryV3ParticipantSet } from '../archive-objects/participant-set.js';
import { readExploratoryV3PublicDescription } from '../archive-objects/public-description.js';
import { readExploratoryV3RecoveryRoute } from '../archive-objects/recovery-route.js';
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
  V3_QENC_ERROR_CODES,
  V3QencError,
  readExploratoryV3EnvelopeFrame,
} from '../qenc/framing.js';
import {
  V3_M2_ERROR_CODES,
  checkV3M2Cancellation,
  disabledV3M2Result,
  failV3M2,
  requireUnsharedBytes,
} from './common.js';
import { readExploratoryV3RepresentationManifest } from './qvrp.js';

export const V3_QVCL_HEADER_BYTES = 28;
export const V3_QVCL_RECORD_MAXIMUM_COUNT = 4_094;
export const V3_QVCL_OBJECT_MAXIMUM_BYTES = 1_048_588;
export const V3_QVCL_AGGREGATE_OBJECT_MAXIMUM_BYTES = 67_108_864;
export const V3_QVCL_RECORD_AREA_MAXIMUM_BYTES = 67_141_616;
export const V3_QVCL_CONTROL_REGION_MAXIMUM_BYTES = 1_048_576;
export const V3_QVCL_WIRE_MAXIMUM_BYTES = 68_190_192;
export const V3_QVCL_LOCAL_MAXIMUM_BYTES = 8 * 1024 * 1024;

const MAGIC = new Uint8Array([0x51, 0x56, 0x43, 0x4c]);
const PERSONAL_OPERATING_PROFILE_ID = 'QV-OPERATING-PERSONAL-BACKUP-v1';
const FORBIDDEN_DEPENDENCY_TYPES = new Set([
  'archive-package-snapshot',
  'recovery-closure',
]);
const TERMINAL_TYPES = new Set([
  'immutable-payload',
  'public-key',
  'representation-entry',
]);
const REGISTERED_RECORD_TYPES = new Set([
  'archive-state',
  'custody-ceremony-result',
  'custody-cohort',
  'envelope',
  'participant-set',
  'public-description',
  'recovery-route',
  'representation-manifest',
]);
const QVCL_RECORDS = new WeakMap();
const QVCL_RETAINED_BYTES = new WeakMap();

function writeUint(output, offset, width, value) {
  const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
  if (width === 2) view.setUint16(offset, value, false);
  else if (width === 4) view.setUint32(offset, value, false);
  else view.setBigUint64(offset, BigInt(value), false);
}

export function writeExploratoryV3Qvcl({
  closureBytes: closureInput,
  digestProvider,
  records: recordInputs,
  signal,
  snapshotBytes: snapshotInput,
}) {
  checkV3M2Cancellation(signal);
  const closureBytes = Uint8Array.from(requireUnsharedBytes(closureInput));
  const snapshotBytes = Uint8Array.from(requireUnsharedBytes(snapshotInput));
  if (!Array.isArray(recordInputs)) {
    failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (recordInputs.length > V3_QVCL_RECORD_MAXIMUM_COUNT) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
  const records = recordInputs.map((record) => Uint8Array.from(requireUnsharedBytes(record)));
  try {
    let aggregate = 0;
    let areaLength = 0;
    for (const record of records) {
      checkV3M2Cancellation(signal);
      if (record.byteLength < 1 || record.byteLength > V3_QVCL_OBJECT_MAXIMUM_BYTES) {
        failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
      }
      aggregate += record.byteLength;
      areaLength += 8 + record.byteLength;
      if (aggregate > V3_QVCL_AGGREGATE_OBJECT_MAXIMUM_BYTES
        || areaLength > V3_QVCL_RECORD_AREA_MAXIMUM_BYTES) {
        failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
      }
    }
    const controlLength = V3_QVCL_HEADER_BYTES + closureBytes.byteLength
      + snapshotBytes.byteLength;
    const total = controlLength + areaLength;
    if (closureBytes.byteLength < 1 || snapshotBytes.byteLength < 1
      || controlLength > V3_QVCL_CONTROL_REGION_MAXIMUM_BYTES
      || total > V3_QVCL_WIRE_MAXIMUM_BYTES
      || total > V3_QVCL_LOCAL_MAXIMUM_BYTES) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    const output = new Uint8Array(total);
    output.set(MAGIC);
    writeUint(output, 4, 2, 3);
    writeUint(output, 8, 4, closureBytes.byteLength);
    writeUint(output, 12, 4, snapshotBytes.byteLength);
    writeUint(output, 16, 4, records.length);
    writeUint(output, 20, 8, areaLength);
    let offset = V3_QVCL_HEADER_BYTES;
    output.set(closureBytes, offset);
    offset += closureBytes.byteLength;
    output.set(snapshotBytes, offset);
    offset += snapshotBytes.byteLength;
    for (const record of records) {
      writeUint(output, offset, 8, record.byteLength);
      offset += 8;
      output.set(record, offset);
      offset += record.byteLength;
    }
    const verified = verifyExploratoryV3Qvcl({ bytes: output, digestProvider, signal });
    return disabledV3M2Result({
      get bytes() { return Uint8Array.from(output); },
      recordCount: records.length,
      selfChecked: true,
      verified,
    });
  } finally {
    closureBytes.fill(0);
    snapshotBytes.fill(0);
    for (const record of records) record.fill(0);
  }
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function compareReferenceKeys(left, right) {
  const leftKey = referenceKey(left);
  const rightKey = referenceKey(right);
  return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
}

function mapRecordReaderError(error) {
  if (error instanceof V3ArchiveObjectError) {
    failV3M2(error.code === V3_ARCHIVE_OBJECT_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT
      : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (error instanceof V3QencError) {
    if (error.code === V3_QENC_ERROR_CODES.CANCELLED) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    failV3M2(error.code === V3_QENC_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT
      : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (error instanceof V3DigestProfileError) {
    if (error.code === V3_DIGEST_ERROR_CODES.CANCELLED) {
      failV3M2(V3_M2_ERROR_CODES.CANCELLED);
    }
    failV3M2(error.code === V3_DIGEST_ERROR_CODES.RESOURCE_LIMIT
      ? V3_M2_ERROR_CODES.RESOURCE_LIMIT
      : V3_M2_ERROR_CODES.FORMAT_INVALID);
  }
  if (error?.name === 'V3M2Error') throw error;
  throw error;
}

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

  const result = disabledV3M2Result({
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
  QVCL_RECORDS.set(result, records);
  QVCL_RETAINED_BYTES.set(result, { closureBytes, records, snapshotBytes });
  return result;
}

export function disposeExploratoryV3Qvcl({ qvcl }) {
  const retained = QVCL_RETAINED_BYTES.get(qvcl);
  if (!retained) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  retained.closureBytes.fill(0);
  retained.snapshotBytes.fill(0);
  for (const record of retained.records) record.bytes.fill(0);
  QVCL_RECORDS.delete(qvcl);
  QVCL_RETAINED_BYTES.delete(qvcl);
  return true;
}

export function copyExploratoryV3QvclRecordBytes({ qvcl, reference, signal }) {
  checkV3M2Cancellation(signal);
  const records = QVCL_RECORDS.get(qvcl);
  if (records === undefined) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  let match;
  for (const record of records) {
    checkV3M2Cancellation(signal);
    let matches = false;
    try { matches = compareV3TypedReferences(record.reference, reference); } catch {
      failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
    }
    if (!matches) continue;
    if (match !== undefined) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    match = record;
  }
  return match === undefined ? null : Uint8Array.from(match.bytes);
}

function typedReferenceShape(value) {
  return value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
    && Object.keys(value).sort().join(',') === 'digestAlgorithm,digestValue,objectType';
}

function collectTypedReferencePaths(value, path = '', output = []) {
  if (typedReferenceShape(value)) {
    output.push(path);
    return output;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      collectTypedReferencePaths(value[index], `${path}/${index}`, output);
    }
  } else if (value !== null && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      collectTypedReferencePaths(child, `${path}/${key}`, output);
    }
  }
  return output;
}

function recordEdges(objectType, value) {
  const selected = [];
  const add = (path, reference) => {
    if (reference !== null) selected.push(Object.freeze({ path, reference }));
  };
  if (objectType === 'archive-state') {
    add('/envelopeRef', value.envelopeRef);
    add('/payloadRef', value.payloadRef);
    add('/publicDescriptionRef', value.publicDescriptionRef);
    add('/representationManifestRef', value.representationManifestRef);
  } else if (objectType === 'custody-ceremony-result') {
    add('/actorAuthenticationKeyRef', value.actorAuthenticationKeyRef);
    add('/participantSetRef', value.participantSetRef);
    add('/predecessorCohortRef', value.predecessorCohortRef);
    add('/recoveryRouteRef', value.recoveryRouteRef);
    add('/stateRef', value.stateRef);
  } else if (objectType === 'custody-cohort') {
    add('/ceremonyResultRef', value.ceremonyResultRef);
    add('/participantSetRef', value.participantSetRef);
    add('/recoveryRouteRef', value.recoveryRouteRef);
    add('/stateRef', value.stateRef);
  } else if (objectType === 'envelope') {
    add('/manifest/payloadRef', value.manifest.payloadRef);
    value.manifest.slots.forEach((slot, index) => {
      if (slot.slotKind === 'ml-kem-recipient') {
        add(`/manifest/slots/${index}/recipientAcceptanceKeyRef`, slot.recipientAcceptanceKeyRef);
        add(`/manifest/slots/${index}/recipientKeyRef`, slot.recipientKeyRef);
      } else {
        add(`/manifest/slots/${index}/recoveryRouteRef`, slot.recoveryRouteRef);
      }
    });
  } else if (objectType === 'participant-set') {
    value.participants.forEach((participant, index) => {
      add(`/participants/${index}/authenticationKeyRef`, participant.authenticationKeyRef);
    });
  } else if (objectType === 'representation-manifest') {
    value.entries.forEach((entry, index) => add(`/entries/${index}/digest`, entry.digest));
  }
  const allowedPaths = new Set(selected.map(({ path }) => path));
  const actualPaths = collectTypedReferencePaths(value);
  if (actualPaths.some((path) => !allowedPaths.has(path))) {
    failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
  }
  const seen = new Set();
  return Object.freeze(selected.filter(({ reference }) => {
    const key = referenceKey(reference);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }));
}

function parseInventoryRecord({ bytes, digestProvider, reference, signal }) {
  let parsed;
  try {
    if (reference.objectType === 'archive-state') {
      parsed = readExploratoryV3ArchiveState({ bytes, digestProvider });
      if (parsed.value.operatingProfileId !== PERSONAL_OPERATING_PROFILE_ID
        || parsed.value.archiveApprovalPolicyRef !== null
        || parsed.value.governanceRootRef !== null) {
        failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
      }
    } else if (reference.objectType === 'custody-ceremony-result') {
      parsed = readExploratoryV3CeremonyResult({ bytes, digestProvider });
    } else if (reference.objectType === 'custody-cohort') {
      parsed = readExploratoryV3CustodyCohort({ bytes, digestProvider });
    } else if (reference.objectType === 'envelope') {
      parsed = readExploratoryV3EnvelopeFrame({ bytes, digestProvider, signal });
    } else if (reference.objectType === 'participant-set') {
      parsed = readExploratoryV3ParticipantSet({ bytes, digestProvider });
    } else if (reference.objectType === 'public-description') {
      parsed = readExploratoryV3PublicDescription({ bytes, digestProvider });
    } else if (reference.objectType === 'recovery-route') {
      parsed = readExploratoryV3RecoveryRoute({ bytes, digestProvider });
    } else if (reference.objectType === 'representation-manifest') {
      parsed = readExploratoryV3RepresentationManifest({ bytes, digestProvider, signal });
    } else {
      return null;
    }
  } catch (error) {
    mapRecordReaderError(error);
  }
  let value;
  if (reference.objectType === 'envelope') {
    const { document: envelopeDocument } = parsed;
    value = envelopeDocument.value;
  } else if (reference.objectType === 'representation-manifest') {
    value = parsed.manifest;
  } else {
    value = parsed.value;
  }
  return Object.freeze({ parsed, reference: parsed.reference, value });
}

function graphResult({ qvcl, records, signal }) {
  const inventory = new Map(records.map((record) => [referenceKey(record.expected), record]));
  const completeEdges = new Map();
  const extractionTrace = [];
  for (const record of records) {
    checkV3M2Cancellation(signal);
    const source = referenceKey(record.expected);
    const inventoryEdges = [];
    for (const edge of recordEdges(record.expected.objectType, record.value)) {
      checkV3M2Cancellation(signal);
      extractionTrace.push(Object.freeze({
        path: edge.path,
        source: record.expected,
        target: edge.reference,
      }));
      const target = referenceKey(edge.reference);
      if (FORBIDDEN_DEPENDENCY_TYPES.has(edge.reference.objectType)) {
        failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
      }
      if (inventory.has(target)) {
        inventoryEdges.push(edge.reference);
      } else if (TERMINAL_TYPES.has(edge.reference.objectType)) {
        // Exact type/location eligibility was established by the registered reader path.
      } else if (REGISTERED_RECORD_TYPES.has(edge.reference.objectType)) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      } else {
        failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
      }
    }
    completeEdges.set(source, inventoryEdges.sort(compareReferenceKeys));
  }

  const visited = new Set();
  const breadthFirstTrace = [];
  const queue = qvcl.closure.value.requiredRoots.map(({ reference }) => reference);
  for (let offset = 0; offset < queue.length; offset += 1) {
    checkV3M2Cancellation(signal);
    const current = queue[offset];
    const key = referenceKey(current);
    if (visited.has(key)) continue;
    if (!inventory.has(key)) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
    visited.add(key);
    breadthFirstTrace.push(current);
    for (const dependency of completeEdges.get(key)) {
      if (!visited.has(referenceKey(dependency))) queue.push(dependency);
    }
  }
  if (visited.size !== inventory.size) failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);

  const indegree = new Map([...inventory.keys()].map((key) => [key, 0]));
  for (const dependencies of completeEdges.values()) {
    for (const dependency of dependencies) {
      const key = referenceKey(dependency);
      indegree.set(key, indegree.get(key) + 1);
    }
  }
  const references = new Map(records.map((record) => [referenceKey(record.expected), record.expected]));
  const ready = [...indegree.entries()]
    .filter(([, count]) => count === 0)
    .map(([key]) => references.get(key))
    .sort(compareReferenceKeys);
  const topologicalTrace = [];
  while (ready.length > 0) {
    checkV3M2Cancellation(signal);
    const current = ready.shift();
    topologicalTrace.push(current);
    for (const dependency of completeEdges.get(referenceKey(current))) {
      const key = referenceKey(dependency);
      const next = indegree.get(key) - 1;
      indegree.set(key, next);
      if (next === 0) {
        ready.push(dependency);
        ready.sort(compareReferenceKeys);
      }
    }
  }
  if (topologicalTrace.length !== inventory.size) {
    failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
  }
  return Object.freeze({
    breadthFirstTrace: Object.freeze(breadthFirstTrace),
    extractionTrace: Object.freeze(extractionTrace),
    topologicalTrace: Object.freeze(topologicalTrace),
  });
}

export function verifyExploratoryV3ParsedQvcl({ qvcl, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  if (!QVCL_RETAINED_BYTES.has(qvcl)) failV3M2(V3_M2_ERROR_CODES.FORMAT_INVALID);
  const parsedRecords = [];
  const unknownRecordTypes = [];
  const rawRecordCopies = qvcl.records;
  try {
    for (const record of rawRecordCopies) {
      checkV3M2Cancellation(signal);
      const parsed = parseInventoryRecord({
        bytes: record.bytes,
        digestProvider,
        reference: record.reference,
        signal,
      });
      if (parsed === null) unknownRecordTypes.push(record.reference.objectType);
      else parsedRecords.push(Object.freeze({
        ...parsed,
        expected: record.reference,
      }));
    }
    for (const record of parsedRecords) {
      checkV3M2Cancellation(signal);
      if (!compareV3TypedReferences(record.reference, record.expected)) {
        failV3M2(V3_M2_ERROR_CODES.FIXITY_FAILED);
      }
    }
    if (unknownRecordTypes.length > 0) failV3M2(V3_M2_ERROR_CODES.CONTEXT_MISMATCH);
    const graph = graphResult({ qvcl, records: parsedRecords, signal });
    return disabledV3M2Result({
      ...graph,
      graphClosureEvaluated: true,
      inventoryIdentityEvaluated: true,
      inventoryRecordsSemanticallyValidated: true,
      qvcl,
      recordCount: parsedRecords.length,
      records: Object.freeze(parsedRecords.map((record) => Object.freeze({
        reference: record.expected,
        value: record.value,
      }))),
    });
  } finally {
    for (const record of rawRecordCopies) record.bytes.fill(0);
  }
}

export function verifyExploratoryV3Qvcl({ bytes, digestProvider, signal }) {
  checkV3M2Cancellation(signal);
  const qvcl = readExploratoryV3Qvcl({ bytes, digestProvider, signal });
  try {
    return verifyExploratoryV3ParsedQvcl({ qvcl, digestProvider, signal });
  } catch (error) {
    disposeExploratoryV3Qvcl({ qvcl });
    throw error;
  }
}
