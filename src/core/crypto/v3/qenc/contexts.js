import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { decodeV3CanonicalJson } from '../format/canonical-json.js';

const TYPE_CODES = Object.freeze({
  ASCII_ID: 0x02,
  CANONICAL_JCS: 0x06,
  OCTETS: 0x01,
  UINT64: 0x03,
});
const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const textEncoder = new TextEncoder();
const SEALED_CARRIER_SUITE_ID =
  'QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1';
const SEALED_CARRIER_CONTEXT_PROFILE_ID = 'QV-SEALED-CAPSULE-CONTEXT-v1';
const SEALED_CARRIER_OUTER_CORE_BYTES = 1_636;
const SEALED_CARRIER_HEADER_BYTES = 1_668;
const SEALED_CARRIER_RECORD_MAXIMUM_BYTES = 1_048_576;
const SEALED_CARRIER_RECORD_MAXIMUM_COUNT = 12_288;
export const V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES = 1_048_576n;
export const V3_LOCAL_ROLLBACK_SPOOL_LIMITS = Object.freeze({
  'authenticated-qvfr-from-qvct-source': Object.freeze({
    maximumCount: 8_193n,
    maximumTotalBytes: 8_590_659_620n,
  }),
  'authenticated-qvfr-from-qvcs-pass2': Object.freeze({
    maximumCount: 8_193n,
    maximumTotalBytes: 8_590_659_620n,
  }),
  'validated-qvrp-before-stage12-release': Object.freeze({
    maximumCount: 16_384n,
    maximumTotalBytes: 17_179_869_184n,
  }),
  'reconstructed-qvpl-before-payload-authentication': Object.freeze({
    maximumCount: 16_386n,
    maximumTotalBytes: 17_181_311_000n,
  }),
});
const LOCAL_ROLLBACK_SPOOL_PURPOSES = Object.freeze(
  Object.keys(V3_LOCAL_ROLLBACK_SPOOL_LIMITS),
);
const SEALED_CARRIER_PADDING_CAPACITIES = Object.freeze([
  65_536n,
  262_144n,
  1_048_576n,
  4_194_304n,
  16_777_216n,
  67_108_864n,
  268_435_456n,
  536_870_912n,
  1_073_741_824n,
  2_147_483_648n,
  4_294_967_296n,
  8_589_934_592n,
  12_884_901_888n,
]);

const sealedCarrierKeyContext = Object.freeze({
  fields: Object.freeze(['UINT64', 'ASCII_ID', 'ASCII_ID', 'OCTETS', 'CANONICAL_JCS']),
  maximumBytes: 4_096,
  purpose: 'sealed-carrier-key-context/v1',
});
const sealedCarrierRecordKeyContext = Object.freeze({
  fields: Object.freeze(['OCTETS', 'UINT64', 'UINT64', 'UINT64', 'UINT64']),
  maximumBytes: 4_096,
  purpose: 'sealed-carrier-record-key-context/v1',
});
const sealedCarrierRecordAad = Object.freeze({
  fields: Object.freeze(['OCTETS', 'UINT64', 'UINT64', 'UINT64', 'UINT64']),
  maximumBytes: 4_096,
  purpose: 'sealed-carrier-record-aad/v1',
});
const localRollbackSpoolRecordAad = Object.freeze({
  fields: Object.freeze(['ASCII_ID', 'OCTETS', 'UINT64', 'UINT64', 'UINT64', 'UINT64']),
  maximumBytes: 276,
  purpose: 'local-spool-record-aad/v1',
});

export const V3_QENC_CONTEXTS = Object.freeze({
  localRollbackSpoolRecordAad,
  payloadChunkAad: Object.freeze({
    fields: Object.freeze(['CANONICAL_JCS', 'UINT64', 'UINT64', 'UINT64', 'UINT64']),
    maximumBytes: 4_096,
    purpose: 'payload-chunk-aad/v1',
  }),
  payloadKey: Object.freeze({
    fields: Object.freeze(['ASCII_ID', 'ASCII_ID', 'OCTETS', 'OCTETS', 'CANONICAL_JCS']),
    maximumBytes: 1_048_576,
    purpose: 'payload-key-context/v1',
  }),
  sealedCarrierKeyContext,
  sealedCarrierRecordAad,
  sealedCarrierRecordKeyContext,
  slotKekMlKem: Object.freeze({
    fields: Object.freeze([
      'UINT64', 'ASCII_ID', 'ASCII_ID', 'ASCII_ID', 'OCTETS', 'OCTETS', 'OCTETS',
      'OCTETS', 'OCTETS', 'OCTETS', 'ASCII_ID',
    ]),
    maximumBytes: 4_096,
    purpose: 'slot-kek-context/v1',
  }),
  slotKekThreshold: Object.freeze({
    fields: Object.freeze([
      'UINT64', 'ASCII_ID', 'ASCII_ID', 'ASCII_ID', 'OCTETS', 'OCTETS', 'OCTETS',
      'OCTETS', 'ASCII_ID',
    ]),
    maximumBytes: 4_096,
    purpose: 'slot-kek-context/v1',
  }),
  slotSetTag: Object.freeze({
    fields: Object.freeze(['UINT64', 'ASCII_ID', 'ASCII_ID', 'OCTETS', 'OCTETS', 'CANONICAL_JCS']),
    maximumBytes: 1_048_576,
    purpose: 'slot-set-tag/v1',
  }),
  slotSetTagKey: Object.freeze({
    fields: Object.freeze(['UINT64', 'ASCII_ID', 'ASCII_ID', 'OCTETS', 'OCTETS']),
    maximumBytes: 4_096,
    purpose: 'slot-set-tag-key-context/v1',
  }),
});

export const V3_SEALED_CARRIER_CONTEXTS = Object.freeze({
  sealedCarrierKeyContext,
  sealedCarrierRecordAad,
  sealedCarrierRecordKeyContext,
});

function fail() {
  throw new TypeError('V3 QENC context is invalid');
}

function integerValue(value) {
  if (typeof value === 'bigint') {
    if (value < 0n || value > 0xffff_ffff_ffff_ffffn) fail();
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) fail();
  return BigInt(value);
}

function typedReferenceValue(value) {
  if (value instanceof Uint8Array) {
    try {
      return decodeV3CanonicalJson(value, { maximumBytes: 4_096 }).value;
    } catch {
      fail();
    }
  }
  return value;
}

function snapshotBytes(value) {
  if (!(value instanceof Uint8Array)
    || (typeof SharedArrayBuffer !== 'undefined' && value.buffer instanceof SharedArrayBuffer)) fail();
  return Uint8Array.from(value);
}

function snapshotPublicKeyReference(value) {
  try {
    const bytes = value instanceof Uint8Array
      ? snapshotBytes(value)
      : canonicalizeJsonToBytes(value);
    return decodeV3CanonicalJson(bytes, { maximumBytes: 4_096 }).canonicalBytes;
  } catch {
    fail();
  }
}

function assertPublicKeyReference(value) {
  const reference = typedReferenceValue(value);
  if (!reference || typeof reference !== 'object' || Array.isArray(reference)) fail();
  const keys = Object.keys(reference).sort();
  if (keys.length !== 3
    || keys[0] !== 'digestAlgorithm'
    || keys[1] !== 'digestValue'
    || keys[2] !== 'objectType'
    || reference.digestAlgorithm !== 'QV-DIGEST-SHA3-512-v1'
    || !SHA3_512_HEX.test(reference.digestValue)
    || reference.objectType !== 'public-key') fail();
}

function readSealedOuterGeometry(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < SEALED_CARRIER_OUTER_CORE_BYTES) fail();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes[0] !== 0x51 || bytes[1] !== 0x56 || bytes[2] !== 0x43 || bytes[3] !== 0x53
    || view.getUint16(4, false) !== 3
    || view.getUint16(6, false) !== 0
    || view.getUint16(8, false) !== 1
    || view.getUint32(16, false) !== SEALED_CARRIER_RECORD_MAXIMUM_BYTES) fail();
  const paddedSizeClassId = view.getUint16(10, false);
  const recordCount = view.getUint32(12, false);
  const paddedBytes = view.getBigUint64(20, false);
  const recordAreaBytes = view.getBigUint64(28, false);
  const classCapacity = SEALED_CARRIER_PADDING_CAPACITIES[paddedSizeClassId - 1];
  if (classCapacity === undefined
    || paddedBytes !== classCapacity
    || recordCount < 1
    || recordCount > SEALED_CARRIER_RECORD_MAXIMUM_COUNT
    || paddedBytes < 1n) fail();
  const recordMaximum = BigInt(SEALED_CARRIER_RECORD_MAXIMUM_BYTES);
  const expectedCount = Number((paddedBytes + recordMaximum - 1n) / recordMaximum);
  if (recordCount !== expectedCount
    || recordAreaBytes !== paddedBytes + (24n * BigInt(recordCount))) fail();
  return { paddedBytes, recordCount };
}

function assertSealedKeyContextValues(values) {
  if (integerValue(values[0]) !== 3n
    || values[1] !== SEALED_CARRIER_SUITE_ID
    || values[2] !== SEALED_CARRIER_CONTEXT_PROFILE_ID
    || !(values[3] instanceof Uint8Array)
    || values[3].byteLength !== SEALED_CARRIER_OUTER_CORE_BYTES) fail();
  readSealedOuterGeometry(values[3]);
  assertPublicKeyReference(values[4]);
}

function assertSealedRecordContextValues(values) {
  const header = values[0];
  if (!(header instanceof Uint8Array) || header.byteLength !== SEALED_CARRIER_HEADER_BYTES) fail();
  const { paddedBytes, recordCount: headerRecordCount } = readSealedOuterGeometry(header);
  const recordIndex = integerValue(values[1]);
  const plaintextBytes = integerValue(values[2]);
  const ciphertextBytes = integerValue(values[3]);
  const recordCount = integerValue(values[4]);
  if (recordCount !== BigInt(headerRecordCount)
    || recordIndex >= recordCount
    || recordIndex >= BigInt(SEALED_CARRIER_RECORD_MAXIMUM_COUNT)
    || plaintextBytes < 1n
    || plaintextBytes > BigInt(SEALED_CARRIER_RECORD_MAXIMUM_BYTES)
    || ciphertextBytes !== plaintextBytes) fail();
  const expectedBytes = recordIndex + 1n < recordCount
    ? BigInt(SEALED_CARRIER_RECORD_MAXIMUM_BYTES)
    : paddedBytes - (recordIndex * BigInt(SEALED_CARRIER_RECORD_MAXIMUM_BYTES));
  if (plaintextBytes !== expectedBytes) fail();
}

function assertLocalRollbackSpoolRecordAadValues(values) {
  const spoolPurpose = values[0];
  const sourceBindingSha3_512 = values[1];
  const recordIndex = integerValue(values[2]);
  const recordCount = integerValue(values[3]);
  const currentLength = integerValue(values[4]);
  const totalLength = integerValue(values[5]);
  const purposeLimits = typeof spoolPurpose === 'string'
    && Object.hasOwn(V3_LOCAL_ROLLBACK_SPOOL_LIMITS, spoolPurpose)
    ? V3_LOCAL_ROLLBACK_SPOOL_LIMITS[spoolPurpose]
    : undefined;
  if (!purposeLimits
    || !(sourceBindingSha3_512 instanceof Uint8Array)
    || sourceBindingSha3_512.byteLength !== 64
    || recordCount < 1n
    || recordCount > purposeLimits.maximumCount
    || recordIndex >= recordCount
    || totalLength < 1n
    || totalLength > purposeLimits.maximumTotalBytes
    || currentLength < 1n
    || currentLength > V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES) fail();
  const expectedCount = (
    totalLength + V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES - 1n
  ) / V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES;
  const expectedLength = recordIndex + 1n < recordCount
    ? V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES
    : totalLength - (recordIndex * V3_LOCAL_ROLLBACK_SPOOL_RECORD_MAXIMUM_BYTES);
  if (recordCount !== expectedCount || currentLength !== expectedLength) fail();
}

function snapshotSealedContextValues(contextId, values) {
  const snapshot = Array.from(values);
  if (contextId === 'sealedCarrierKeyContext') {
    snapshot[3] = snapshotBytes(snapshot[3]);
    snapshot[4] = snapshotPublicKeyReference(snapshot[4]);
  } else {
    snapshot[0] = snapshotBytes(snapshot[0]);
  }
  return snapshot;
}

function concatenate(parts, maximumBytes) {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  if (!Number.isSafeInteger(total) || total > maximumBytes) fail();
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

function lengthPrefixedAscii(value) {
  if (typeof value !== 'string' || !ASCII_ID.test(value)) fail();
  const bytes = textEncoder.encode(value);
  const prefix = new Uint8Array(2);
  new DataView(prefix.buffer).setUint16(0, bytes.byteLength, false);
  return [prefix, bytes];
}

function encodeValue(type, value, maximumBytes) {
  if (type === 'ASCII_ID') {
    if (typeof value !== 'string' || !ASCII_ID.test(value)) fail();
    return textEncoder.encode(value);
  }
  if (type === 'OCTETS') {
    if (!(value instanceof Uint8Array)) fail();
    return Uint8Array.from(value);
  }
  if (type === 'UINT64') {
    if (typeof value !== 'bigint'
      && (!Number.isSafeInteger(value) || value < 0)) fail();
    const normalized = BigInt(value);
    if (normalized < 0n || normalized > 0xffff_ffff_ffff_ffffn) fail();
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setBigUint64(0, normalized, false);
    return bytes;
  }
  if (type === 'CANONICAL_JCS') {
    if (value instanceof Uint8Array) {
      if (value.byteLength > maximumBytes) fail();
      try {
        return decodeV3CanonicalJson(value, { maximumBytes }).canonicalBytes;
      } catch {
        fail();
      }
    }
    return canonicalizeJsonToBytes(value);
  }
  fail();
}

export function encodeExploratoryV3QencContext(definition, values) {
  if (!Object.values(V3_QENC_CONTEXTS).includes(definition)
    || !Array.isArray(values)
    || values.length !== definition.fields.length) fail();
  const parts = [Uint8Array.of(0x51, 0x56, 0x48, 0x46, 0x00, 0x01)]; // QVHF v1
  parts.push(...lengthPrefixedAscii('qv-v3'));
  parts.push(...lengthPrefixedAscii('qv-hash-frame-v1'));
  parts.push(...lengthPrefixedAscii(definition.purpose));
  const count = new Uint8Array(2);
  new DataView(count.buffer).setUint16(0, values.length, false);
  parts.push(count);
  for (let index = 0; index < values.length; index += 1) {
    const type = definition.fields[index];
    const value = encodeValue(type, values[index], definition.maximumBytes);
    const header = new Uint8Array(12);
    const view = new DataView(header.buffer);
    view.setUint16(0, index + 1, false);
    header[2] = TYPE_CODES[type];
    view.setBigUint64(4, BigInt(value.byteLength), false);
    parts.push(header, value);
  }
  return concatenate(parts, definition.maximumBytes);
}

export function encodeExploratoryV3SealedCarrierContext(contextId, values) {
  const definition = V3_SEALED_CARRIER_CONTEXTS[contextId];
  if (!definition || !Array.isArray(values) || values.length !== definition.fields.length) fail();
  const snapshot = snapshotSealedContextValues(contextId, values);
  if (contextId === 'sealedCarrierKeyContext') assertSealedKeyContextValues(snapshot);
  else assertSealedRecordContextValues(snapshot);
  return encodeExploratoryV3QencContext(definition, snapshot);
}

export function encodeExploratoryV3LocalRollbackSpoolRecordAad(values) {
  if (!Array.isArray(values) || values.length !== localRollbackSpoolRecordAad.fields.length) fail();
  const snapshot = Array.from(values);
  snapshot[1] = snapshotBytes(snapshot[1]);
  assertLocalRollbackSpoolRecordAadValues(snapshot);
  return encodeExploratoryV3QencContext(localRollbackSpoolRecordAad, snapshot);
}
