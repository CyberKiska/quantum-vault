import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createSchemaRegistry } from './json-schema-lite.mjs';
import { encodeV3PreimageKatFrame } from './v3-preimage-kat.mjs';
import { parseJsonBytesStrict } from './strict-json.mjs';

const COMPOSITION_SHA3_512 = '8caa94ea7d4bf88d86f6c07a4a7e0c0038e98ad4998fd18fb6e580e70e9fdf3b32e3b6f44a1c1e05593d63cdab8c2889e41331bea44e71bded50a6f3959fca97';
const PAYLOAD_SCHEMA_SHA3_512 = '68859f48c612a3c17b2a80e848a7415c0c57ed563c7185dc55332961ea475caaba34ce16fd03dd2f2f523cdb0c00104e8c44dadce818f6aa242d614c940f71a7';
const ENVELOPE_SCHEMA_SHA3_512 = '83bfaeb95f16d69f48caeff313682526f5eea920ba4c310555ac3e4fa6c79258fcf46cfba1f91ba8ab6ac53998e86847e9b5d0425487eadc62ace510d98b27a8';
const PAYLOAD_MAGIC = Buffer.from('QVPL', 'ascii');
const ENVELOPE_MAGIC = Buffer.from('QVEN', 'ascii');
const PAYLOAD_PREFIX_BYTES = 24;
const ENVELOPE_PREFIX_BYTES = 12;
const RECORD_PREFIX_BYTES = 8;
const GCM_TAG_BYTES = 16;
const MAX_CONTROL_BYTES = 1024 * 1024;
const MAX_RECORD_BYTES = 1024 * 1024;
const MAX_PAYLOAD_BYTES = 16 * 1024 * 1024 * 1024;
const MAX_RECORDS = 16384;
const MAX_AAD_BYTES = 4096;
const HEX_32 = /^[0-9a-f]{64}$/;

function fail(message) {
  throw new Error(message);
}

function assert(condition, message) {
  if (!condition) fail(message);
}

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function snapshotBytes(value, label) {
  assert(value instanceof Uint8Array, `${label} must be bytes`);
  assert(typeof SharedArrayBuffer === 'undefined' || !(value.buffer instanceof SharedArrayBuffer), `${label} must not use SharedArrayBuffer`);
  return Buffer.from(value);
}

function digestCanonical(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function referenceKey(reference) {
  return `${reference.objectType}\0${reference.digestAlgorithm}\0${reference.digestValue}`;
}

function uint64Field(value, label) {
  assert(Number.isSafeInteger(value) && value >= 0, `${label} must be a nonnegative safe integer`);
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes.toString('hex');
}

function expectedRecordCount(plaintextLength) {
  return plaintextLength === 0 ? 1 : Math.ceil(plaintextLength / MAX_RECORD_BYTES);
}

function createCompositionSchemaRegistry({ commonSchema, envelopeSchema, payloadSchema }) {
  return createSchemaRegistry([
    { uri: commonSchema.$id, schema: commonSchema },
    { uri: envelopeSchema.$id, schema: envelopeSchema },
    { uri: payloadSchema.$id, schema: payloadSchema },
  ]);
}

export function verifyV3PayloadHeader(header, schemaRegistry, payloadSchema) {
  schemaRegistry.validate(payloadSchema.$id, header);
  assert(header.chunkCount === expectedRecordCount(header.plaintextLength), 'payload header chunkCount does not match plaintextLength');
  assert(header.representationRootRef.objectType === 'representation-manifest', 'payload representationRootRef must identify a representation-manifest');
  return canonicalizeJsonToBytes(header);
}

export function verifyV3EnvelopeDocument(envelope, schemaRegistry, envelopeSchema) {
  schemaRegistry.validate(envelopeSchema.$id, envelope);
  const seenIds = new Set();
  const seenRecipients = new Set();
  const seenRoutes = new Set();
  let previous;
  for (const slot of envelope.manifest.slots) {
    const decodedId = Buffer.from(slot.slotId, 'hex');
    assert(previous === undefined || Buffer.compare(previous, decodedId) < 0, 'envelope slots must be strictly sorted by decoded slotId octets');
    assert(!seenIds.has(slot.slotId), 'envelope contains a duplicate slotId');
    seenIds.add(slot.slotId);
    previous = decodedId;
    if (slot.slotKind === 'ml-kem-recipient') {
      const recipient = referenceKey(slot.recipientKeyRef);
      assert(!seenRecipients.has(recipient), 'envelope contains a duplicate semantic recipient');
      seenRecipients.add(recipient);
      assert(referenceKey(slot.recipientKeyRef) !== referenceKey(slot.recipientAcceptanceKeyRef), 'recipient KEM and acceptance key references must be distinct');
    } else {
      const route = referenceKey(slot.recoveryRouteRef);
      assert(!seenRoutes.has(route), 'envelope contains a duplicate semantic recovery route');
      seenRoutes.add(route);
    }
  }
  return canonicalizeJsonToBytes(envelope);
}

export function encodeV3CandidatePayloadFrame({ header, records, schemaRegistry, payloadSchema }) {
  assert(Array.isArray(records), 'payload records must be an array');
  const headerBytes = verifyV3PayloadHeader(header, schemaRegistry, payloadSchema);
  assert(headerBytes.byteLength <= MAX_CONTROL_BYTES, 'payload header exceeds the control-object ceiling');
  assert(records.length === header.chunkCount && records.length <= MAX_RECORDS, 'payload record count mismatch');
  const prefix = Buffer.alloc(PAYLOAD_PREFIX_BYTES);
  PAYLOAD_MAGIC.copy(prefix, 0);
  prefix.writeUInt16BE(1, 4);
  prefix.writeUInt16BE(0, 6);
  prefix.writeUInt32BE(headerBytes.byteLength, 8);
  prefix.writeUInt32BE(records.length, 12);
  prefix.writeBigUInt64BE(BigInt(header.plaintextLength), 16);
  const chunks = [prefix, Buffer.from(headerBytes)];
  let aggregate = 0;
  for (let index = 0; index < records.length; index += 1) {
    const ciphertext = snapshotBytes(records[index]?.ciphertext, `payload record ${index} ciphertext`);
    const tag = snapshotBytes(records[index]?.tag, `payload record ${index} tag`);
    const expectedLength = index + 1 < records.length
      ? MAX_RECORD_BYTES
      : header.plaintextLength - (MAX_RECORD_BYTES * (records.length - 1));
    assert(ciphertext.byteLength === expectedLength && ciphertext.byteLength <= MAX_RECORD_BYTES, `payload record ${index} ciphertext length mismatch`);
    assert(tag.byteLength === GCM_TAG_BYTES, `payload record ${index} tag must be 16 bytes`);
    const recordPrefix = Buffer.alloc(RECORD_PREFIX_BYTES);
    recordPrefix.writeUInt32BE(index, 0);
    recordPrefix.writeUInt32BE(ciphertext.byteLength, 4);
    chunks.push(recordPrefix, ciphertext, tag);
    aggregate += ciphertext.byteLength;
  }
  assert(aggregate === header.plaintextLength && aggregate <= MAX_PAYLOAD_BYTES, 'payload aggregate length mismatch');
  return Buffer.concat(chunks);
}

export function parseV3CandidatePayloadFrame({ bytes, schemaRegistry, payloadSchema }) {
  const input = snapshotBytes(bytes, 'payload frame');
  assert(input.byteLength >= PAYLOAD_PREFIX_BYTES, 'payload frame is truncated');
  assert(input.subarray(0, 4).equals(PAYLOAD_MAGIC), 'payload frame magic mismatch');
  assert(input.readUInt16BE(4) === 1 && input.readUInt16BE(6) === 0, 'payload frame version/reserved mismatch');
  const headerLength = input.readUInt32BE(8);
  const recordCount = input.readUInt32BE(12);
  const plaintextLengthBig = input.readBigUInt64BE(16);
  assert(headerLength <= MAX_CONTROL_BYTES && recordCount >= 1 && recordCount <= MAX_RECORDS && plaintextLengthBig <= BigInt(MAX_PAYLOAD_BYTES), 'payload frame exceeds a resource limit');
  assert(plaintextLengthBig <= BigInt(Number.MAX_SAFE_INTEGER), 'payload length cannot be narrowed safely');
  const plaintextLength = Number(plaintextLengthBig);
  assert(PAYLOAD_PREFIX_BYTES + headerLength <= input.byteLength, 'payload header is truncated');
  const headerBytes = input.subarray(PAYLOAD_PREFIX_BYTES, PAYLOAD_PREFIX_BYTES + headerLength);
  const header = parseJsonBytesStrict(headerBytes, { source: 'payload header', maxBytes: MAX_CONTROL_BYTES, maxDepth: 24 });
  const canonicalHeader = verifyV3PayloadHeader(header, schemaRegistry, payloadSchema);
  assert(Buffer.from(canonicalHeader).equals(headerBytes), 'payload header must be exact RFC 8785 bytes');
  assert(header.plaintextLength === plaintextLength && header.chunkCount === recordCount, 'payload prefix/header length or count mismatch');
  const records = [];
  let offset = PAYLOAD_PREFIX_BYTES + headerLength;
  let aggregate = 0;
  for (let index = 0; index < recordCount; index += 1) {
    assert(offset + RECORD_PREFIX_BYTES <= input.byteLength, `payload record ${index} prefix is truncated`);
    const encodedIndex = input.readUInt32BE(offset);
    const ciphertextLength = input.readUInt32BE(offset + 4);
    offset += RECORD_PREFIX_BYTES;
    assert(encodedIndex === index && ciphertextLength <= MAX_RECORD_BYTES, `payload record ${index} index or length is invalid`);
    const bodyEnd = offset + ciphertextLength + GCM_TAG_BYTES;
    assert(bodyEnd <= input.byteLength, `payload record ${index} body is truncated`);
    const expectedLength = index + 1 < recordCount
      ? MAX_RECORD_BYTES
      : plaintextLength - (MAX_RECORD_BYTES * (recordCount - 1));
    assert(ciphertextLength === expectedLength, `payload record ${index} is not the exact profile length`);
    records.push({
      ciphertext: Buffer.from(input.subarray(offset, offset + ciphertextLength)),
      index,
      tag: Buffer.from(input.subarray(offset + ciphertextLength, bodyEnd)),
    });
    aggregate += ciphertextLength;
    offset = bodyEnd;
  }
  assert(offset === input.byteLength, 'payload frame contains trailing bytes');
  assert(aggregate === plaintextLength, 'payload record aggregate differs from declared plaintext length');
  return { header, records };
}

export function encodeV3CandidateEnvelopeFrame({ envelope, schemaRegistry, envelopeSchema }) {
  const envelopeBytes = verifyV3EnvelopeDocument(envelope, schemaRegistry, envelopeSchema);
  assert(envelopeBytes.byteLength <= MAX_CONTROL_BYTES, 'envelope exceeds the control-object ceiling');
  const prefix = Buffer.alloc(ENVELOPE_PREFIX_BYTES);
  ENVELOPE_MAGIC.copy(prefix, 0);
  prefix.writeUInt16BE(1, 4);
  prefix.writeUInt16BE(0, 6);
  prefix.writeUInt32BE(envelopeBytes.byteLength, 8);
  return Buffer.concat([prefix, envelopeBytes]);
}

export function parseV3CandidateEnvelopeFrame({ bytes, schemaRegistry, envelopeSchema }) {
  const input = snapshotBytes(bytes, 'envelope frame');
  assert(input.byteLength >= ENVELOPE_PREFIX_BYTES, 'envelope frame is truncated');
  assert(input.subarray(0, 4).equals(ENVELOPE_MAGIC), 'envelope frame magic mismatch');
  assert(input.readUInt16BE(4) === 1 && input.readUInt16BE(6) === 0, 'envelope frame version/reserved mismatch');
  const envelopeLength = input.readUInt32BE(8);
  assert(envelopeLength <= MAX_CONTROL_BYTES && input.byteLength === ENVELOPE_PREFIX_BYTES + envelopeLength, 'envelope length mismatch or trailing bytes');
  const envelopeBytes = input.subarray(ENVELOPE_PREFIX_BYTES);
  const envelope = parseJsonBytesStrict(envelopeBytes, { source: 'envelope', maxBytes: MAX_CONTROL_BYTES, maxDepth: 24 });
  const canonicalEnvelope = verifyV3EnvelopeDocument(envelope, schemaRegistry, envelopeSchema);
  assert(Buffer.from(canonicalEnvelope).equals(envelopeBytes), 'envelope must be exact RFC 8785 bytes');
  return envelope;
}

export function encodeV3PayloadRecordAad({ header, recordIndex, plaintextLength, ciphertextLength, recordCount }) {
  const canonicalHeader = canonicalizeJsonToBytes(header);
  const frame = encodeV3PreimageKatFrame({
    purpose: 'payload-chunk-aad/v1',
    fields: [
      { encodedValueHex: Buffer.from(canonicalHeader).toString('hex'), id: 1, type: 'CANONICAL_JCS' },
      { encodedValueHex: uint64Field(recordIndex, 'recordIndex'), id: 2, type: 'UINT64' },
      { encodedValueHex: uint64Field(plaintextLength, 'plaintextLength'), id: 3, type: 'UINT64' },
      { encodedValueHex: uint64Field(ciphertextLength, 'ciphertextLength'), id: 4, type: 'UINT64' },
      { encodedValueHex: uint64Field(recordCount, 'recordCount'), id: 5, type: 'UINT64' },
    ],
  });
  assert(frame.byteLength <= MAX_AAD_BYTES, 'payload record AAD exceeds the profile ceiling');
  return frame;
}

export function deriveV3CandidateFramedReference({ frameBytes, objectType, profileId, purpose }) {
  const frame = encodeV3PreimageKatFrame({
    purpose,
    fields: [
      { encodedValueHex: Buffer.from(profileId, 'ascii').toString('hex'), id: 1, type: 'ASCII_ID' },
      { encodedValueHex: snapshotBytes(frameBytes, `${objectType} frame`).toString('hex'), id: 2, type: 'OCTETS' },
    ],
  });
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: createHash('sha3-512').update(frame).digest('hex'),
    objectType,
  };
}

export function verifyV3CryptoSuiteCompositionContract({ composition, commonSchema, envelopeSchema, limits, payloadSchema }) {
  assert(composition.format === 'quantum-vault-v3-crypto-suite-composition/v1' && composition.status === 'proposed-disabled' && composition.ownerAdr === '009', 'composition identity/status mismatch');
  assert(composition.resourceProfile === limits.format && limits.status === 'proposed-disabled', 'composition resource-profile binding mismatch');
  assert(composition.payloadFrame.prefixBytes === PAYLOAD_PREFIX_BYTES
    && composition.payloadFrame.record.prefixBytes === RECORD_PREFIX_BYTES
    && composition.envelopeFrame.prefixBytes === ENVELOPE_PREFIX_BYTES,
  'composition framing geometry mismatch');
  assert(composition.keyWrap.algorithm === 'AES-256-KW'
    && composition.keyWrap.kekBytes === 32
    && composition.keyWrap.dekBytes === 32
    && composition.keyWrap.wrappedDekBytes === 40
    && composition.keyWrap.defaultInitialValueHex === 'a6a6a6a6a6a6a6a6'
    && composition.keyWrap.aesKwpAllowed === false,
  'composition AES-KW profile mismatch');
  assert(composition.payloadCrypto.gcmTagBits === 128
    && composition.slotSetAuthentication.tagBytes === 32
    && composition.slots.mlKemCiphertextBytes === 1568,
  'composition cryptographic geometry mismatch');
  assert(sameJson(composition.opening.normalizedErrors, [...composition.opening.normalizedErrors].sort(compareText)), 'composition error classes must be sorted');
  assert(composition.rewrap.approvalInheritance === 'forbidden'
    && composition.rewrap.continuity === 'new-predecessor-to-successor-continuity-object-required-for-state-changing-operation',
  'composition rewrap continuity/approval semantics mismatch');
  assert(composition.claimLimits.length === 8 && composition.claimLimits.every((entry) => typeof entry === 'string' && entry.length > 0), 'composition claim limits mismatch');
  assert(digestCanonical(composition) === COMPOSITION_SHA3_512, 'composition differs from the authoritative proposed-disabled ADR 009 contract');
  assert(digestCanonical(payloadSchema) === PAYLOAD_SCHEMA_SHA3_512, 'payload-header schema semantic digest mismatch');
  assert(digestCanonical(envelopeSchema) === ENVELOPE_SCHEMA_SHA3_512, 'envelope schema semantic digest mismatch');
  const schemaRegistry = createCompositionSchemaRegistry({ commonSchema, envelopeSchema, payloadSchema });
  return { composition, envelopeSchema, payloadSchema, schemaRegistry };
}

export const V3_COMPOSITION_CONSTANTS = Object.freeze({
  envelopePrefixBytes: ENVELOPE_PREFIX_BYTES,
  gcmTagBytes: GCM_TAG_BYTES,
  maxControlBytes: MAX_CONTROL_BYTES,
  maxPayloadBytes: MAX_PAYLOAD_BYTES,
  maxRecordBytes: MAX_RECORD_BYTES,
  maxRecords: MAX_RECORDS,
  payloadPrefixBytes: PAYLOAD_PREFIX_BYTES,
  recordPrefixBytes: RECORD_PREFIX_BYTES,
});
