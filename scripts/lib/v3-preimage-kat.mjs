import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { parseJsonBytesStrict } from './strict-json.mjs';

const TYPE_CODES = new Map([
  ['OCTETS', 0x01],
  ['ASCII_ID', 0x02],
  ['UINT64', 0x03],
  ['BOOLEAN', 0x04],
  ['NULL', 0x05],
  ['CANONICAL_JCS', 0x06],
  ['NESTED_FRAME', 0x07],
]);
const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const HEX_OCTETS = /^(?:[0-9a-f]{2})*$/;
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const MAX_FRAME_BYTES = 1024 * 1024;

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function assertExactKeys(value, keys, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(sameJson(Object.keys(value).sort(compareText), [...keys].sort(compareText)), `${label} has an invalid member set`);
}

function lp16(value, label) {
  const bytes = Buffer.from(value, 'ascii');
  assert(bytes.byteLength <= 0xffff, `${label} exceeds u16 length`);
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.byteLength);
  return [length, bytes];
}

function validateEncodedValue(field, bytes) {
  if (field.type === 'ASCII_ID') {
    const text = bytes.toString('ascii');
    assert(Buffer.from(text, 'ascii').equals(bytes) && ASCII_ID.test(text), `preimage KAT field ${field.id} has invalid ASCII_ID bytes`);
  } else if (field.type === 'UINT64') {
    assert(bytes.byteLength === 8, `preimage KAT field ${field.id} UINT64 must be eight bytes`);
  } else if (field.type === 'BOOLEAN') {
    assert(bytes.byteLength === 1 && (bytes[0] === 0 || bytes[0] === 1), `preimage KAT field ${field.id} BOOLEAN is invalid`);
  } else if (field.type === 'NULL') {
    assert(bytes.byteLength === 0, `preimage KAT field ${field.id} NULL must be empty`);
  } else if (field.type === 'CANONICAL_JCS') {
    const value = parseJsonBytesStrict(bytes, { source: `preimage KAT field ${field.id}`, maxBytes: MAX_FRAME_BYTES, maxDepth: 64 });
    assert(Buffer.from(canonicalizeJsonToBytes(value)).equals(bytes), `preimage KAT field ${field.id} is not exact RFC 8785 bytes`);
  } else if (field.type === 'NESTED_FRAME') {
    assert(bytes.byteLength >= 6 && bytes.subarray(0, 4).equals(Buffer.from('QVHF', 'ascii')), `preimage KAT field ${field.id} is not a nested QV hash frame`);
  }
}

export function encodeV3PreimageKatFrame({ purpose, fields }) {
  assert(typeof purpose === 'string' && ASCII_ID.test(purpose), 'preimage KAT purpose is invalid');
  assert(Array.isArray(fields) && fields.length > 0 && fields.length <= 64, 'preimage KAT field count is invalid');
  const chunks = [Buffer.from('QVHF', 'ascii'), Buffer.from([0x00, 0x01])];
  chunks.push(...lp16('qv-v3', 'format generation'));
  chunks.push(...lp16('qv-hash-frame-v1', 'preimage profile'));
  chunks.push(...lp16(purpose, 'purpose'));
  const count = Buffer.alloc(2);
  count.writeUInt16BE(fields.length);
  chunks.push(count);
  let previousId = 0;
  for (const field of fields) {
    assertExactKeys(field, ['encodedValueHex', 'id', 'type'], `preimage KAT field ${field?.id ?? '<unknown>'}`);
    assert(Number.isSafeInteger(field.id) && field.id > previousId && field.id <= 0xffff, 'preimage KAT field IDs must be increasing u16 values');
    assert(TYPE_CODES.has(field.type), `preimage KAT field ${field.id} type is unknown`);
    assert(typeof field.encodedValueHex === 'string' && HEX_OCTETS.test(field.encodedValueHex), `preimage KAT field ${field.id} value is not lowercase hexadecimal octets`);
    const value = Buffer.from(field.encodedValueHex, 'hex');
    validateEncodedValue(field, value);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(field.id, 0);
    header[2] = TYPE_CODES.get(field.type);
    header[3] = 0;
    header.writeBigUInt64BE(BigInt(value.byteLength), 4);
    chunks.push(header, value);
    previousId = field.id;
  }
  const frame = Buffer.concat(chunks);
  assert(frame.byteLength <= MAX_FRAME_BYTES, `preimage KAT frame exceeds ${MAX_FRAME_BYTES} bytes`);
  return frame;
}

export function verifyV3PreimageKat({ entry, vectorBytes }) {
  const vector = parseJsonBytesStrict(vectorBytes, {
    source: entry.conformanceVector.bundlePath,
    maxBytes: MAX_FRAME_BYTES,
    maxDepth: 64,
  });
  assertExactKeys(vector, [
    'expectedDigestAlgorithm', 'expectedDigestValue', 'expectedFrameHex', 'fields',
    'format', 'preimageId', 'preimageProfile', 'purpose',
  ], `preimage KAT ${entry.id}`);
  assert(vector.format === 'quantum-vault-v3-preimage-kat/v1', `preimage KAT ${entry.id} format mismatch`);
  assert(vector.preimageId === entry.id && vector.purpose === entry.purpose, `preimage KAT ${entry.id} identity mismatch`);
  assert(vector.preimageProfile === 'qv-hash-frame-v1', `preimage KAT ${entry.id} profile mismatch`);
  assert(vector.expectedDigestAlgorithm === 'SHA3-512', `preimage KAT ${entry.id} digest algorithm mismatch`);
  assert(SHA3_512_HEX.test(vector.expectedDigestValue), `preimage KAT ${entry.id} expected digest is invalid`);
  assert(Array.isArray(vector.fields) && vector.fields.length === entry.fields.length, `preimage KAT ${entry.id} field count differs from registry`);
  for (let index = 0; index < vector.fields.length; index += 1) {
    assert(vector.fields[index]?.id === entry.fields[index]?.id && vector.fields[index]?.type === entry.fields[index]?.type, `preimage KAT ${entry.id} field ${index + 1} differs from registry`);
  }
  const frame = encodeV3PreimageKatFrame(vector);
  assert(typeof vector.expectedFrameHex === 'string' && HEX_OCTETS.test(vector.expectedFrameHex), `preimage KAT ${entry.id} frame encoding is invalid`);
  assert(frame.toString('hex') === vector.expectedFrameHex, `preimage KAT ${entry.id} expected frame mismatch`);
  const digest = createHash('sha3-512').update(frame).digest('hex');
  assert(digest === vector.expectedDigestValue, `preimage KAT ${entry.id} SHA3-512 result mismatch`);
  assert(digest === entry.conformanceVector.expectedDigestValue, `preimage KAT ${entry.id} registry digest mismatch`);
  return { digestValue: digest, frameBytes: frame.byteLength };
}
