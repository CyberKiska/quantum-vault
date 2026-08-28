import { canonicalizeJsonToBytes } from '../../manifest/jcs.js';
import { decodeV3CanonicalJson } from '../format/canonical-json.js';

const TYPE_CODES = Object.freeze({
  ASCII_ID: 0x02,
  CANONICAL_JCS: 0x06,
  OCTETS: 0x01,
  UINT64: 0x03,
});
const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const textEncoder = new TextEncoder();

export const V3_QENC_CONTEXTS = Object.freeze({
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

function fail() {
  throw new TypeError('V3 QENC context is invalid');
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
