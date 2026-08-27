import { V3BoundedReader } from './bounded-reader.js';
import {
  V3_DECODER_ERROR_CODES,
  createV3DecoderError,
} from './errors.js';
import { V3_DECODER_LIMITS } from './limits.js';

const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();
const SIMPLE_ESCAPES = Object.freeze({
  0x22: '"',
  0x2f: '/',
  0x5c: '\\',
  0x62: '\b',
  0x66: '\f',
  0x6e: '\n',
  0x72: '\r',
  0x74: '\t',
});

function fail(code) {
  throw createV3DecoderError(code);
}

function isHighSurrogate(codeUnit) {
  return codeUnit >= 0xd800 && codeUnit <= 0xdbff;
}

function isLowSurrogate(codeUnit) {
  return codeUnit >= 0xdc00 && codeUnit <= 0xdfff;
}

function utf8Width(codePoint) {
  if (codePoint <= 0x7f) return 1;
  if (codePoint <= 0x7ff) return 2;
  if (codePoint <= 0xffff) return 3;
  return 4;
}

function createInertJsonObject() {
  return Object.create(null);
}

function defineJsonDataProperty(target, key, value) {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function assertLimit(value, ceiling, field) {
  if (!Number.isSafeInteger(value) || value < 0 || value > ceiling) {
    throw new TypeError(`${field} must be a nonnegative safe integer at or below ${ceiling}`);
  }
  return value;
}

function normalizeLimits(options) {
  return Object.freeze({
    maximumBytes: assertLimit(
      options.maximumBytes ?? V3_DECODER_LIMITS.controlObjectMaximumBytes,
      V3_DECODER_LIMITS.controlObjectMaximumBytes,
      'maximumBytes',
    ),
    maximumDepth: assertLimit(
      options.maximumDepth ?? V3_DECODER_LIMITS.jsonMaximumDepth,
      V3_DECODER_LIMITS.jsonMaximumDepth,
      'maximumDepth',
    ),
    maximumObjectMembers: assertLimit(
      options.maximumObjectMembers ?? V3_DECODER_LIMITS.objectMaximumMembers,
      V3_DECODER_LIMITS.objectMaximumMembers,
      'maximumObjectMembers',
    ),
    maximumArrayItems: assertLimit(
      options.maximumArrayItems ?? V3_DECODER_LIMITS.arrayMaximumItems,
      V3_DECODER_LIMITS.arrayMaximumItems,
      'maximumArrayItems',
    ),
    maximumStringUtf8Bytes: assertLimit(
      options.maximumStringUtf8Bytes ?? V3_DECODER_LIMITS.textMaximumUtf8Bytes,
      V3_DECODER_LIMITS.textMaximumUtf8Bytes,
      'maximumStringUtf8Bytes',
    ),
  });
}

class V3StrictJsonParser {
  constructor(text, limits) {
    this.text = text;
    this.limits = limits;
    this.position = 0;
    this.metrics = {
      arrayCount: 0,
      arrayItemCount: 0,
      maximumDepth: 0,
      maximumStringUtf8Bytes: 0,
      objectCount: 0,
      objectMemberCount: 0,
      stringCount: 0,
    };
  }

  parse() {
    const value = this.parseValue(0);
    if (this.position !== this.text.length) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    return value;
  }

  peek() {
    return this.text.charCodeAt(this.position);
  }

  parseValue(parentDepth) {
    if (this.position >= this.text.length) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    const codeUnit = this.peek();
    if (codeUnit === 0x7b) return this.parseObject(parentDepth + 1);
    if (codeUnit === 0x5b) return this.parseArray(parentDepth + 1);
    if (codeUnit === 0x22) return this.parseString();
    if (codeUnit === 0x74) return this.parseLiteral('true', true);
    if (codeUnit === 0x66) return this.parseLiteral('false', false);
    if (codeUnit === 0x6e) return this.parseLiteral('null', null);
    if (codeUnit === 0x2d || (codeUnit >= 0x30 && codeUnit <= 0x39)) {
      return this.parseInteger();
    }
    fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }

  parseLiteral(token, value) {
    if (this.text.slice(this.position, this.position + token.length) !== token) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    this.position += token.length;
    return value;
  }

  parseInteger() {
    const start = this.position;
    let negative = false;
    if (this.peek() === 0x2d) {
      negative = true;
      this.position += 1;
    }
    const first = this.peek();
    if (first === 0x30) {
      this.position += 1;
      const next = this.peek();
      if (next >= 0x30 && next <= 0x39) {
        fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      }
    } else if (first >= 0x31 && first <= 0x39) {
      this.position += 1;
      while (this.position < this.text.length) {
        const next = this.peek();
        if (next < 0x30 || next > 0x39) break;
        this.position += 1;
      }
    } else {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    const next = this.peek();
    if (negative || next === 0x2e || next === 0x65 || next === 0x45) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    const value = Number(this.text.slice(start, this.position));
    if (!Number.isSafeInteger(value) || value < 0) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    return value;
  }

  appendStringPart(state, value, codePoint) {
    const nextUtf8Bytes = state.utf8Bytes + utf8Width(codePoint);
    if (nextUtf8Bytes > this.limits.maximumStringUtf8Bytes) {
      fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
    }
    state.value += value;
    state.utf8Bytes = nextUtf8Bytes;
  }

  parseHex4() {
    if (this.position + 4 > this.text.length) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    const token = this.text.slice(this.position, this.position + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(token)) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    this.position += 4;
    return Number.parseInt(token, 16);
  }

  parseUnicodeEscape() {
    const high = this.parseHex4();
    if (isHighSurrogate(high)) {
      if (
        this.text.charCodeAt(this.position) !== 0x5c
        || this.text.charCodeAt(this.position + 1) !== 0x75
      ) {
        fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      }
      this.position += 2;
      const low = this.parseHex4();
      if (!isLowSurrogate(low)) {
        fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      }
      return {
        codePoint: ((high - 0xd800) * 0x400) + (low - 0xdc00) + 0x10000,
        value: String.fromCharCode(high, low),
      };
    }
    if (isLowSurrogate(high)) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    return { codePoint: high, value: String.fromCharCode(high) };
  }

  parseString() {
    if (this.peek() !== 0x22) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    this.position += 1;
    const state = { value: '', utf8Bytes: 0 };
    while (this.position < this.text.length) {
      const codeUnit = this.text.charCodeAt(this.position);
      this.position += 1;
      if (codeUnit === 0x22) {
        this.metrics.stringCount += 1;
        this.metrics.maximumStringUtf8Bytes = Math.max(
          this.metrics.maximumStringUtf8Bytes,
          state.utf8Bytes,
        );
        return state.value;
      }
      if (codeUnit === 0x5c) {
        if (this.position >= this.text.length) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
        const escaped = this.text.charCodeAt(this.position);
        this.position += 1;
        if (escaped === 0x75) {
          const unicode = this.parseUnicodeEscape();
          this.appendStringPart(state, unicode.value, unicode.codePoint);
          continue;
        }
        if (!Object.hasOwn(SIMPLE_ESCAPES, escaped)) {
          fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
        }
        this.appendStringPart(
          state,
          SIMPLE_ESCAPES[escaped],
          SIMPLE_ESCAPES[escaped].codePointAt(0),
        );
        continue;
      }
      if (codeUnit < 0x20) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      if (isHighSurrogate(codeUnit)) {
        const low = this.text.charCodeAt(this.position);
        if (!isLowSurrogate(low)) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
        this.position += 1;
        const codePoint = ((codeUnit - 0xd800) * 0x400) + (low - 0xdc00) + 0x10000;
        this.appendStringPart(state, String.fromCharCode(codeUnit, low), codePoint);
        continue;
      }
      if (isLowSurrogate(codeUnit)) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      this.appendStringPart(state, String.fromCharCode(codeUnit), codeUnit);
    }
    fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }

  assertDepth(depth) {
    if (depth > this.limits.maximumDepth) {
      fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
    }
    this.metrics.maximumDepth = Math.max(this.metrics.maximumDepth, depth);
  }

  parseArray(depth) {
    this.assertDepth(depth);
    this.metrics.arrayCount += 1;
    this.position += 1;
    const result = [];
    if (this.peek() === 0x5d) {
      this.position += 1;
      return result;
    }
    while (true) {
      if (result.length >= this.limits.maximumArrayItems) {
        fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
      }
      result.push(this.parseValue(depth));
      this.metrics.arrayItemCount += 1;
      const separator = this.peek();
      if (separator === 0x2c) {
        this.position += 1;
        continue;
      }
      if (separator === 0x5d) {
        this.position += 1;
        return result;
      }
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
  }

  parseObject(depth) {
    this.assertDepth(depth);
    this.metrics.objectCount += 1;
    this.position += 1;
    const result = createInertJsonObject();
    const seen = new Set();
    if (this.peek() === 0x7d) {
      this.position += 1;
      return result;
    }
    while (true) {
      if (seen.size >= this.limits.maximumObjectMembers) {
        fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
      }
      if (this.peek() !== 0x22) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      const key = this.parseString();
      if (seen.has(key)) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      seen.add(key);
      if (this.peek() !== 0x3a) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
      this.position += 1;
      defineJsonDataProperty(result, key, this.parseValue(depth));
      this.metrics.objectMemberCount += 1;
      const separator = this.peek();
      if (separator === 0x2c) {
        this.position += 1;
        continue;
      }
      if (separator === 0x7d) {
        this.position += 1;
        return result;
      }
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
  }
}

function serializeCanonical(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'number') return JSON.stringify(value);
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeCanonical(item)).join(',')}]`;
  }
  const fields = [];
  for (const key of Object.keys(value).sort()) {
    fields.push(`${JSON.stringify(key)}:${serializeCanonical(value[key])}`);
  }
  return `{${fields.join(',')}}`;
}

function bytesEqual(left, right) {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

function deepFreezeJson(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const child of Array.isArray(value) ? value : Object.values(value)) {
    deepFreezeJson(child);
  }
  return Object.freeze(value);
}

export function decodeV3CanonicalJson(bytes, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('options must be an object');
  }
  const limits = normalizeLimits(options);
  const reader = new V3BoundedReader(bytes, {
    maximumBytes: limits.maximumBytes,
    onAllocation: options.onAllocation,
  });
  const canonicalBytes = reader.readBytesView(reader.remaining);
  reader.assertExhausted();
  let text;
  try {
    text = utf8Decoder.decode(canonicalBytes);
  } catch {
    fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
  const parser = new V3StrictJsonParser(text, limits);
  const value = deepFreezeJson(parser.parse());
  const canonicalText = serializeCanonical(value);
  if (options.onAllocation) options.onAllocation(canonicalBytes.byteLength);
  const encodedCanonical = utf8Encoder.encode(canonicalText);
  if (!bytesEqual(canonicalBytes, encodedCanonical)) {
    fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
  return Object.freeze({
    canonicalBytes: encodedCanonical,
    metrics: Object.freeze({
      ...parser.metrics,
      sourceBytes: canonicalBytes.byteLength,
    }),
    value,
  });
}

function assertFieldList(fields, field) {
  if (!Array.isArray(fields)) throw new TypeError(`${field} must be an array`);
  const result = new Set();
  for (const value of fields) {
    if (typeof value !== 'string' || value.length === 0 || result.has(value)) {
      throw new TypeError(`${field} must contain unique nonempty strings`);
    }
    result.add(value);
  }
  return result;
}

export function assertV3ClosedObject(value, { required = [], optional = [] } = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
  const requiredFields = assertFieldList(required, 'required');
  const optionalFields = assertFieldList(optional, 'optional');
  for (const field of requiredFields) {
    if (optionalFields.has(field)) throw new TypeError('required and optional fields must be disjoint');
  }
  for (const field of Object.keys(value)) {
    if (!requiredFields.has(field) && !optionalFields.has(field)) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
  }
  for (const field of requiredFields) {
    if (!Object.hasOwn(value, field)) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
  return value;
}

export function assertV3SupportedGeneration(
  value,
  { schema, version, schemaField = 'schema', versionField = 'version' },
) {
  if (
    typeof schema !== 'string'
    || schema.length === 0
    || !Number.isSafeInteger(version)
    || version < 0
    || typeof schemaField !== 'string'
    || schemaField.length === 0
    || typeof versionField !== 'string'
    || versionField.length === 0
  ) {
    throw new TypeError('supported generation contract is invalid');
  }
  if (
    typeof value?.[schemaField] !== 'string'
    || !Number.isSafeInteger(value?.[versionField])
    || value[versionField] < 0
  ) {
    fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
  if (value[schemaField] !== schema || value[versionField] !== version) {
    fail(V3_DECODER_ERROR_CODES.UNSUPPORTED_GENERATION);
  }
  return value;
}

export function assertV3SupportedSuite(actual, expected) {
  if (typeof expected !== 'string' || expected.length === 0) {
    throw new TypeError('expected suite must be a nonempty string');
  }
  if (typeof actual !== 'string') fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  if (actual !== expected) fail(V3_DECODER_ERROR_CODES.UNSUPPORTED_SUITE);
  return actual;
}
