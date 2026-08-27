import {
  V3_DECODER_ERROR_CODES,
  createV3DecoderError,
} from './errors.js';
import { V3_DECODER_LIMITS } from './limits.js';

const MAX_SAFE_INTEGER_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const SUPPORTED_UNSIGNED_WIDTHS = new Set([1, 2, 4, 8]);

function fail(code) {
  throw createV3DecoderError(code);
}

function assertSafeNonnegativeInteger(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${field} must be a nonnegative safe integer`);
  }
}

function normalizeMaximum(maximum, field) {
  if (typeof maximum === 'bigint') {
    if (maximum < 0n) throw new TypeError(`${field} must be nonnegative`);
    return maximum;
  }
  assertSafeNonnegativeInteger(maximum, field);
  return BigInt(maximum);
}

export function checkedAddUnsigned(left, right, maximum = Number.MAX_SAFE_INTEGER) {
  const a = normalizeMaximum(left, 'left');
  const b = normalizeMaximum(right, 'right');
  const cap = normalizeMaximum(maximum, 'maximum');
  if (a > cap || b > cap || a > cap - b) {
    fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
  }
  return a + b;
}

export function checkedMultiplyUnsigned(left, right, maximum = Number.MAX_SAFE_INTEGER) {
  const a = normalizeMaximum(left, 'left');
  const b = normalizeMaximum(right, 'right');
  const cap = normalizeMaximum(maximum, 'maximum');
  if (a > cap || b > cap || (b !== 0n && a > cap / b)) {
    fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
  }
  return a * b;
}

export class V3BoundedReader {
  #bytes;

  #view;

  #offset = 0;

  #allocationCount = 0;

  #allocatedBytes = 0;

  #maximumAllocationBytes = 0;

  #onAllocation;

  constructor(bytes, options = {}) {
    const {
      maximumBytes = V3_DECODER_LIMITS.binaryControlRegionMaximumBytes,
      onAllocation = undefined,
    } = options;
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError('bytes must be Uint8Array');
    }
    assertSafeNonnegativeInteger(maximumBytes, 'maximumBytes');
    if (maximumBytes > V3_DECODER_LIMITS.binaryControlRegionMaximumBytes) {
      throw new TypeError('maximumBytes cannot exceed the V3 binary control-region ceiling');
    }
    if (onAllocation !== undefined && typeof onAllocation !== 'function') {
      throw new TypeError('onAllocation must be a function');
    }
    if (bytes.byteLength > maximumBytes) {
      fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
    }
    this.#onAllocation = onAllocation;
    this.#recordAllocation(bytes.byteLength);
    this.#bytes = Uint8Array.from(bytes);
    this.#view = new DataView(
      this.#bytes.buffer,
      this.#bytes.byteOffset,
      this.#bytes.byteLength,
    );
  }

  get byteLength() {
    return this.#bytes.byteLength;
  }

  get offset() {
    return this.#offset;
  }

  get remaining() {
    return this.#bytes.byteLength - this.#offset;
  }

  allocationSnapshot() {
    return Object.freeze({
      allocatedBytes: this.#allocatedBytes,
      allocationCount: this.#allocationCount,
      maximumAllocationBytes: this.#maximumAllocationBytes,
    });
  }

  #recordAllocation(byteLength) {
    assertSafeNonnegativeInteger(byteLength, 'allocation byteLength');
    if (this.#onAllocation) this.#onAllocation(byteLength);
    this.#allocationCount += 1;
    this.#allocatedBytes += byteLength;
    this.#maximumAllocationBytes = Math.max(this.#maximumAllocationBytes, byteLength);
  }

  #assertAvailable(byteLength) {
    assertSafeNonnegativeInteger(byteLength, 'byteLength');
    if (byteLength > this.remaining) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
  }

  readUnsignedBigInt(width) {
    if (!SUPPORTED_UNSIGNED_WIDTHS.has(width)) {
      throw new TypeError('width must be 1, 2, 4, or 8 bytes');
    }
    this.#assertAvailable(width);
    let value;
    if (width === 1) value = BigInt(this.#view.getUint8(this.#offset));
    if (width === 2) value = BigInt(this.#view.getUint16(this.#offset, false));
    if (width === 4) value = BigInt(this.#view.getUint32(this.#offset, false));
    if (width === 8) value = this.#view.getBigUint64(this.#offset, false);
    this.#offset += width;
    return value;
  }

  readBoundedLength(width, maximum) {
    const cap = normalizeMaximum(maximum, 'maximum');
    const value = this.readUnsignedBigInt(width);
    if (value > cap || value > MAX_SAFE_INTEGER_BIGINT) {
      fail(V3_DECODER_ERROR_CODES.RESOURCE_LIMIT);
    }
    if (value > BigInt(this.remaining)) {
      fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    }
    return Number(value);
  }

  readBytesView(byteLength) {
    this.#assertAvailable(byteLength);
    const start = this.#offset;
    this.#offset += byteLength;
    return this.#bytes.subarray(start, this.#offset);
  }

  readBytesCopy(byteLength) {
    this.#assertAvailable(byteLength);
    this.#recordAllocation(byteLength);
    const value = this.#bytes.slice(this.#offset, this.#offset + byteLength);
    this.#offset += byteLength;
    return value;
  }

  readLengthPrefixedBytesView(width, maximum) {
    return this.readBytesView(this.readBoundedLength(width, maximum));
  }

  readLengthPrefixedBytesCopy(width, maximum) {
    return this.readBytesCopy(this.readBoundedLength(width, maximum));
  }

  readExpectedBytes(expected) {
    if (!(expected instanceof Uint8Array)) {
      throw new TypeError('expected must be Uint8Array');
    }
    const actual = this.readBytesView(expected.byteLength);
    let difference = 0;
    for (let index = 0; index < expected.byteLength; index += 1) {
      difference |= actual[index] ^ expected[index];
    }
    if (difference !== 0) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
    return actual;
  }

  readSupportedGeneration(width, supportedGeneration) {
    const expected = normalizeMaximum(supportedGeneration, 'supportedGeneration');
    const actual = this.readUnsignedBigInt(width);
    if (actual !== expected) {
      fail(V3_DECODER_ERROR_CODES.UNSUPPORTED_GENERATION);
    }
    return actual;
  }

  assertExhausted() {
    if (this.remaining !== 0) fail(V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
}
