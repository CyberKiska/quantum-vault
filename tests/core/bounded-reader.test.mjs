import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  BoundedReader,
  checkedAddUnsigned,
  checkedMultiplyUnsigned,
} from '../../src/core/crypto/format/bounded-reader.js';
import {
  DECODER_ERROR_CODES,
  DecoderError,
} from '../../src/core/crypto/format/errors.js';
import {
  DECODER_LIMITS,
  DECODER_PROFILE,
} from '../../src/core/crypto/format/limits.js';

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof DecoderError);
    assert.equal(error.code, code);
    return true;
  });
}

test('V3 decoder limits exactly mirror the proposed-disabled public resource profile', async () => {
  const profile = JSON.parse(await readFile('docs/schema/v3/resource-measurements/limits.json', 'utf8'));
  assert.deepEqual(DECODER_PROFILE, {
    format: profile.format,
    status: profile.status,
  });
  assert.deepEqual(DECODER_LIMITS, {
    controlObjectMaximumBytes: profile.parsing.controlObjectMaximumBytes,
    binaryControlRegionMaximumBytes: profile.parsing.binaryControlRegionMaximumBytes,
    jsonMaximumDepth: profile.parsing.jsonMaximumDepth,
    objectMaximumMembers: profile.parsing.objectMaximumMembers,
    arrayMaximumItems: profile.parsing.arrayMaximumItems,
    textMaximumUtf8Bytes: profile.parsing.textMaximumUtf8Bytes,
    identifierMaximumAsciiBytes: profile.parsing.identifierMaximumAsciiBytes,
  });
});

test('bounded reader parses exact unsigned big-endian widths and zero-copy views', () => {
  const bytes = Uint8Array.from([
    0x7f,
    0x12, 0x34,
    0x89, 0xab, 0xcd, 0xef,
    0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0xaa, 0xbb,
  ]);
  const reader = new BoundedReader(bytes);
  assert.equal(reader.readUnsignedBigInt(1), 0x7fn);
  assert.equal(reader.readUnsignedBigInt(2), 0x1234n);
  assert.equal(reader.readUnsignedBigInt(4), 0x89abcdefn);
  assert.equal(reader.readUnsignedBigInt(8), 9_007_199_254_740_993n);
  assert.deepEqual(reader.readBytesView(2), Uint8Array.from([0xaa, 0xbb]));
  reader.assertExhausted();
  assert.deepEqual(reader.allocationSnapshot(), {
    allocatedBytes: bytes.byteLength,
    allocationCount: 1,
    maximumAllocationBytes: bytes.byteLength,
  });
});

test('bounded reader rejects cap, host narrowing, truncation, and trailing data with closed classes', () => {
  const overCap = new BoundedReader(Uint8Array.from([0, 0, 1, 1]));
  expectCode(
    () => overCap.readBoundedLength(4, 256),
    DECODER_ERROR_CODES.RESOURCE_LIMIT,
  );

  const unsafeHostLength = new BoundedReader(Uint8Array.from([
    0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]));
  expectCode(
    () => unsafeHostLength.readBoundedLength(8, 0xffff_ffff_ffff_ffffn),
    DECODER_ERROR_CODES.RESOURCE_LIMIT,
  );

  const truncated = new BoundedReader(Uint8Array.from([0, 0, 0, 2, 0xaa]));
  expectCode(
    () => truncated.readBoundedLength(4, 16),
    DECODER_ERROR_CODES.FORMAT_INVALID,
  );

  const trailing = new BoundedReader(Uint8Array.from([0xaa]));
  expectCode(() => trailing.assertExhausted(), DECODER_ERROR_CODES.FORMAT_INVALID);
});

test('hostile declared lengths are rejected without a claim-sized allocation', () => {
  const allocations = [];
  const reader = new BoundedReader(
    Uint8Array.from([0xff, 0xff, 0xff, 0xff]),
    { onAllocation: (byteLength) => allocations.push(byteLength) },
  );
  expectCode(
    () => reader.readLengthPrefixedBytesCopy(4, DECODER_LIMITS.binaryControlRegionMaximumBytes),
    DECODER_ERROR_CODES.RESOURCE_LIMIT,
  );
  assert.deepEqual(allocations, [4]);
  assert.deepEqual(reader.allocationSnapshot(), {
    allocatedBytes: 4,
    allocationCount: 1,
    maximumAllocationBytes: 4,
  });
});

test('bounded reader snapshots mutable input and accounts explicit copies', () => {
  const source = Uint8Array.from([0, 2, 0xaa, 0xbb]);
  const reader = new BoundedReader(source);
  source.fill(0);
  assert.deepEqual(reader.readLengthPrefixedBytesCopy(2, 2), Uint8Array.from([0xaa, 0xbb]));
  assert.deepEqual(reader.allocationSnapshot(), {
    allocatedBytes: 6,
    allocationCount: 2,
    maximumAllocationBytes: 4,
  });
});

test('generation and checked arithmetic fail before downstream work', () => {
  const reader = new BoundedReader(Uint8Array.from([0, 4]));
  expectCode(
    () => reader.readSupportedGeneration(2, 3),
    DECODER_ERROR_CODES.UNSUPPORTED_GENERATION,
  );
  expectCode(
    () => checkedAddUnsigned(Number.MAX_SAFE_INTEGER, 1),
    DECODER_ERROR_CODES.RESOURCE_LIMIT,
  );
  expectCode(
    () => checkedMultiplyUnsigned(4_096, 1_048_576, 1_048_576),
    DECODER_ERROR_CODES.RESOURCE_LIMIT,
  );
  assert.equal(checkedAddUnsigned(4n, 5n, 9n), 9n);
  assert.equal(checkedMultiplyUnsigned(4n, 5n, 20n), 20n);
});

test('reader contract misuse is distinct from attacker-controlled decoding failures', () => {
  assert.throws(() => new BoundedReader(new ArrayBuffer(4)), TypeError);
  assert.throws(() => new BoundedReader(new Uint8Array(), { maximumBytes: -1 }), TypeError);
  const reader = new BoundedReader(new Uint8Array());
  assert.throws(() => reader.readUnsignedBigInt(3), TypeError);
});
