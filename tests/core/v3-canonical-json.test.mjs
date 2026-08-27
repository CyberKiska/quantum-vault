import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assertV3ClosedObject,
  assertV3SupportedGeneration,
  assertV3SupportedSuite,
  decodeV3CanonicalJson,
} from '../../src/core/crypto/v3/format/canonical-json.js';
import {
  V3_DECODER_ERROR_CODES,
  V3DecoderError,
} from '../../src/core/crypto/v3/format/errors.js';

const encoder = new TextEncoder();

function bytes(text) {
  return encoder.encode(text);
}

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.ok(error instanceof V3DecoderError);
    assert.equal(error.code, code);
    assert.ok(!error.message.includes('secret-value'));
    return true;
  });
}

test('canonical decoder accepts exact RFC 8785 key order and returns inert objects', () => {
  const text = '{"\\r":"Carriage Return","1":"One","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}';
  const decoded = decodeV3CanonicalJson(bytes(text));
  assert.equal(Object.getPrototypeOf(decoded.value), null);
  assert.equal(decoded.value['😀'], 'Emoji: Grinning Face');
  assert.deepEqual(decoded.canonicalBytes, bytes(text));
  assert.deepEqual(decoded.metrics, {
    arrayCount: 0,
    arrayItemCount: 0,
    maximumDepth: 1,
    maximumStringUtf8Bytes: 35,
    objectCount: 1,
    objectMemberCount: 7,
    sourceBytes: bytes(text).byteLength,
    stringCount: 14,
  });
  assert.ok(Object.isFrozen(decoded.value));
});

test('canonical decoder rejects duplicate keys and every noncanonical spelling', () => {
  for (const text of [
    '{"a":1,"a":2}',
    '{"a":1,"\\u0061":2}',
    '{ "a":1}',
    '{"b":2,"a":1}',
    '{"a":1.0}',
    '{"a":1e0}',
    '{"a":-0}',
    '{"a":-1}',
    '{"a":9007199254740992}',
    '{"a":"\\u0061"}',
    '{"a":"\\/"}',
    '{"a":1}true',
  ]) {
    expectCode(() => decodeV3CanonicalJson(bytes(text)), V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
});

test('canonical decoder rejects invalid UTF-8, BOM, lone surrogates, and malformed JSON', () => {
  for (const value of [
    Uint8Array.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0xff, 0x7d]),
    Uint8Array.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d]),
    bytes('{"a":"\\ud800"}'),
    bytes('{"a":"\\udc00"}'),
    bytes('{"a":"secret-value}'),
    bytes('{"a":01}'),
    bytes('[1,]'),
  ]) {
    expectCode(() => decodeV3CanonicalJson(value), V3_DECODER_ERROR_CODES.FORMAT_INVALID);
  }
});

test('canonical decoder enforces byte, depth, member, item, and UTF-8 string limits', () => {
  const cases = [
    [bytes('{}'), { maximumBytes: 1 }],
    [bytes('[[[]]]'), { maximumDepth: 2 }],
    [bytes('{"a":1,"b":2}'), { maximumObjectMembers: 1 }],
    [bytes('[1,2]'), { maximumArrayItems: 1 }],
    [bytes('{"a":"é"}'), { maximumStringUtf8Bytes: 1 }],
  ];
  for (const [input, options] of cases) {
    expectCode(
      () => decodeV3CanonicalJson(input, options),
      V3_DECODER_ERROR_CODES.RESOURCE_LIMIT,
    );
  }

  assert.equal(
    decodeV3CanonicalJson(bytes('[[[]]]'), { maximumDepth: 3 }).metrics.maximumDepth,
    3,
  );
  assert.equal(
    decodeV3CanonicalJson(bytes('{"a":"é"}'), { maximumStringUtf8Bytes: 2 })
      .metrics.maximumStringUtf8Bytes,
    2,
  );
});

test('oversized canonical input fails before an input snapshot allocation', () => {
  const allocations = [];
  expectCode(
    () => decodeV3CanonicalJson(bytes('{}'), {
      maximumBytes: 1,
      onAllocation: (byteLength) => allocations.push(byteLength),
    }),
    V3_DECODER_ERROR_CODES.RESOURCE_LIMIT,
  );
  assert.deepEqual(allocations, []);

  const acceptedAllocations = [];
  decodeV3CanonicalJson(bytes('{}'), {
    onAllocation: (byteLength) => acceptedAllocations.push(byteLength),
  });
  assert.deepEqual(acceptedAllocations, [2, 2]);
});

test('closed schema, generation, and suite helpers preserve normalized failures', () => {
  const value = decodeV3CanonicalJson(bytes('{"schema":"example/v3","suite":"suite-1","version":3}')).value;
  assert.equal(assertV3ClosedObject(value, {
    required: ['schema', 'suite', 'version'],
  }), value);
  assert.equal(assertV3SupportedGeneration(value, {
    schema: 'example/v3',
    version: 3,
  }), value);
  assert.equal(assertV3SupportedSuite(value.suite, 'suite-1'), 'suite-1');

  expectCode(
    () => assertV3ClosedObject({ ...value, unknown: 'secret-value' }, {
      required: ['schema', 'suite', 'version'],
    }),
    V3_DECODER_ERROR_CODES.FORMAT_INVALID,
  );
  expectCode(
    () => assertV3SupportedGeneration(value, { schema: 'example/v4', version: 4 }),
    V3_DECODER_ERROR_CODES.UNSUPPORTED_GENERATION,
  );
  expectCode(
    () => assertV3SupportedSuite(value.suite, 'suite-2'),
    V3_DECODER_ERROR_CODES.UNSUPPORTED_SUITE,
  );
});

test('decoder option misuse remains distinct from untrusted-input failures', () => {
  assert.throws(() => decodeV3CanonicalJson(bytes('{}'), { maximumDepth: 25 }), TypeError);
  assert.throws(() => decodeV3CanonicalJson(bytes('{}'), null), TypeError);
  assert.throws(
    () => assertV3ClosedObject({}, { required: ['a', 'a'] }),
    TypeError,
  );
  assert.throws(() => assertV3SupportedSuite('suite-1', ''), TypeError);
});
