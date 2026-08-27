import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { V3BoundedReader } from '../../src/core/crypto/v3/format/bounded-reader.js';
import {
  assertV3ClosedObject,
  assertV3SupportedGeneration,
  decodeV3CanonicalJson,
} from '../../src/core/crypto/v3/format/canonical-json.js';
import { V3DecoderError } from '../../src/core/crypto/v3/format/errors.js';

const CORPUS_PATH = 'docs/schema/corpus/v3/vectors/format-decoder.json';
const FRAME_MAGIC = Uint8Array.from([0x51, 0x56, 0x33, 0x46]);

function decodeHex(value) {
  assert.equal(typeof value, 'string');
  assert.match(value, /^(?:[0-9a-f]{2})*$/);
  return Uint8Array.from(Buffer.from(value, 'hex'));
}

function parseMaximum(value) {
  if (typeof value === 'number') return value;
  assert.match(value, /^(?:0|[1-9][0-9]*)$/);
  return BigInt(value);
}

function executeCase(corpusCase) {
  const input = decodeHex(corpusCase.inputHex);
  if (corpusCase.kind === 'canonical-json' || corpusCase.kind === 'canonical-generation') {
    const decoded = decodeV3CanonicalJson(input, corpusCase.options);
    if (corpusCase.kind === 'canonical-generation') {
      assertV3ClosedObject(decoded.value, { required: ['schema', 'version'] });
      assertV3SupportedGeneration(decoded.value, { schema: 'example/v3', version: 3 });
    }
    return;
  }
  if (corpusCase.kind === 'binary-frame') {
    const reader = new V3BoundedReader(input);
    reader.readExpectedBytes(FRAME_MAGIC);
    reader.readSupportedGeneration(2, 3);
    const length = reader.readBoundedLength(
      8,
      parseMaximum(corpusCase.options.maximumPayloadBytes),
    );
    reader.readBytesView(length);
    reader.assertExhausted();
    return;
  }
  assert.fail(`unsupported corpus case kind ${corpusCase.kind}`);
}

test('V3 format corpus has closed proposed-disabled metadata and case records', async () => {
  const corpus = JSON.parse(await readFile(CORPUS_PATH, 'utf8'));
  assert.deepEqual(Object.keys(corpus).sort(), [
    'cases',
    'claimLimits',
    'format',
    'frameProfile',
    'status',
  ]);
  assert.equal(corpus.format, 'quantum-vault-v3-format-decoder-corpus/v1');
  assert.equal(corpus.status, 'proposed-disabled-public-test-data');
  assert.deepEqual(corpus.frameProfile, {
    generationWidthBytes: 2,
    lengthWidthBytes: 8,
    magicHex: '51563346',
    payloadPolicy: 'bounded-view-no-trailing-bytes',
    supportedGeneration: 3,
  });
  assert.equal(corpus.cases.length, 23);
  assert.equal(new Set(corpus.cases.map(({ id }) => id)).size, corpus.cases.length);
  for (const corpusCase of corpus.cases) {
    assert.deepEqual(Object.keys(corpusCase).sort(), [
      'expected',
      'id',
      'inputHex',
      'kind',
      'options',
    ]);
  }
});

test('JavaScript V3 decoder matches every public format-corpus result', async (t) => {
  const corpus = JSON.parse(await readFile(CORPUS_PATH, 'utf8'));
  for (const corpusCase of corpus.cases) {
    await t.test(corpusCase.id, () => {
      if (corpusCase.expected === 'accept') {
        assert.doesNotThrow(() => executeCase(corpusCase));
        return;
      }
      assert.throws(() => executeCase(corpusCase), (error) => {
        assert.ok(error instanceof V3DecoderError);
        assert.equal(error.code, corpusCase.expected);
        return true;
      });
    });
  }
});
