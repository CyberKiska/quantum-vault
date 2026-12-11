import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseJsonStrict, readJsonStrict } from '../../scripts/lib/strict-json.mjs';

test('strict JSON accepts ordinary nested JSON', () => {
  const value = parseJsonStrict('{"a":[1,true,null,{"b":"x"}]}');
  assert.deepEqual(JSON.parse(JSON.stringify(value)), { a: [1, true, null, { b: 'x' }] });
});

test('strict JSON rejects duplicate names and escape-equivalent duplicates', () => {
  assert.throws(() => parseJsonStrict('{"status":"open","status":"closed"}'), /Duplicate object key "status"/);
  assert.throws(() => parseJsonStrict('{"status":1,"st\\u0061tus":2}'), /Duplicate object key "status"/);
  assert.throws(() => parseJsonStrict('{"outer":{"id":1,"id":2}}'), /Duplicate object key "id"/);
});

test('strict JSON rejects trailing data and enforces byte/depth limits', () => {
  assert.throws(() => parseJsonStrict('{} true'), /trailing data/);
  assert.throws(() => parseJsonStrict('{"é":1}', { maxBytes: 7 }), /exceeds the 7-byte limit/);
  assert.throws(() => parseJsonStrict('[[[]]]', { maxDepth: 2 }), /nesting exceeds 2/);
});

test('strict file reader enforces bytes before parsing and rejects invalid UTF-8', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-strict-json-'));
  const oversized = join(directory, 'oversized.json');
  const invalidUtf8 = join(directory, 'invalid-utf8.json');
  await writeFile(oversized, '{"value":"0123456789"}');
  await writeFile(invalidUtf8, Buffer.from([0x7b, 0x22, 0x78, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]));
  await assert.rejects(() => readJsonStrict(oversized, { maxBytes: 8 }), /exceeds the 8-byte limit/);
  await assert.rejects(() => readJsonStrict(invalidUtf8), /Invalid UTF-8 JSON/);
});
