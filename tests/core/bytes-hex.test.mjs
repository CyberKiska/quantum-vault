import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { bytesToHex, fromHex, hexToBytes, toHex } from '../../src/core/crypto/bytes.js';

test('toHex and fromHex round-trip every byte value and agree with the platform encoder', () => {
  const all = Uint8Array.from({ length: 256 }, (_, index) => index);
  assert.equal(toHex(all), Buffer.from(all).toString('hex'));
  assert.deepEqual(fromHex(toHex(all)), all);
  for (let length = 0; length <= 130; length += 1) {
    const bytes = Uint8Array.from({ length }, (_, index) => (index * 37 + length * 11) & 0xff);
    assert.deepEqual(fromHex(toHex(bytes)), bytes, `length ${length}`);
  }
  assert.equal(toHex(new Uint8Array()), '');
  assert.deepEqual(fromHex(''), new Uint8Array());
  assert.equal(toHex(Buffer.from([0xde, 0xad])), 'dead', 'a Buffer is a Uint8Array');
  assert.equal(bytesToHex, toHex);
  assert.equal(hexToBytes, fromHex);
});

test('fromHex is strict: odd length, upper case and non-hex characters are refused', () => {
  for (const bad of ['0', 'abc', 'A', 'AB', 'aB', 'ABCDEF', '0x00', 'zz', 'g0', '0g', ' 00', '00 ', '00\n',
    '0٠', 'é1', '00-ff', 'ff\u0000']) {
    assert.throws(() => fromHex(bad), /^Error: Invalid hex string$/, JSON.stringify(bad));
  }
  for (const bad of [undefined, null, 0, 1n, ['00'], {}, new Uint8Array(2), Buffer.from('00')]) {
    assert.throws(() => fromHex(bad), /^Error: Invalid hex string$/);
  }
});

test('toHex takes only a Uint8Array', () => {
  for (const bad of ['00', [0], new ArrayBuffer(1), new Uint16Array(1), null, undefined]) {
    assert.throws(() => toHex(bad), /^Error: bytes must be Uint8Array$/);
  }
});

test('hex conversion needs neither a package nor Buffer, so the browser provider and the reader can use it', () => {
  const source = readFileSync(new URL('../../src/core/crypto/bytes.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /^\s*import\b[^;]*\bfrom\s+['"][^./'"]/m, 'no package import');
  const saved = globalThis.Buffer;
  let hex, back, failure;
  try {
    globalThis.Buffer = undefined;
    hex = toHex(Uint8Array.from([0, 1, 254, 255]));
    back = fromHex('0001feff');
    try { fromHex('ABCD'); } catch (error) { failure = error.message; }
  } finally { globalThis.Buffer = saved; }
  assert.equal(hex, '0001feff');
  assert.deepEqual(back, Uint8Array.from([0, 1, 254, 255]));
  assert.equal(failure, 'Invalid hex string');
});
