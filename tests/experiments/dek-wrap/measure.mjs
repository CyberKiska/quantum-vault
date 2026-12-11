// Standalone synthetic provider measurement for a 32-byte DEK.
import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';

assert.equal(process.version, 'v26.14.0');
assert.equal(process.versions.openssl, '3.5.9');

const runs = 2048;
const dek = randomBytes(32);
const kek = randomBytes(32);
const aad = randomBytes(72);
const { subtle } = webcrypto;
const kwKey = await subtle.importKey('raw', kek, 'AES-KW', false, ['wrapKey', 'unwrapKey']);
const wrappedKey = await subtle.importKey('raw', dek, 'AES-GCM', true, ['encrypt']);
const cipher = nonce => xchacha20poly1305(kek, nonce, aad);
const nonces = Array.from({ length: runs }, () => randomBytes(24));
assert.equal(new Set(nonces.map(nonce => nonce.toString('hex'))).size, runs);

const sealStart = performance.now();
const ciphertexts = nonces.map(nonce => cipher(nonce).encrypt(dek));
const openStart = performance.now();
for (const [i, nonce] of nonces.entries()) {
  assert.deepEqual(Buffer.from(cipher(nonce).decrypt(ciphertexts[i])), dek);
}
const openEnd = performance.now();

const wrapped = [];
const wrapStart = performance.now();
for (let i = 0; i < runs; i++) {
  wrapped.push(await subtle.wrapKey('raw', wrappedKey, kwKey, 'AES-KW'));
}
const unwrapStart = performance.now();
const unwrap = data => subtle.unwrapKey('raw', data, kwKey, 'AES-KW', 'AES-GCM', true, ['encrypt']);
for (const value of wrapped) {
  const key = await unwrap(value);
  assert.deepEqual(Buffer.from(await subtle.exportKey('raw', key)), dek);
}
const unwrapEnd = performance.now();

function changed(bytes) {
  const copy = Buffer.from(bytes);
  copy[0] ^= 1;
  return copy;
}
const nonce = nonces[0];
const ciphertext = ciphertexts[0];
for (const [key, iv, context, data] of [
  [changed(kek), nonce, aad, ciphertext],
  [kek, changed(nonce), aad, ciphertext],
  [kek, nonce, changed(aad), ciphertext],
  [kek, nonce, aad, changed(ciphertext)],
]) {
  assert.throws(() => xchacha20poly1305(key, iv, context).decrypt(data));
}
await assert.rejects(() => unwrap(changed(new Uint8Array(wrapped[0]))));

console.log(JSON.stringify({
  node: process.version, openssl: process.versions.openssl, runs, aadBytes: aad.length,
  aesKW: { bytes: wrapped[0].byteLength, wrapMs: unwrapStart - wrapStart, unwrapExportCompareMs: unwrapEnd - unwrapStart, refused: 1 },
  xchacha: { bytes: nonce.length + ciphertext.length, sealMs: openStart - sealStart, openCompareMs: openEnd - openStart, refused: 4 },
  clock: 'Wall time for each group in one process, including the listed API and comparison costs.',
}, null, 2));
