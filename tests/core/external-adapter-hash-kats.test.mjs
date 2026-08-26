import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildOtsFixture,
  buildStellarSignatureFixture,
  buildStellarXdrSignatureFixture,
  ensureRuntimeCrypto,
  textBytes,
} from '../../src/core/crypto/selftest.js';
import { fromHex } from '../../src/core/crypto/bytes.js';
import {
  parseOpenTimestampProof,
  resolveOpenTimestampTarget,
} from '../../src/core/crypto/auth/opentimestamps.js';
import { verifyStellarSigAgainstBytes } from '../../src/core/crypto/auth/stellar-sig.js';

const ABC_SHA256 = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const ABC_SHA3_512 = 'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0';

test.before(async () => {
  await ensureRuntimeCrypto();
});

function findSubarray(bytes, needle) {
  for (let offset = 0; offset <= bytes.byteLength - needle.byteLength; offset += 1) {
    if (needle.every((byte, index) => bytes[offset + index] === byte)) return offset;
  }
  return -1;
}

test('OpenTimestamps adapter preserves its exact SHA-256 operation and rejects SHA3 normalization', async () => {
  const message = textBytes('abc');
  const proof = await buildOtsFixture(message, { completeProof: false });
  const parsed = parseOpenTimestampProof(proof, { name: 'abc.ots' });
  assert.equal(parsed.stampedDigestHex, ABC_SHA256);
  const resolved = await resolveOpenTimestampTarget({
    signatures: [{ bytes: message, id: 'sig:abc', name: 'abc.sig', ok: true, source: 'external' }],
    timestampBytes: proof,
    timestampName: 'abc.ots',
  });
  assert.equal(resolved.stampedDigestHex, ABC_SHA256);
  assert.equal(resolved.targetRef, 'sig:abc');

  const digestOffset = findSubarray(proof, fromHex(ABC_SHA256));
  assert(digestOffset > 0);
  const normalized = proof.slice();
  normalized.set(fromHex(ABC_SHA3_512).subarray(0, 32), digestOffset);
  assert.equal(parseOpenTimestampProof(normalized).stampedDigestHex, ABC_SHA3_512.slice(0, 64));
  await assert.rejects(
    () => resolveOpenTimestampTarget({
      signatures: [{ bytes: message, id: 'sig:abc' }],
      timestampBytes: normalized,
      timestampName: 'sha3-substitution.ots',
    }),
    /does not match any detached signature/,
  );

  const wrongOperation = proof.slice();
  wrongOperation[digestOffset - 1] = 0x05;
  assert.throws(() => parseOpenTimestampProof(wrongOperation), /expected SHA-256/);
});

test('Stellar SEP-53 adapter preserves exact SHA-256/SHA3-512 lanes without substitution', async () => {
  const message = textBytes('abc');
  const fixture = await buildStellarSignatureFixture(message);
  const document = JSON.parse(new TextDecoder().decode(fixture.bytes));
  assert.deepEqual(document.hashes, [
    { alg: 'SHA-256', hex: ABC_SHA256 },
    { alg: 'SHA3-512', hex: ABC_SHA3_512 },
  ]);
  const verified = await verifyStellarSigAgainstBytes({
    expectedSigner: fixture.signer,
    messageBytes: message,
    sigJsonBytes: fixture.bytes,
  });
  assert.equal(verified.ok, true);
  assert.equal(verified.externallyPinned, true);

  const normalized = structuredClone(document);
  normalized.hashes[0].hex = ABC_SHA3_512.slice(0, 64);
  const rejected = await verifyStellarSigAgainstBytes({
    expectedSigner: fixture.signer,
    messageBytes: message,
    sigJsonBytes: new TextEncoder().encode(JSON.stringify(normalized)),
  });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.error, 'Digest mismatch for SHA-256');
});

test('Stellar signed-XDR adapter binds declared hash entries to exact ManageData bytes', async () => {
  const message = textBytes('abc');
  const fixture = await buildStellarXdrSignatureFixture(message);
  const document = JSON.parse(new TextDecoder().decode(fixture.bytes));
  assert.deepEqual(document.manageData.entries, [
    { alg: 'SHA-256', digestHex: ABC_SHA256, name: 'ws.sha256' },
    { alg: 'SHA3-512', digestHex: ABC_SHA3_512, name: 'ws.sha3-512' },
  ]);
  const verified = await verifyStellarSigAgainstBytes({
    expectedSigner: fixture.signer,
    messageBytes: message,
    sigJsonBytes: fixture.bytes,
  });
  assert.equal(verified.ok, true);

  const substituted = structuredClone(document);
  substituted.manageData.entries[0].alg = 'SHA3-512';
  const rejected = await verifyStellarSigAgainstBytes({
    expectedSigner: fixture.signer,
    messageBytes: message,
    sigJsonBytes: new TextEncoder().encode(JSON.stringify(substituted)),
  });
  assert.equal(rejected.ok, false);
  assert.match(rejected.error, /name\/alg mismatch/);
});
