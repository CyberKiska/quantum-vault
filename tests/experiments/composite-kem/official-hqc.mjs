// Standalone research only. File descriptor 3 must hold the pinned public HQC-5 response file.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { fstatSync, readFileSync } from 'node:fs';
import { fixture, nativeKmac, nobleKmac } from './generate.mjs';
import { combineCandidateKem, compositeRecipientRef, COMPOSITE_KEM_SUITE } from '../../../src/core/crypto/v3/kem-combiner.js';

assert.equal(process.version, 'v26.14.0');
assert.equal(process.versions.openssl, '3.5.9');
const supplied = fstatSync(3);
assert.ok(supplied.isFile());
assert.equal(supplied.size, 4_358_399);
const response = readFileSync(3);
assert.equal(response.length, 4_358_399);
assert.equal(createHash('sha256').update(response).digest('hex'),
  'e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb');
const { base, digestProvider } = await fixture();
const digest = createHash('sha3-512');
const rows = response.toString('ascii').split(/\n\s*\n/).filter(row => row.includes('count = '));
assert.equal(rows.length, 100);
for (const [index, row] of rows.entries()) {
  const fields = Object.fromEntries(row.trim().split('\n').map(line => line.split(' = ')));
  assert.equal(Number(fields.count), index);
  const hqcKey = Buffer.from(fields.pk, 'hex');
  const input = { ...base, hqcKey, hqcSecret: Buffer.from(fields.ss, 'hex'), hqcCiphertext: Buffer.from(fields.ct, 'hex'),
    context: { ...base.context, recipientKeyRef: compositeRecipientRef(base.mlKey, hqcKey, digestProvider) } };
  const combine = (components, kmac256) => combineCandidateKem(COMPOSITE_KEM_SUITE, components, { digestProvider, kmac256 });
  const value = await combine(input, nativeKmac);
  assert.deepEqual(await combine(input, nobleKmac), value);
  digest.update(value);
  const otherSalt = input.context.carrierSalt.slice();
  otherSalt[0] ^= 1;
  assert.notDeepEqual(await combine({ ...input, context: { ...input.context, carrierSalt: otherSalt } }, nativeKmac), value);
}
const aggregate = digest.digest('hex');
assert.equal(aggregate, '333919c30a08d4c332c52ee03c3c3994ebb5cc70b3dc0a35edc191a6449491a'
  + '485db5587e4bcb4b4d4e1c4399b65d9003e4a8d3fe92426b196f162c0d079402a');
console.log('HQC-5 official inputs:', rows.length, 'KMAC providers: 2; changed-context controls:', rows.length, 'SHA3-512:', aggregate);
