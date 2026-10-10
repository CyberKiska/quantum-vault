import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fingerprintExploratoryV3PublicKeyReference } from '../../src/core/cli/lib/v3-key-fingerprint.js';
import { V3_CORE_DIGEST_ALGORITHM_ID } from '../../src/core/crypto/constants.js';

const reference = (overrides = {}) => ({ digestAlgorithm: V3_CORE_DIGEST_ALGORITHM_ID, objectType: 'public-key',
  digestValue: `00112233445566778899aabbccddeeff${'0'.repeat(96)}`, ...overrides });

test('the fingerprint is the first 128 bits of the key reference digest in eight groups of four', () => {
  assert.equal(fingerprintExploratoryV3PublicKeyReference(reference()), '0011-2233-4455-6677-8899-aabb-ccdd-eeff');
  assert.match(fingerprintExploratoryV3PublicKeyReference(reference({ digestValue: 'ab'.repeat(64) })), /^([0-9a-f]{4}-){7}[0-9a-f]{4}$/u);
});

test('only a well-formed public key reference has a fingerprint', () => {
  assert.throws(() => fingerprintExploratoryV3PublicKeyReference(reference({ objectType: 'custody-cohort' })), /public key reference required/u);
  for (const bad of [null, undefined, 'x', {}, reference({ digestValue: 'AB'.repeat(64) }), reference({ digestValue: 'ab'.repeat(63) }),
    reference({ digestAlgorithm: 'other' }), { ...reference(), extra: 1 }]) {
    assert.throws(() => fingerprintExploratoryV3PublicKeyReference(bad));
  }
});
