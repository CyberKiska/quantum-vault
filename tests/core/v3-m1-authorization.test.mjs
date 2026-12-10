import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { v3G0AuthorityKeyRecord } from '../../scripts/lib/v3-g0-approval.mjs';
import { frameSuccessorClaims, verifySuccessorDecision } from '../../scripts/lib/v3-m1-authorization.mjs';

const digest = value => createHash('sha3-512').update(canonical(value)).digest('hex');
test('successor authorization requires distinct current authorities and the exact original checkpoint, previous receipt and task', () => {
  const principals = ['decision-owner', 'independent-reviewer'].map((role, i) => {
    const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-87');
    return { role, id: 'principal:fixture-' + i, key: v3G0AuthorityKeyRecord({ publicKey }), privateKey };
  });
  const policy = { format: 'quantum-vault-v3-m1-change-set-authority/v1', policySequence: 1,
    principals: principals.map(({ id, role, key }) => ({ id, roles: [role], keys: [key] })),
    quorum: { decisionOwners: 1, independentReviewers: 1 } };
  const policyDigest = digest(policy), checkpointDigest = '1'.repeat(128), previousDigest = '2'.repeat(128);
  const proposal = { taskId: 'M1', changedPaths: ['bin/tool'] };
  const opts = { policy, policyDigest, checkpointDigest, previousDigest, step: 2, proposal };
  const envelopes = principals.map(({ id, role, key, privateKey }) => {
    const claims = { policyDigest, checkpointDigest, previousDigest, step: 2, proposalDigest: digest(proposal),
      principal: id, role, keyId: key.keyId };
    return { principal: id, role, keyId: key.keyId, signature: sign(null, frameSuccessorClaims(claims), privateKey).toString('base64') };
  });
  const receipt = verifySuccessorDecision({ ...opts, envelopes });
  assert.match(receipt, /^[0-9a-f]{128}$/);
  assert.equal(receipt, verifySuccessorDecision({ ...opts, envelopes: [...envelopes].reverse() }));
  for (const patch of [{ previousDigest: checkpointDigest }, { checkpointDigest: previousDigest }, { step: 3 },
    { proposal: { ...proposal, taskId: 'M2' } }, { policyDigest: checkpointDigest },
    { envelopes: [envelopes[0], envelopes[0]] }, { envelopes: [envelopes[1]] },
    { envelopes: [{ ...envelopes[0], signature: envelopes[1].signature }, envelopes[1]] }]) {
    assert.throws(() => verifySuccessorDecision({ ...opts, envelopes, ...patch }));
  }
  const revoked = structuredClone(policy);
  revoked.principals[1].keys[0].status = 'revoked';
  assert.throws(() => verifySuccessorDecision({ ...opts, policy: revoked, policyDigest: digest(revoked), envelopes }));
});
