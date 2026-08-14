import assert from 'node:assert/strict';
import test from 'node:test';

import { evaluateSuccessorArchivePolicy } from '../../src/core/crypto/qcont/restore-policy.js';

test('restore policy evaluation stays pure and distinguishes validity from external authorization', () => {
  const unpinned = evaluateSuccessorArchivePolicy(
    { level: 'any-signature', minValidSignatures: 1 },
    { counts: { cryptographicallyValidArchiveApproval: 1, policyEligibleArchiveApproval: 0 } },
  );
  assert.equal(unpinned.satisfied, false);
  assert.match(unpinned.reason, /external signer pin/);

  const strong = evaluateSuccessorArchivePolicy(
    { level: 'strong-pq-signature', minValidSignatures: 1 },
    { counts: {
      cryptographicallyValidArchiveApproval: 1,
      policyEligibleArchiveApproval: 1,
      policyEligibleArchiveApprovalStrongPq: 1,
    } },
  );
  assert.equal(strong.satisfied, true);
  assert.deepEqual(strong.deficits, { missingArchiveApprovals: 0, missingStrongPqApprovals: 0 });
});
