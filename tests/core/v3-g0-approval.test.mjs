import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import {
  V3_G0_AUTHORITY_POLICY_FORMAT,
  V3_G0_AUTHORITY_POLICY_PROFILE,
  createV3G0ApprovalEnvelope,
  v3G0AuthorityKeyRecord,
  verifyV3G0ApprovalSet,
} from '../../scripts/lib/v3-g0-approval.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import { createHash } from 'node:crypto';

const SUBJECT = '1'.repeat(128);
const DISPOSITION = '2'.repeat(128);

function sha3Json(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function setup({ selfReviewer = false, revokedReviewer = false } = {}) {
  const identities = [
    ['principal:automated-decision-owner', ['decision-owner']],
    ['principal:automated-reviewer-a', selfReviewer ? ['decision-owner', 'independent-reviewer'] : ['independent-reviewer']],
    ['principal:automated-reviewer-b', ['independent-reviewer']],
  ].map(([id, roles]) => {
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-87');
    return { id, privateKey, publicKey, roles };
  });
  if (selfReviewer) identities[0].roles = ['decision-owner', 'independent-reviewer'];
  const policy = {
    format: V3_G0_AUTHORITY_POLICY_FORMAT,
    gate: 'G0',
    policySequence: 7,
    principals: identities.map((identity, index) => ({
      id: identity.id,
      keys: [v3G0AuthorityKeyRecord({
        publicKey: identity.publicKey,
        status: revokedReviewer && index === 1 ? 'revoked' : 'active',
        validFromSequence: 7,
        validThroughSequence: null,
      })],
      roles: [...identity.roles].sort(),
    })).sort((left, right) => left.id < right.id ? -1 : 1),
    profile: V3_G0_AUTHORITY_POLICY_PROFILE,
    quorum: { decisionOwners: 1, independentReviewers: 2 },
    status: 'active',
  };
  const policyDigest = sha3Json(policy);
  function envelope(identity, role, overrides = {}) {
    const principal = policy.principals.find((entry) => entry.id === identity.id);
    return createV3G0ApprovalEnvelope({
      claims: {
        authorityPolicySha3_512: policyDigest,
        decision: 'accept-g0-disabled',
        dispositionDigest: DISPOSITION,
        format: 'quantum-vault-v3-g0-approval-claims/v1',
        gate: 'G0',
        principal: identity.id,
        purpose: 'Quantum Vault v3 G0 technical authorization',
        role,
        sequence: 7,
        subjectReviewRevisionDigest: SUBJECT,
        ...overrides,
      },
      keyId: principal.keys[0].keyId,
      privateKey: identity.privateKey,
    });
  }
  return { envelope, identities, policy };
}

test('deployment-local ML-DSA policy verifies one owner and two independent technical reviewers', () => {
  const { envelope, identities, policy } = setup();
  const envelopes = [
    envelope(identities[0], 'decision-owner'),
    envelope(identities[1], 'independent-reviewer'),
    envelope(identities[2], 'independent-reviewer'),
  ];
  const report = verifyV3G0ApprovalSet({
    policy,
    envelopes,
    subjectReviewRevisionDigest: SUBJECT,
    dispositionDigest: DISPOSITION,
  });
  assert.equal(report.result, 'verified-authorized');
  assert.equal(report.verifiedReceipts.length, 3);
  assert.deepEqual(report.verifiedReceipts.map((entry) => entry.role), [
    'decision-owner', 'independent-reviewer', 'independent-reviewer',
  ]);
});

test('approval verification rejects subject, disposition, policy, and sequence substitution', () => {
  for (const [override, pattern] of [
    [{ subjectReviewRevisionDigest: '3'.repeat(128) }, /different review subject/],
    [{ dispositionDigest: '4'.repeat(128) }, /different disposition/],
    [{ authorityPolicySha3_512: '5'.repeat(128) }, /different authority policy/],
    [{ sequence: 8 }, /sequence differs/],
  ]) {
    const { envelope, identities, policy } = setup();
    const envelopes = [
      envelope(identities[0], 'decision-owner', override),
      envelope(identities[1], 'independent-reviewer'),
      envelope(identities[2], 'independent-reviewer'),
    ];
    assert.throws(
      () => verifyV3G0ApprovalSet({ policy, envelopes, subjectReviewRevisionDigest: SUBJECT, dispositionDigest: DISPOSITION }),
      pattern,
    );
  }
});

test('approval verification rejects signature, public-key, algorithm, and unknown-field mutation', () => {
  const { envelope, identities, policy } = setup();
  const valid = [
    envelope(identities[0], 'decision-owner'),
    envelope(identities[1], 'independent-reviewer'),
    envelope(identities[2], 'independent-reviewer'),
  ];
  const signatureMutation = structuredClone(valid);
  const signatureBytes = Buffer.from(signatureMutation[0].signature.value, 'base64');
  signatureBytes[0] ^= 1;
  signatureMutation[0].signature.value = signatureBytes.toString('base64');
  assert.throws(
    () => verifyV3G0ApprovalSet({ policy, envelopes: signatureMutation, subjectReviewRevisionDigest: SUBJECT, dispositionDigest: DISPOSITION }),
    /invalid G0 approval signature/,
  );

  const algorithmMutation = structuredClone(valid);
  algorithmMutation[0].signature.algorithm = 'ML-DSA-65';
  assert.throws(
    () => verifyV3G0ApprovalSet({ policy, envelopes: algorithmMutation, subjectReviewRevisionDigest: SUBJECT, dispositionDigest: DISPOSITION }),
    /signature profile mismatch/,
  );

  const shapeMutation = structuredClone(valid);
  shapeMutation[0].claims.comment = 'accept';
  assert.throws(
    () => verifyV3G0ApprovalSet({ policy, envelopes: shapeMutation, subjectReviewRevisionDigest: SUBJECT, dispositionDigest: DISPOSITION }),
    /claims member set mismatch/,
  );
});

test('approval verification rejects replay, missing quorum, self-review, and revoked keys', () => {
  const ordinary = setup();
  const owner = ordinary.envelope(ordinary.identities[0], 'decision-owner');
  const reviewer = ordinary.envelope(ordinary.identities[1], 'independent-reviewer');
  assert.throws(
    () => verifyV3G0ApprovalSet({
      policy: ordinary.policy,
      envelopes: [owner, reviewer, structuredClone(reviewer)],
      subjectReviewRevisionDigest: SUBJECT,
      dispositionDigest: DISPOSITION,
    }),
    /duplicate G0 approval/,
  );
  assert.throws(
    () => verifyV3G0ApprovalSet({
      policy: ordinary.policy,
      envelopes: [owner, reviewer],
      subjectReviewRevisionDigest: SUBJECT,
      dispositionDigest: DISPOSITION,
    }),
    /reviewer quorum is not met/,
  );

  const self = setup({ selfReviewer: true });
  assert.throws(
    () => verifyV3G0ApprovalSet({
      policy: self.policy,
      envelopes: [
        self.envelope(self.identities[0], 'decision-owner'),
        self.envelope(self.identities[0], 'independent-reviewer'),
        self.envelope(self.identities[2], 'independent-reviewer'),
      ],
      subjectReviewRevisionDigest: SUBJECT,
      dispositionDigest: DISPOSITION,
    }),
    /cannot self-review G0/,
  );

  const revoked = setup({ revokedReviewer: true });
  assert.throws(
    () => verifyV3G0ApprovalSet({
      policy: revoked.policy,
      envelopes: [
        revoked.envelope(revoked.identities[0], 'decision-owner'),
        revoked.envelope(revoked.identities[1], 'independent-reviewer'),
        revoked.envelope(revoked.identities[2], 'independent-reviewer'),
      ],
      subjectReviewRevisionDigest: SUBJECT,
      dispositionDigest: DISPOSITION,
    }),
    /not active for approval sequence/,
  );
});

test('authority policy rejects key-ID substitution and noncanonical base64', () => {
  const { envelope, identities, policy } = setup();
  const envelopes = [
    envelope(identities[0], 'decision-owner'),
    envelope(identities[1], 'independent-reviewer'),
    envelope(identities[2], 'independent-reviewer'),
  ];
  const keyIdMutation = structuredClone(policy);
  keyIdMutation.principals[0].keys[0].keyId = `QV-KEYID-SHA3-512:${'9'.repeat(128)}`;
  assert.throws(
    () => verifyV3G0ApprovalSet({ policy: keyIdMutation, envelopes, subjectReviewRevisionDigest: SUBJECT, dispositionDigest: DISPOSITION }),
    /does not bind its SPKI bytes/,
  );
  const base64Mutation = structuredClone(policy);
  base64Mutation.principals[0].keys[0].publicKeyValue = `${base64Mutation.principals[0].keys[0].publicKeyValue}\n`;
  assert.throws(
    () => verifyV3G0ApprovalSet({ policy: base64Mutation, envelopes, subjectReviewRevisionDigest: SUBJECT, dispositionDigest: DISPOSITION }),
    /not canonical base64/,
  );
});
