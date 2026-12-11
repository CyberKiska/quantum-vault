import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import test from 'node:test';
import {
  V3_G0_APPROVAL_CLAIMS_FORMAT,
  V3_G0_APPROVAL_REPORT_FORMAT,
  V3_G0_APPROVAL_REPORT_PROFILE,
  V3_G0_AUTHORITY_POLICY_FORMAT,
  V3_G0_AUTHORITY_POLICY_PROFILE,
  createV3G0ApprovalEnvelope,
  assertV3G0AuthorizationReportStructure,
  assertV3G0CryptographicallyVerifiedAuthorizationReport,
  v3G0AuthorityKeyRecord,
  verifyV3G0ApprovalSet,
  verifyV3G0PolicyRecord,
} from '../../scripts/lib/v3-g0-approval.mjs';
import {
  V3_M1_DELTA_POLICY,
  V3_M1_DELTA_POLICY_DIGEST,
  V3_M1_PROTECTED_ROOTS,
  assertV3G0TransitionContextEquals,
  verifyV3G0TransitionContext,
} from '../../scripts/lib/v3-g0-transition.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

const SUBJECT = '1'.repeat(128);
const DISPOSITION = '2'.repeat(128);
const TRANSITION_CONTEXT = Object.freeze({
  acceptanceSnapshotDigest: '3'.repeat(128),
  groundworkBaselineDigest: '3'.repeat(128),
  m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST,
  preauthorizationReadinessDigest: '4'.repeat(128),
  privateReviewPacketDigest: '5'.repeat(128),
  successorPhase: 'm1-implementation',
});

function sha3Json(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function frameApprovalClaimsWithDomain(claims, version) {
  const domain = new TextEncoder().encode(`QuantumVault\0G0-approval\0ML-DSA-87\0${version}\0`);
  const claimsBytes = canonicalizeJsonToBytes(claims);
  const length = new Uint8Array(8);
  new DataView(length.buffer).setBigUint64(0, BigInt(claimsBytes.length), false);
  const framed = new Uint8Array(domain.length + length.length + claimsBytes.length);
  framed.set(domain, 0);
  framed.set(length, domain.length);
  framed.set(claimsBytes, domain.length + length.length);
  return framed;
}

function verificationInput(
  policy,
  envelopes,
  expectedTransitionContext = TRANSITION_CONTEXT,
  expectedAuthorityPolicyDigest = sha3Json(policy),
) {
  return {
    dispositionDigest: DISPOSITION,
    envelopes,
    expectedAuthorityPolicyDigest,
    expectedTransitionContext,
    policy,
    subjectReviewRevisionDigest: SUBJECT,
  };
}

function setup({ selfReviewer = false, revokedReviewer = false } = {}) {
  const identities = [
    ['principal:automated-decision-owner', ['decision-owner']],
    ['principal:technical-reviewer-a', selfReviewer ? ['decision-owner', 'independent-reviewer'] : ['independent-reviewer']],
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
  function claims(identity, role, overrides = {}) {
    return {
      authorityPolicySha3_512: policyDigest,
      decision: 'accept-g0-disabled',
      dispositionDigest: DISPOSITION,
      format: V3_G0_APPROVAL_CLAIMS_FORMAT,
      gate: 'G0',
      policySequence: 7,
      principal: identity.id,
      purpose: 'Quantum Vault v3 G0 technical authorization',
      role,
      subjectReviewRevisionDigest: SUBJECT,
      transitionContext: structuredClone(TRANSITION_CONTEXT),
      ...overrides,
    };
  }
  function envelope(identity, role, overrides = {}, signing = {}) {
    const principal = policy.principals.find((entry) => entry.id === identity.id);
    return createV3G0ApprovalEnvelope({
      claims: claims(identity, role, overrides),
      keyId: signing.keyId ?? principal.keys[0].keyId,
      privateKey: signing.privateKey ?? identity.privateKey,
    });
  }
  return { claims, envelope, identities, policy };
}

function approvalSet(context = setup()) {
  return [
    context.envelope(context.identities[0], 'decision-owner'),
    context.envelope(context.identities[1], 'independent-reviewer'),
    context.envelope(context.identities[2], 'independent-reviewer'),
  ];
}

test('authority key identifiers bind exactly one canonical public-key encoding', () => {
  const { policy } = setup();
  assert.doesNotThrow(() => verifyV3G0PolicyRecord(policy));
  const changed = structuredClone(policy);
  const key = changed.principals[0].keys[0];
  const extraData = Buffer.concat([Buffer.from(key.publicKeyValue, 'base64'), Buffer.alloc(1)]);
  key.publicKeyValue = extraData.toString('base64');
  key.keyId = 'QV-KEYID-SHA3-512:' + createHash('sha3-512').update(extraData).digest('hex');
  assert.throws(() => verifyV3G0PolicyRecord(changed));
});

test('deployment-local ML-DSA policy verifies automated and technical principals for one exact transition', () => {
  const context = setup();
  const report = verifyV3G0ApprovalSet(verificationInput(context.policy, approvalSet(context)));
  assert.equal(report.result, 'verified-authorized');
  assert.deepEqual(report.transitionContext, TRANSITION_CONTEXT);
  assert.equal(report.verifiedReceipts.length, 3);
  assert.deepEqual(report.verifiedReceipts.map((entry) => entry.role), [
    'decision-owner', 'independent-reviewer', 'independent-reviewer',
  ]);
  assert.deepEqual(assertV3G0AuthorizationReportStructure(report), { receipts: 3 });
  assert.equal(assertV3G0CryptographicallyVerifiedAuthorizationReport(report), true);
  assert(Object.isFrozen(report));
});

test('authorization report is a coherent exact-shape v3 artifact and rejects legacy replay', () => {
  const context = setup();
  const report = verifyV3G0ApprovalSet(verificationInput(context.policy, approvalSet(context)));
  assert.equal(report.format, V3_G0_APPROVAL_REPORT_FORMAT);
  assert.equal(report.profile, V3_G0_APPROVAL_REPORT_PROFILE);
  for (const version of ['v1', 'v2']) {
    const legacy = structuredClone(report);
    legacy.format = `quantum-vault-v3-g0-authorization-verification-report/${version}`;
    legacy.profile = `QV-G0-AUTHORIZATION-REPORT-JCS-${version}`;
    assert.throws(() => assertV3G0AuthorizationReportStructure(legacy), /format\/profile mismatch/);
  }
  const extended = structuredClone(report);
  extended.comment = 'unauthenticated interpretation';
  assert.throws(() => assertV3G0AuthorizationReportStructure(extended), /member set mismatch/);
  const fabricated = structuredClone(report);
  assert.deepEqual(assertV3G0AuthorizationReportStructure(fabricated), { receipts: 3 });
  assert.throws(
    () => assertV3G0CryptographicallyVerifiedAuthorizationReport(fabricated),
    /not produced by cryptographic policy\/signature verification/,
  );
});

test('approval verification rejects subject, disposition, policy, and policy-sequence substitution', () => {
  const context = setup();
  for (const [override, pattern] of [
    [{ subjectReviewRevisionDigest: '6'.repeat(128) }, /different review subject/],
    [{ dispositionDigest: '7'.repeat(128) }, /different disposition/],
    [{ authorityPolicySha3_512: '8'.repeat(128) }, /different authority policy/],
    [{ policySequence: 8 }, /policy sequence differs/],
  ]) {
    const envelopes = [
      context.envelope(context.identities[0], 'decision-owner', override),
      context.envelope(context.identities[1], 'independent-reviewer'),
      context.envelope(context.identities[2], 'independent-reviewer'),
    ];
    assert.throws(() => verifyV3G0ApprovalSet(verificationInput(context.policy, envelopes)), pattern);
  }
});

test('approval verification requires an independently supplied authority-policy digest', () => {
  const context = setup();
  const envelopes = approvalSet(context);
  assert.throws(
    () => verifyV3G0ApprovalSet({
      ...verificationInput(context.policy, envelopes),
      expectedAuthorityPolicyDigest: undefined,
    }),
    /independently supplied authority policy digest is invalid/,
  );
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(
      context.policy,
      envelopes,
      TRANSITION_CONTEXT,
      'a'.repeat(128),
    )),
    /differs from independently supplied digest/,
  );
});

test('approval verification exact-checks every evidence digest in the transition context', () => {
  const context = setup();
  const envelopes = approvalSet(context);
  for (const [member, value, pattern] of [
    ['groundworkBaselineDigest', '6'.repeat(128), /different groundwork baseline/],
    ['privateReviewPacketDigest', '7'.repeat(128), /different private review packet/],
    ['preauthorizationReadinessDigest', '8'.repeat(128), /different preauthorization-readiness report/],
    ['acceptanceSnapshotDigest', '9'.repeat(128), /different verifier-owned acceptance snapshot/],
  ]) {
    const expectedTransitionContext = { ...TRANSITION_CONTEXT, [member]: value };
    assert.throws(
      () => verifyV3G0ApprovalSet(verificationInput(context.policy, envelopes, expectedTransitionContext)),
      pattern,
    );
  }
});

test('approval creation rejects substituted successor, delta policy, legacy context, and malformed digests', () => {
  const context = setup();
  for (const [member, value, pattern] of [
    ['successorPhase', 'm2-conformance', /successor phase mismatch/],
    ['m1DeltaPolicyDigest', '6'.repeat(128), /M1 delta-policy digest mismatch/],
    ['privateReviewPacketDigest', 'ABC', /private review packet SHA3-512 digest is invalid/],
  ]) {
    assert.throws(
      () => context.envelope(context.identities[0], 'decision-owner', {
        transitionContext: { ...TRANSITION_CONTEXT, [member]: value },
      }),
      pattern,
    );
  }

  for (const legacyMember of ['checkpointSequence', 'predecessorCheckpointDigest', 'zeroImplementationRootsAtAcceptance']) {
    assert.throws(
      () => context.envelope(context.identities[0], 'decision-owner', {
        transitionContext: { ...TRANSITION_CONTEXT, [legacyMember]: legacyMember === 'checkpointSequence' ? 0 : null },
      }),
      /transition context member set mismatch/,
    );
  }
});

test('M1 delta policy protects every root and grants no mutation authority at G0', () => {
  assert.deepEqual(V3_M1_PROTECTED_ROOTS, [
    'docs/schema/corpus/v3/vectors',
    'rust/qv-verify',
    'src/core/crypto/v3',
  ]);
  assert.deepEqual(V3_M1_DELTA_POLICY.protectedRoots, V3_M1_PROTECTED_ROOTS);
  assert.equal(V3_M1_DELTA_POLICY.predecessorEvidence.immutabilityTarget, 'content-addressed-groundwork-baseline-evidence');
  assert.equal(V3_M1_DELTA_POLICY.changeSetAuthorization.defaultDecision, 'deny');
  assert.equal(V3_M1_DELTA_POLICY.changeSetAuthorization.g0GrantsMutationAuthority, false);
  assert.equal(
    V3_M1_DELTA_POLICY.changeSetAuthorization.requirement,
    'later-task-scoped-exact-change-set-authorization',
  );
  assert(Object.isFrozen(V3_M1_DELTA_POLICY));
  assert(Object.isFrozen(V3_M1_DELTA_POLICY.changeSetAuthorization));
});

test('transition verifier exact-checks shape and all comparison members', () => {
  assert.equal(verifyV3G0TransitionContext(TRANSITION_CONTEXT), TRANSITION_CONTEXT);
  assert.equal(
    assertV3G0TransitionContextEquals(TRANSITION_CONTEXT, structuredClone(TRANSITION_CONTEXT)),
    true,
  );
  assert.throws(
    () => verifyV3G0TransitionContext({ ...TRANSITION_CONTEXT, checkpointSequence: 0 }),
    /member set mismatch/,
  );
  assert.throws(
    () => assertV3G0TransitionContextEquals(
      TRANSITION_CONTEXT,
      { ...TRANSITION_CONTEXT, privateReviewPacketDigest: 'a'.repeat(128) },
    ),
    /different private review packet/,
  );
});

test('approval verification rejects signature, algorithm, unknown-field, and every legacy envelope component', () => {
  const context = setup();
  const valid = approvalSet(context);
  const signatureMutation = structuredClone(valid);
  const signatureBytes = Buffer.from(signatureMutation[0].signature.value, 'base64');
  signatureBytes[0] ^= 1;
  signatureMutation[0].signature.value = signatureBytes.toString('base64');
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(context.policy, signatureMutation)),
    /invalid G0 approval signature/,
  );

  const algorithmMutation = structuredClone(valid);
  algorithmMutation[0].signature.algorithm = 'ML-DSA-65';
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(context.policy, algorithmMutation)),
    /signature profile mismatch/,
  );

  const shapeMutation = structuredClone(valid);
  shapeMutation[0].claims.transitionContext.comment = 'accept';
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(context.policy, shapeMutation)),
    /transition context member set mismatch/,
  );

  for (const version of ['v1', 'v2']) {
    const legacyEnvelope = structuredClone(valid);
    legacyEnvelope[0].format = `quantum-vault-v3-g0-approval-envelope/${version}`;
    assert.throws(
      () => verifyV3G0ApprovalSet(verificationInput(context.policy, legacyEnvelope)),
      /envelope format mismatch/,
    );

    assert.throws(
      () => context.envelope(context.identities[0], 'decision-owner', {
        format: `quantum-vault-v3-g0-approval-claims/${version}`,
      }),
      /claims format mismatch/,
    );

    const legacyProfile = structuredClone(valid);
    legacyProfile[0].signature.profile = `QV-G0-APPROVAL-ML-DSA-87-${version}`;
    assert.throws(
      () => verifyV3G0ApprovalSet(verificationInput(context.policy, legacyProfile)),
      /signature profile mismatch/,
    );

    const legacyDomain = structuredClone(valid);
    legacyDomain[0].signature.value = cryptoSign(
      null,
      frameApprovalClaimsWithDomain(legacyDomain[0].claims, version),
      context.identities[0].privateKey,
    ).toString('base64');
    assert.throws(
      () => verifyV3G0ApprovalSet(verificationInput(context.policy, legacyDomain)),
      /invalid G0 approval signature/,
    );
  }
});

test('approval envelope creation rejects a key ID from a different ML-DSA private key', () => {
  const context = setup();
  assert.throws(
    () => context.envelope(context.identities[0], 'decision-owner', {}, {
      privateKey: context.identities[1].privateKey,
    }),
    /key ID does not match the supplied private key/,
  );
});

test('approval verification rejects replay, missing quorum, self-review, and revoked keys', () => {
  const ordinary = setup();
  const owner = ordinary.envelope(ordinary.identities[0], 'decision-owner');
  const reviewer = ordinary.envelope(ordinary.identities[1], 'independent-reviewer');
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(ordinary.policy, [owner, reviewer, structuredClone(reviewer)])),
    /duplicate G0 approval/,
  );
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(ordinary.policy, [owner, reviewer])),
    /reviewer quorum is not met/,
  );

  const self = setup({ selfReviewer: true });
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(self.policy, [
      self.envelope(self.identities[0], 'decision-owner'),
      self.envelope(self.identities[0], 'independent-reviewer'),
      self.envelope(self.identities[2], 'independent-reviewer'),
    ])),
    /cannot self-review G0/,
  );

  const revoked = setup({ revokedReviewer: true });
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(revoked.policy, [
      revoked.envelope(revoked.identities[0], 'decision-owner'),
      revoked.envelope(revoked.identities[1], 'independent-reviewer'),
      revoked.envelope(revoked.identities[2], 'independent-reviewer'),
    ])),
    /not active for approval sequence/,
  );
});

test('authority policy rejects key-ID substitution, noncanonical base64, and legacy policy replay', () => {
  const context = setup();
  const envelopes = approvalSet(context);
  const keyIdMutation = structuredClone(context.policy);
  keyIdMutation.principals[0].keys[0].keyId = `QV-KEYID-SHA3-512:${'9'.repeat(128)}`;
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(keyIdMutation, envelopes)),
    /does not bind its SPKI bytes/,
  );
  const base64Mutation = structuredClone(context.policy);
  base64Mutation.principals[0].keys[0].publicKeyValue = `${base64Mutation.principals[0].keys[0].publicKeyValue}\n`;
  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(base64Mutation, envelopes)),
    /not canonical base64/,
  );
  for (const version of ['v1', 'v2']) {
    const legacyMutation = structuredClone(context.policy);
    legacyMutation.format = `quantum-vault-v3-g0-authority-policy/${version}`;
    legacyMutation.profile = `QV-G0-LOCAL-AUTHORITY-POLICY-${version}`;
    assert.throws(
      () => verifyV3G0ApprovalSet(verificationInput(legacyMutation, envelopes)),
      /policy format\/profile mismatch/,
    );
  }
});

test('approval verification snapshots accessor-backed claims once before validation', () => {
  const context = setup();
  const signedDisposition = 'a'.repeat(128);
  const hostileEnvelope = context.envelope(
    context.identities[0],
    'decision-owner',
    { dispositionDigest: signedDisposition },
  );
  const stableClaims = hostileEnvelope.claims;
  let dispositionReads = 0;
  const hostileClaims = { ...stableClaims };
  Object.defineProperty(hostileClaims, 'dispositionDigest', {
    enumerable: true,
    get() {
      dispositionReads += 1;
      if (dispositionReads === 1) return signedDisposition;
      if (dispositionReads === 2) return DISPOSITION;
      return signedDisposition;
    },
  });
  hostileEnvelope.claims = hostileClaims;

  assert.throws(
    () => verifyV3G0ApprovalSet(verificationInput(context.policy, [
      hostileEnvelope,
      context.envelope(context.identities[1], 'independent-reviewer'),
      context.envelope(context.identities[2], 'independent-reviewer'),
    ])),
    /binds a different disposition/,
  );
  assert.equal(dispositionReads, 1);
});

test('approval creation signs one immutable snapshot of accessor-backed claims', () => {
  const context = setup();
  const expectedClaims = context.claims(context.identities[0], 'decision-owner');
  let dispositionReads = 0;
  const accessorClaims = { ...expectedClaims };
  Object.defineProperty(accessorClaims, 'dispositionDigest', {
    enumerable: true,
    get() {
      dispositionReads += 1;
      return dispositionReads === 1 ? DISPOSITION : 'b'.repeat(128);
    },
  });
  const principal = context.policy.principals.find((entry) => entry.id === context.identities[0].id);
  const envelope = createV3G0ApprovalEnvelope({
    claims: accessorClaims,
    keyId: principal.keys[0].keyId,
    privateKey: context.identities[0].privateKey,
  });
  assert.equal(dispositionReads, 1);
  assert.equal(envelope.claims.dispositionDigest, DISPOSITION);
  assert.doesNotThrow(() => verifyV3G0ApprovalSet(verificationInput(context.policy, [
    envelope,
    context.envelope(context.identities[1], 'independent-reviewer'),
    context.envelope(context.identities[2], 'independent-reviewer'),
  ])));
});
