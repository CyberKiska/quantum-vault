import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  V3_G0_APPROVAL_CLAIMS_FORMAT,
  V3_G0_AUTHORITY_POLICY_FORMAT,
  V3_G0_AUTHORITY_POLICY_PROFILE,
  createV3G0ApprovalEnvelope,
  v3G0AuthorityKeyRecord,
  verifyV3G0ApprovalSet,
} from '../../scripts/lib/v3-g0-approval.mjs';
import {
  V3_G0_READINESS_EVIDENCE_PROFILES,
  assertV3G0FinalReadinessReportStructure,
  assertV3G0PreauthorizationReadinessReportStructure,
  buildV3G0FinalReadinessReport,
  buildV3G0PreauthorizationReadinessReport,
  digestV3G0PreauthorizationReadinessReport,
  v3G0ReadinessContentReference,
} from '../../scripts/lib/v3-g0-readiness-core.mjs';
import {
  V3_G0_SUCCESSOR_PHASE,
  V3_M1_DELTA_POLICY_DIGEST,
} from '../../scripts/lib/v3-g0-transition.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

function clone(value) {
  return structuredClone(value);
}

function reference(profile, nibble) {
  return v3G0ReadinessContentReference(profile, nibble.repeat(128));
}

function evidenceRefs() {
  return {
    acceptanceSnapshot: reference(V3_G0_READINESS_EVIDENCE_PROFILES.acceptanceSnapshot, '1'),
    dispositionSnapshot: reference(V3_G0_READINESS_EVIDENCE_PROFILES.dispositionSnapshot, '2'),
    groundworkBaseline: reference(V3_G0_READINESS_EVIDENCE_PROFILES.groundworkBaseline, '3'),
    privateReviewPacket: reference(V3_G0_READINESS_EVIDENCE_PROFILES.privateReviewPacket, '4'),
    reviewRevision: reference(V3_G0_READINESS_EVIDENCE_PROFILES.reviewRevision, '5'),
  };
}

function preauthorization(blockers = []) {
  return buildV3G0PreauthorizationReadinessReport({
    blockers,
    evaluated: { activeCorePreimages: 20, adrs: 16, g0Findings: 5 },
    evidenceRefs: evidenceRefs(),
  });
}

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function verifiedAuthorizationReport(preauthorizationReport) {
  const ownerId = 'principal:readiness-owner';
  const reviewerId = 'principal:readiness-reviewer';
  const ownerKeys = generateKeyPairSync('ml-dsa-87');
  const reviewerKeys = generateKeyPairSync('ml-dsa-87');
  const ownerKey = v3G0AuthorityKeyRecord({ publicKey: ownerKeys.publicKey });
  const reviewerKey = v3G0AuthorityKeyRecord({ publicKey: reviewerKeys.publicKey });
  const policy = {
    format: V3_G0_AUTHORITY_POLICY_FORMAT,
    gate: 'G0',
    policySequence: 0,
    principals: [
      { id: ownerId, keys: [ownerKey], roles: ['decision-owner'] },
      { id: reviewerId, keys: [reviewerKey], roles: ['independent-reviewer'] },
    ],
    profile: V3_G0_AUTHORITY_POLICY_PROFILE,
    quorum: { decisionOwners: 1, independentReviewers: 1 },
    status: 'active',
  };
  const authorityPolicySha3_512 = digestJson(policy);
  const transitionContext = {
    acceptanceSnapshotDigest: preauthorizationReport.evidenceRefs.acceptanceSnapshot.digestValue,
    groundworkBaselineDigest: preauthorizationReport.evidenceRefs.groundworkBaseline.digestValue,
    m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST,
    preauthorizationReadinessDigest: digestV3G0PreauthorizationReadinessReport(preauthorizationReport),
    privateReviewPacketDigest: preauthorizationReport.evidenceRefs.privateReviewPacket.digestValue,
    successorPhase: V3_G0_SUCCESSOR_PHASE,
  };
  const claims = (principal, role) => ({
    authorityPolicySha3_512,
    decision: 'accept-g0-disabled',
    dispositionDigest: preauthorizationReport.evidenceRefs.dispositionSnapshot.digestValue,
    format: V3_G0_APPROVAL_CLAIMS_FORMAT,
    gate: 'G0',
    policySequence: 0,
    principal,
    purpose: 'Quantum Vault v3 G0 technical authorization',
    role,
    subjectReviewRevisionDigest: preauthorizationReport.evidenceRefs.reviewRevision.digestValue,
    transitionContext,
  });
  const envelopes = [
    createV3G0ApprovalEnvelope({
      claims: claims(ownerId, 'decision-owner'),
      keyId: ownerKey.keyId,
      privateKey: ownerKeys.privateKey,
    }),
    createV3G0ApprovalEnvelope({
      claims: claims(reviewerId, 'independent-reviewer'),
      keyId: reviewerKey.keyId,
      privateKey: reviewerKeys.privateKey,
    }),
  ];
  return verifyV3G0ApprovalSet({
    dispositionDigest: preauthorizationReport.evidenceRefs.dispositionSnapshot.digestValue,
    envelopes,
    expectedAuthorityPolicyDigest: authorityPolicySha3_512,
    expectedTransitionContext: transitionContext,
    policy,
    subjectReviewRevisionDigest: preauthorizationReport.evidenceRefs.reviewRevision.digestValue,
  });
}

test('canonical preauthorization cannot be forged ready while retaining a blocker', () => {
  const report = preauthorization([{
    code: 'G0_TEST_BLOCKER',
    message: 'fixture blocker',
    subjects: ['fixture'],
  }]);
  assert.equal(report.result, 'blocked');
  const forged = clone(report);
  forged.result = 'preauthorized-pending-signatures';
  assert.throws(
    () => assertV3G0PreauthorizationReadinessReportStructure(forged),
    /result does not match its blockers/,
  );
});

test('preauthorization verification rejects evidence substitution and report extensions', () => {
  const report = preauthorization();
  const substituted = clone(report);
  substituted.evidenceRefs.privateReviewPacket.digestValue = 'f'.repeat(128);
  assert.throws(
    () => assertV3G0PreauthorizationReadinessReportStructure(substituted, {
      expectedEvidenceRefs: report.evidenceRefs,
    }),
    /differ from recomputed evidence/,
  );
  const extended = clone(report);
  extended.callerReady = true;
  assert.throws(
    () => assertV3G0PreauthorizationReadinessReportStructure(extended),
    /member set mismatch/,
  );
});

test('final readiness rejects stale preauthorization references and blocked preauthorization promotion', () => {
  const report = preauthorization();
  const authorizationReport = verifiedAuthorizationReport(report);
  const final = buildV3G0FinalReadinessReport({
    authorizationReport,
    blockers: [],
    preauthorizationReport: report,
  });
  assert.equal(final.result, 'verified-ready');

  const stale = clone(final);
  stale.preauthorizationReadinessRef.digestValue = '7'.repeat(128);
  assert.throws(
    () => assertV3G0FinalReadinessReportStructure(stale, { preauthorizationReport: report }),
    /different preauthorization report/,
  );

  const blocked = preauthorization([{
    code: 'G0_TEST_BLOCKER',
    message: 'fixture blocker',
    subjects: ['fixture'],
  }]);
  assert.throws(
    () => buildV3G0FinalReadinessReport({
      authorizationReport,
      blockers: [],
      preauthorizationReport: blocked,
    }),
    /different preauthorization-readiness report|requires successful preauthorization/,
  );
  assert.notEqual(
    digestV3G0PreauthorizationReadinessReport(report),
    digestV3G0PreauthorizationReadinessReport(blocked),
  );
});

test('final readiness rejects fabricated receipts and unbranded authorization clones', () => {
  const report = preauthorization();
  const branded = verifiedAuthorizationReport(report);
  const fabricated = structuredClone(branded);
  fabricated.verifiedReceipts[0].envelopeSha3_512 = '9'.repeat(128);
  assert.throws(
    () => buildV3G0FinalReadinessReport({
      authorizationReport: fabricated,
      blockers: [],
      preauthorizationReport: report,
    }),
    /not produced by cryptographic policy\/signature verification/,
  );
  const exactClone = structuredClone(branded);
  assert.throws(
    () => buildV3G0FinalReadinessReport({
      authorizationReport: exactClone,
      blockers: [],
      preauthorizationReport: report,
    }),
    /not produced by cryptographic policy\/signature verification/,
  );
});
