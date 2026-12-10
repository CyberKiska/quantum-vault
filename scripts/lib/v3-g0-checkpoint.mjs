import { createHash } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  captureV3G0ReadinessEvidenceFromRawOptions,
} from '../verify-v3-g0-readiness.mjs';
import {
  V3_G0_APPROVAL_REPORT_PROFILE,
  V3_G0_AUTHORITY_POLICY_PROFILE,
  assertV3G0AuthorizationReportStructure,
  assertV3G0CryptographicallyVerifiedAuthorizationReport,
  verifyV3G0ApprovalSet,
} from './v3-g0-approval.mjs';
import {
  V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
  assertV3G0AcceptanceSnapshotEqual,
  captureV3G0AcceptanceSnapshot,
  verifyV3G0AcceptanceSnapshot,
} from './v3-g0-acceptance-snapshot.mjs';
import {
  V3_G0_DISPOSITION_SNAPSHOT_PROFILE,
  buildV3G0DispositionSnapshot,
  computeV3G0DispositionDigest,
} from './v3-g0-disposition.mjs';
import {
  V3_G0_FINAL_READINESS_PROFILE,
  V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
  assertV3G0FinalReadinessReportEqual,
  assertV3G0FinalReadinessReportStructure,
  assertV3G0PreauthorizationReadinessReportEqual,
  assertV3G0PreauthorizationReadinessReportStructure,
  digestV3G0FinalReadinessReport,
  digestV3G0PreauthorizationReadinessReport,
} from './v3-g0-readiness-core.mjs';
import {
  V3_G0_SUCCESSOR_PHASE,
  V3_M1_DELTA_POLICY,
  V3_M1_DELTA_POLICY_DIGEST,
  assertV3G0TransitionContextEquals,
  verifyV3G0TransitionContext,
} from './v3-g0-transition.mjs';
import {
  V3_GROUNDWORK_BASELINE_PROFILE,
  verifyV3GroundworkBaselineRecord,
} from './v3-groundwork-baseline.mjs';
import {
  V3_PRIVATE_REVIEW_BUNDLE_PROFILE,
  V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE,
} from './v3-private-review-packet.mjs';

export const V3_G0_CHECKPOINT_FORMAT = 'quantum-vault-v3-g0-acceptance-checkpoint/v3';
export const V3_G0_CHECKPOINT_PROFILE = 'QV-G0-ACCEPTANCE-CHECKPOINT-JCS-v3';
export const V3_G0_DISPOSITION_REGISTRY_PROFILE = 'QV-G0-DISPOSITION-REGISTRY-JCS-v1';

const CHECKPOINT_DECISION = 'accept-g0-predecessor-root';
const CHECKPOINT_PREDECESSOR_PHASE = 'g0-review';
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const APPROVAL_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/approval-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const CHECKPOINT_KEYS = Object.freeze([
  'digestAlgorithm', 'digestValue', 'format', 'preimageProfile', 'subject',
]);
const SUBJECT_KEYS = Object.freeze([
  'acceptanceSnapshotRef',
  'acceptedDecision',
  'authorityPolicyRef',
  'authorizationReportRef',
  'dispositionRegistryRef',
  'finalReadinessReportRef',
  'g0DispositionSnapshotRef',
  'groundworkBaselineRef',
  'm1DeltaPolicy',
  'preauthorizationReadinessRef',
  'predecessorPhase',
  'privateReviewPacketRef',
  'reviewRevisionRef',
  'successorPhase',
  'transitionContext',
]);
const REQUIRED_READINESS_OPTION_KEYS = Object.freeze([
  'approvalEnvelopes',
  'authorityPolicyPath',
  'authorityPolicySha3_512',
  'groundworkBaselinePath',
  'groundworkBaselineSha3_512',
  'reviewPacketPath',
  'reviewPacketSha3_512',
  'rootDir',
]);

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(
    sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)),
    `${label} member set mismatch`,
  );
}

function snapshotCallerData(value, label) {
  try {
    return structuredClone(value);
  } catch {
    throw new Error(`${label} must be structured-cloneable plain data`);
  }
}

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function sameCanonicalJson(left, right) {
  return Buffer.from(canonicalizeJsonToBytes(left))
    .equals(Buffer.from(canonicalizeJsonToBytes(right)));
}

function contentReference(preimageProfile, digestValue) {
  assert(typeof preimageProfile === 'string' && preimageProfile.length > 0, 'content-reference profile is invalid');
  assert(SHA3_512_HEX.test(digestValue), 'content-reference digest is invalid');
  return { digestAlgorithm: 'SHA3-512', digestValue, preimageProfile };
}

function jsonContentReference(preimageProfile, value) {
  return contentReference(preimageProfile, digestJson(value));
}

function verifyContentReference(reference, expectedProfile, label) {
  exactKeys(reference, ['digestAlgorithm', 'digestValue', 'preimageProfile'], label);
  assert(reference.digestAlgorithm === 'SHA3-512', `${label} digest algorithm mismatch`);
  assert(reference.preimageProfile === expectedProfile, `${label} preimage profile mismatch`);
  assert(SHA3_512_HEX.test(reference.digestValue), `${label} digest is invalid`);
}

function verifyCheckpointSubject(subject) {
  exactKeys(subject, SUBJECT_KEYS, 'G0 checkpoint subject');
  assert(subject.acceptedDecision === CHECKPOINT_DECISION, 'G0 checkpoint decision mismatch');
  assert(subject.predecessorPhase === CHECKPOINT_PREDECESSOR_PHASE, 'G0 checkpoint predecessor phase mismatch');
  assert(subject.successorPhase === V3_G0_SUCCESSOR_PHASE, 'G0 checkpoint successor phase mismatch');
  assert(
    sameCanonicalJson(subject.m1DeltaPolicy, V3_M1_DELTA_POLICY),
    'G0 checkpoint M1 delta policy mismatch',
  );
  assert(
    subject.m1DeltaPolicy.changeSetAuthorization.g0GrantsMutationAuthority === false,
    'G0 checkpoint must not grant mutation authority',
  );
  verifyV3G0TransitionContext(subject.transitionContext, 'G0 checkpoint transition context');

  for (const [member, profile, label] of [
    ['acceptanceSnapshotRef', V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE, 'acceptance snapshot reference'],
    ['authorityPolicyRef', V3_G0_AUTHORITY_POLICY_PROFILE, 'authority policy reference'],
    ['authorizationReportRef', V3_G0_APPROVAL_REPORT_PROFILE, 'authorization report reference'],
    ['dispositionRegistryRef', V3_G0_DISPOSITION_REGISTRY_PROFILE, 'disposition registry reference'],
    ['finalReadinessReportRef', V3_G0_FINAL_READINESS_PROFILE, 'final-readiness report reference'],
    ['g0DispositionSnapshotRef', V3_G0_DISPOSITION_SNAPSHOT_PROFILE, 'G0 disposition snapshot reference'],
    ['groundworkBaselineRef', V3_GROUNDWORK_BASELINE_PROFILE, 'groundwork baseline reference'],
    ['preauthorizationReadinessRef', V3_G0_PREAUTHORIZATION_READINESS_PROFILE, 'preauthorization-readiness reference'],
    ['privateReviewPacketRef', V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE, 'private review packet reference'],
    ['reviewRevisionRef', V3_PRIVATE_REVIEW_BUNDLE_PROFILE, 'review revision reference'],
  ]) verifyContentReference(subject[member], profile, label);

  const context = subject.transitionContext;
  assert(
    context.acceptanceSnapshotDigest === subject.acceptanceSnapshotRef.digestValue,
    'G0 checkpoint transition binds a different acceptance snapshot',
  );
  assert(
    context.groundworkBaselineDigest === subject.groundworkBaselineRef.digestValue,
    'G0 checkpoint transition binds a different groundwork baseline',
  );
  assert(
    context.preauthorizationReadinessDigest === subject.preauthorizationReadinessRef.digestValue,
    'G0 checkpoint transition binds a different preauthorization report',
  );
  assert(
    context.privateReviewPacketDigest === subject.privateReviewPacketRef.digestValue,
    'G0 checkpoint transition binds a different private review packet',
  );
  assert(
    context.m1DeltaPolicyDigest === V3_M1_DELTA_POLICY_DIGEST,
    'G0 checkpoint transition binds a different M1 delta policy',
  );
  assert(
    context.successorPhase === subject.successorPhase,
    'G0 checkpoint transition binds a different successor phase',
  );
}

function verifyCheckpointArtifact(checkpoint) {
  exactKeys(checkpoint, CHECKPOINT_KEYS, 'G0 checkpoint');
  assert(checkpoint.format === V3_G0_CHECKPOINT_FORMAT, 'G0 checkpoint format mismatch');
  assert(checkpoint.digestAlgorithm === 'SHA3-512', 'G0 checkpoint digest algorithm mismatch');
  assert(checkpoint.preimageProfile === V3_G0_CHECKPOINT_PROFILE, 'G0 checkpoint preimage profile mismatch');
  assert(SHA3_512_HEX.test(checkpoint.digestValue), 'G0 checkpoint digest is invalid');
  verifyCheckpointSubject(checkpoint.subject);
  assert(digestJson(checkpoint.subject) === checkpoint.digestValue, 'G0 checkpoint digest mismatch');
}

function normalizeRawOptions(options, { withCheckpoint }) {
  const snapshot = snapshotCallerData(
    options,
    withCheckpoint ? 'G0 checkpoint verification options' : 'G0 checkpoint construction options',
  );
  const topLevelKeys = withCheckpoint
    ? ['checkpoint', 'expectedAuthorityPolicyDigest', 'readinessOptions']
    : ['expectedAuthorityPolicyDigest', 'readinessOptions'];
  exactKeys(snapshot, topLevelKeys, withCheckpoint ? 'G0 checkpoint verification options' : 'G0 checkpoint construction options');
  assert(
    typeof snapshot.expectedAuthorityPolicyDigest === 'string'
      && SHA3_512_HEX.test(snapshot.expectedAuthorityPolicyDigest),
    'independently supplied authority policy digest is invalid',
  );
  exactKeys(snapshot.readinessOptions, REQUIRED_READINESS_OPTION_KEYS, 'G0 checkpoint raw readiness options');
  const readinessOptions = snapshot.readinessOptions;
  assert(typeof readinessOptions.rootDir === 'string'
    && readinessOptions.rootDir.length > 0
    && isAbsolute(readinessOptions.rootDir), 'G0 checkpoint rootDir must be an absolute path');
  for (const member of [
    'authorityPolicyPath', 'groundworkBaselinePath', 'reviewPacketPath',
  ]) {
    assert(typeof readinessOptions[member] === 'string'
      && readinessOptions[member].length > 0
      && isAbsolute(readinessOptions[member]), `G0 checkpoint ${member} must be an absolute path`);
  }
  for (const member of [
    'authorityPolicySha3_512', 'groundworkBaselineSha3_512', 'reviewPacketSha3_512',
  ]) {
    assert(SHA3_512_HEX.test(readinessOptions[member]), `G0 checkpoint ${member} is invalid`);
  }
  assert(
    readinessOptions.authorityPolicySha3_512 === snapshot.expectedAuthorityPolicyDigest,
    'G0 readiness authority policy digest differs from independently supplied expected digest',
  );
  assert(Array.isArray(readinessOptions.approvalEnvelopes)
    && readinessOptions.approvalEnvelopes.length > 0
    && readinessOptions.approvalEnvelopes.length <= 64, 'G0 checkpoint requires one to 64 raw approval-envelope inputs');
  for (const [index, envelope] of readinessOptions.approvalEnvelopes.entries()) {
    exactKeys(envelope, ['path', 'sha3_512'], `G0 checkpoint approval envelope ${index}`);
    assert(typeof envelope.path === 'string' && envelope.path.length > 0, `G0 checkpoint approval envelope ${index} path is invalid`);
    assert(SHA3_512_HEX.test(envelope.sha3_512), `G0 checkpoint approval envelope ${index} digest is invalid`);
  }
  return {
    ...(withCheckpoint ? { checkpoint: snapshot.checkpoint } : {}),
    expectedAuthorityPolicyDigest: snapshot.expectedAuthorityPolicyDigest,
    readinessOptions,
  };
}

function assertSuccessfulReadiness(recomputed) {
  exactKeys(recomputed, [
    'authorizationReport', 'finalReport', 'preauthorizationReport', 'transitionContext',
  ], 'recomputed G0 readiness evidence');
  assertV3G0PreauthorizationReadinessReportStructure(recomputed.preauthorizationReport);
  assert(
    recomputed.preauthorizationReport.result === 'preauthorized-pending-signatures'
      && recomputed.preauthorizationReport.blockerCount === 0,
    'G0 checkpoint requires a successful independently recomputed preauthorization report',
  );
  assert(recomputed.transitionContext !== null, 'G0 checkpoint transition context was not recomputed');
  assert(recomputed.authorizationReport !== null, 'G0 checkpoint authorization report was not recomputed');
  assertV3G0AuthorizationReportStructure(recomputed.authorizationReport);
  assertV3G0FinalReadinessReportStructure(recomputed.finalReport, {
    authorizationReport: recomputed.authorizationReport,
    preauthorizationReport: recomputed.preauthorizationReport,
  });
  assert(
    recomputed.finalReport.result === 'verified-ready'
      && recomputed.finalReport.blockerCount === 0,
    'G0 checkpoint requires a successful independently recomputed final-readiness report',
  );
  verifyV3G0TransitionContext(recomputed.transitionContext, 'recomputed G0 transition context');
}

function independentlyReverifyAuthorization(inputs, recomputed, expectedAuthorityPolicyDigest) {
  const verification = inputs.approvalVerification;
  exactKeys(verification, [
    'authorityInputSha3_512', 'envelopeInputPaths', 'envelopeInputSha3_512',
    'envelopes', 'policy', 'status',
  ], 'G0 checkpoint approval verification input');
  assert(verification.status === 'loaded-pinned-local-inputs', 'G0 checkpoint approval inputs were not loaded from digest-pinned files');
  assert(
    verification.authorityInputSha3_512 === expectedAuthorityPolicyDigest,
    'loaded G0 authority policy differs from independently supplied expected digest',
  );
  assert(
    Array.isArray(verification.envelopeInputPaths)
      && Array.isArray(verification.envelopeInputSha3_512)
      && Array.isArray(verification.envelopes)
      && verification.envelopeInputPaths.length === verification.envelopes.length
      && verification.envelopeInputSha3_512.length === verification.envelopes.length,
    'G0 checkpoint approval input path/digest/envelope counts differ',
  );
  assert(new Set(verification.envelopeInputPaths).size === verification.envelopeInputPaths.length,
    'G0 checkpoint approval input paths are duplicated');
  assert(new Set(verification.envelopeInputSha3_512).size === verification.envelopeInputSha3_512.length,
    'G0 checkpoint approval input digests are duplicated');
  for (const [index, envelope] of verification.envelopes.entries()) {
    assert(
      APPROVAL_EVIDENCE_PATH.test(verification.envelopeInputPaths[index])
        && !verification.envelopeInputPaths[index].split('/').includes('..'),
      `G0 checkpoint approval input path ${index} is not canonical`,
    );
    assert(
      SHA3_512_HEX.test(verification.envelopeInputSha3_512[index])
        && digestJson(envelope) === verification.envelopeInputSha3_512[index],
      `G0 checkpoint approval input digest ${index} does not bind its envelope`,
    );
  }
  const dispositionDigest = computeV3G0DispositionDigest(inputs.reviewDispositions);
  const authorizationReport = verifyV3G0ApprovalSet({
    dispositionDigest,
    envelopes: verification.envelopes,
    expectedAuthorityPolicyDigest,
    expectedTransitionContext: recomputed.transitionContext,
    policy: verification.policy,
    subjectReviewRevisionDigest: inputs.computedReviewRevision.digestValue,
  });
  assertV3G0CryptographicallyVerifiedAuthorizationReport(authorizationReport);
  assert(
    sameCanonicalJson(authorizationReport, recomputed.authorizationReport),
    'G0 authorization report differs from independent policy/envelope verification',
  );
  assertV3G0FinalReadinessReportStructure(recomputed.finalReport, {
    authorizationReport,
    preauthorizationReport: recomputed.preauthorizationReport,
  });
  const g0Signoffs = inputs.reviewDispositions.gateSignoffs
    .filter((entry) => entry.gate === 'G0');
  assert(g0Signoffs.length === 1 && Array.isArray(g0Signoffs[0].approvalEvidence),
    'G0 checkpoint requires one approval-evidence-bearing G0 signoff');
  const evidenceByReceipt = new Map(g0Signoffs[0].approvalEvidence.map((entry) => [
    `${entry.role}\u0000${entry.principal}\u0000${entry.signatureEnvelopeSha3_512}`,
    entry,
  ]));
  assert(
    evidenceByReceipt.size === g0Signoffs[0].approvalEvidence.length
      && evidenceByReceipt.size === authorizationReport.verifiedReceipts.length,
    'G0 checkpoint signoff approval evidence is duplicated or differs from verified receipts',
  );
  for (const receipt of authorizationReport.verifiedReceipts) {
    const evidence = evidenceByReceipt.get(
      `${receipt.role}\u0000${receipt.principal}\u0000${receipt.envelopeSha3_512}`,
    );
    const inputIndex = verification.envelopeInputSha3_512.indexOf(receipt.envelopeSha3_512);
    assert(
      evidence && inputIndex >= 0
        && verification.envelopeInputPaths[inputIndex] === evidence.signatureEnvelopePath,
      `G0 checkpoint approval path does not bind verified receipt ${receipt.principal}/${receipt.role}`,
    );
  }
  return authorizationReport;
}

function checkpointSubjectFromEvidence(evidence) {
  const {
    acceptanceSnapshot,
    authorizationReport,
    dispositionRecord,
    dispositionSnapshot,
    finalReport,
    groundworkBaselineRecord,
    packetIdentity,
    preauthorizationReport,
    reviewRevision,
    transitionContext,
  } = evidence;
  return {
    acceptanceSnapshotRef: contentReference(
      V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
      acceptanceSnapshot.digestValue,
    ),
    acceptedDecision: CHECKPOINT_DECISION,
    authorityPolicyRef: contentReference(
      V3_G0_AUTHORITY_POLICY_PROFILE,
      evidence.expectedAuthorityPolicyDigest,
    ),
    authorizationReportRef: jsonContentReference(
      V3_G0_APPROVAL_REPORT_PROFILE,
      authorizationReport,
    ),
    dispositionRegistryRef: jsonContentReference(
      V3_G0_DISPOSITION_REGISTRY_PROFILE,
      dispositionRecord,
    ),
    finalReadinessReportRef: contentReference(
      V3_G0_FINAL_READINESS_PROFILE,
      digestV3G0FinalReadinessReport(finalReport),
    ),
    g0DispositionSnapshotRef: jsonContentReference(
      V3_G0_DISPOSITION_SNAPSHOT_PROFILE,
      dispositionSnapshot,
    ),
    groundworkBaselineRef: contentReference(
      V3_GROUNDWORK_BASELINE_PROFILE,
      groundworkBaselineRecord.digestValue,
    ),
    m1DeltaPolicy: structuredClone(V3_M1_DELTA_POLICY),
    preauthorizationReadinessRef: contentReference(
      V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
      digestV3G0PreauthorizationReadinessReport(preauthorizationReport),
    ),
    predecessorPhase: CHECKPOINT_PREDECESSOR_PHASE,
    privateReviewPacketRef: contentReference(
      V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE,
      packetIdentity.digestValue,
    ),
    reviewRevisionRef: contentReference(
      V3_PRIVATE_REVIEW_BUNDLE_PROFILE,
      reviewRevision.digestValue,
    ),
    successorPhase: V3_G0_SUCCESSOR_PHASE,
    transitionContext: structuredClone(transitionContext),
  };
}

function buildCheckpointArtifact(evidence) {
  const subject = checkpointSubjectFromEvidence(evidence);
  verifyCheckpointSubject(subject);
  const checkpoint = {
    digestAlgorithm: 'SHA3-512',
    digestValue: digestJson(subject),
    format: V3_G0_CHECKPOINT_FORMAT,
    preimageProfile: V3_G0_CHECKPOINT_PROFILE,
    subject,
  };
  verifyCheckpointArtifact(checkpoint);
  return checkpoint;
}

async function recomputeCheckpointEvidence({ expectedAuthorityPolicyDigest, readinessOptions }) {
  const captured = await captureV3G0ReadinessEvidenceFromRawOptions(
    structuredClone(readinessOptions),
  );
  exactKeys(captured, ['inputs', 'recomputed'], 'authoritative G0 readiness capture');
  const { inputs, recomputed } = captured;
  assertSuccessfulReadiness(recomputed);
  const authorizationReport = independentlyReverifyAuthorization(
    inputs,
    recomputed,
    expectedAuthorityPolicyDigest,
  );

  assert(inputs.groundworkBaselineVerification.status === 'verified-exact-current-protected-tree', 'G0 checkpoint groundwork baseline was not independently verified');
  const groundworkBaselineRecord = structuredClone(inputs.groundworkBaselineVerification.record);
  verifyV3GroundworkBaselineRecord(groundworkBaselineRecord);
  assert(inputs.acceptanceSnapshotVerification.status === 'verified-live-acceptance-snapshot', 'G0 checkpoint acceptance snapshot was not verifier-captured');
  const acceptanceSnapshot = structuredClone(inputs.acceptanceSnapshotVerification.snapshot);
  verifyV3G0AcceptanceSnapshot(acceptanceSnapshot);

  const finalAcceptanceSnapshot = await captureV3G0AcceptanceSnapshot({
    groundworkBaselineRecord,
    rootDir: resolve(readinessOptions.rootDir),
  });
  assertV3G0AcceptanceSnapshotEqual(
    acceptanceSnapshot,
    finalAcceptanceSnapshot,
    'G0 checkpoint signed acceptance snapshot changed during recomputation',
  );

  const dispositionRecord = structuredClone(inputs.reviewDispositions);
  const dispositionSnapshot = buildV3G0DispositionSnapshot(dispositionRecord);
  const packetIdentity = structuredClone(inputs.computedReviewBundle.packetIdentity);
  const reviewRevision = structuredClone(inputs.computedReviewRevision);
  assert(
    packetIdentity?.preimageProfile === V3_PRIVATE_REVIEW_PACKET_BYTES_PROFILE
      && SHA3_512_HEX.test(packetIdentity.digestValue),
    'G0 checkpoint private packet identity is invalid',
  );
  assert(
    reviewRevision?.preimageProfile === V3_PRIVATE_REVIEW_BUNDLE_PROFILE
      && SHA3_512_HEX.test(reviewRevision.digestValue),
    'G0 checkpoint review revision is invalid',
  );
  assert(
    recomputed.transitionContext.acceptanceSnapshotDigest === acceptanceSnapshot.digestValue,
    'signed G0 transition binds a different verifier-owned acceptance snapshot',
  );
  assert(
    recomputed.transitionContext.groundworkBaselineDigest === groundworkBaselineRecord.digestValue,
    'signed G0 transition binds a different groundwork baseline',
  );
  assert(
    recomputed.transitionContext.privateReviewPacketDigest === packetIdentity.digestValue,
    'signed G0 transition binds a different private review packet',
  );
  assert(
    recomputed.preauthorizationReport.evidenceRefs.reviewRevision.digestValue
      === reviewRevision.digestValue,
    'G0 preauthorization binds a different review revision',
  );
  assert(
    recomputed.preauthorizationReport.evidenceRefs.dispositionSnapshot.digestValue
      === computeV3G0DispositionDigest(dispositionRecord),
    'G0 preauthorization binds a different signed disposition projection',
  );

  return {
    acceptanceSnapshot,
    approvalEnvelopes: structuredClone(inputs.approvalVerification.envelopes),
    authorityPolicy: structuredClone(inputs.approvalVerification.policy),
    authorizationReport,
    dispositionRecord,
    dispositionSnapshot,
    expectedAuthorityPolicyDigest,
    finalReport: structuredClone(recomputed.finalReport),
    groundworkBaselineRecord,
    packetIdentity,
    preauthorizationReport: structuredClone(recomputed.preauthorizationReport),
    reviewRevision,
    transitionContext: structuredClone(recomputed.transitionContext),
  };
}

function assertRecomputationsEqual(first, second) {
  assert(
    sameCanonicalJson(checkpointSubjectFromEvidence(first), checkpointSubjectFromEvidence(second)),
    'G0 checkpoint raw evidence changed between independent recomputations',
  );
  assert(
    sameCanonicalJson(first.authorityPolicy, second.authorityPolicy),
    'G0 authority policy changed between independent recomputations',
  );
  assert(
    sameCanonicalJson(first.approvalEnvelopes, second.approvalEnvelopes),
    'G0 approval envelopes changed between independent recomputations',
  );
  assertV3G0AcceptanceSnapshotEqual(
    first.acceptanceSnapshot,
    second.acceptanceSnapshot,
    'G0 checkpoint acceptance snapshot changed between independent recomputations',
  );
  assertV3G0PreauthorizationReadinessReportEqual(
    first.preauthorizationReport,
    second.preauthorizationReport,
    'G0 checkpoint preauthorization changed between independent recomputations',
  );
  assertV3G0FinalReadinessReportEqual(
    first.finalReport,
    second.finalReport,
    'G0 checkpoint final readiness changed between independent recomputations',
  );
  assertV3G0TransitionContextEquals(
    first.transitionContext,
    second.transitionContext,
    'G0 checkpoint transition context',
  );
}

async function twiceRecomputedEvidence(options) {
  const first = await recomputeCheckpointEvidence(options);
  const second = await recomputeCheckpointEvidence(options);
  assertRecomputationsEqual(first, second);
  return second;
}

/**
 * Creates the only G0 checkpoint: the initial, zero-M1-root acceptance record.
 * It grants no mutation authority. Later work must use separately authorized,
 * task-scoped successor objects and cannot rewrite this predecessor evidence.
 *
 * No caller-supplied readiness, authorization report, tree, implementation-root
 * list, sequence, or predecessor checkpoint is accepted. Every security input
 * is loaded again from independently digest-pinned raw files.
 */
export async function buildV3G0AcceptanceCheckpoint(options) {
  const normalized = normalizeRawOptions(options, { withCheckpoint: false });
  const evidence = await twiceRecomputedEvidence(normalized);
  return buildCheckpointArtifact(evidence);
}

/**
 * Verifies a checkpoint against freshly loaded raw evidence and an external
 * deployment-local authority-policy digest. Artifact-carried keys or reports
 * are never authority inputs. Verification performs two complete independent
 * recomputations and requires exact canonical agreement.
 */
export async function verifyV3G0AcceptanceCheckpoint(options) {
  const normalized = normalizeRawOptions(options, { withCheckpoint: true });
  verifyCheckpointArtifact(normalized.checkpoint);
  assert(
    normalized.checkpoint.subject.authorityPolicyRef.digestValue
      === normalized.expectedAuthorityPolicyDigest,
    'G0 checkpoint authority policy reference differs from independently supplied expected digest',
  );
  const evidence = await twiceRecomputedEvidence(normalized);
  const expectedCheckpoint = buildCheckpointArtifact(evidence);
  assert(
    sameCanonicalJson(normalized.checkpoint, expectedCheckpoint),
    'G0 checkpoint differs from independently recomputed raw evidence',
  );
  return {
    acceptedRepository: { ...evidence.acceptanceSnapshot.subject.repository },
    authorityPolicySha3_512: normalized.expectedAuthorityPolicyDigest,
    checkpointDigest: normalized.checkpoint.digestValue,
    result: 'verified-initial-g0-acceptance-root',
    successorPhase: V3_G0_SUCCESSOR_PHASE,
  };
}
