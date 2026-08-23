import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_GROUNDWORK_BASELINE_PROFILE,
  compareV3ProtectedTrees,
  verifyV3GroundworkBaselineRecord,
} from './v3-groundwork-baseline.mjs';

export const V3_G0_CHECKPOINT_FORMAT = 'quantum-vault-v3-g0-acceptance-checkpoint/v1';
export const V3_G0_CHECKPOINT_PROFILE = 'QV-G0-ACCEPTANCE-CHECKPOINT-JCS-v1';
export const V3_G0_READINESS_REPORT_PROFILE = 'QV-G0-READINESS-REPORT-JCS-v1';
export const V3_G0_AUTHORIZATION_REPORT_PROFILE = 'QV-G0-AUTHORIZATION-REPORT-JCS-v1';
export const V3_G0_DISPOSITION_PROFILE = 'QV-G0-DISPOSITION-JCS-v1';
export const V3_PRIVATE_REVIEW_BUNDLE_PROFILE = 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1';
export const V3_M1_ALLOWED_NEW_ROOTS = Object.freeze([
  'docs/schema/corpus/v3/vectors',
  'rust/qv-verify',
  'src/core/crypto/v3',
]);
export const V3_M1_ALLOWED_NEW_PROTECTED_ROOTS = Object.freeze([
  'src/core/crypto/v3',
]);

const SHA3_512_HEX = /^[0-9a-f]{128}$/;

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
  assert(sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)), `${label} member set mismatch`);
}

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

export function v3JsonContentReference(profile, value) {
  assert(typeof profile === 'string' && /^QV-[A-Z0-9-]+-JCS-v\d+$/.test(profile), 'content-reference profile is invalid');
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: digestJson(value),
    preimageProfile: profile,
  };
}

function verifyContentReference(reference, expectedProfile, value, label) {
  exactKeys(reference, ['digestAlgorithm', 'digestValue', 'preimageProfile'], label);
  assert(reference.digestAlgorithm === 'SHA3-512', `${label} digest algorithm mismatch`);
  assert(reference.preimageProfile === expectedProfile, `${label} profile mismatch`);
  assert(SHA3_512_HEX.test(reference.digestValue), `${label} digest is invalid`);
  assert(reference.digestValue === digestJson(value), `${label} digest mismatch`);
}

function verifyCheckpointSubject(subject) {
  exactKeys(subject, [
    'acceptedDecision',
    'authorizationReportRef',
    'dispositionRef',
    'groundworkBaselineRef',
    'm1DeltaPolicy',
    'predecessorCheckpointRef',
    'predecessorPhase',
    'readinessReportRef',
    'reviewRevisionRef',
    'sequence',
    'successorPhase',
    'zeroImplementationRootsAtAcceptance',
  ], 'G0 checkpoint subject');
  assert(subject.acceptedDecision === 'authorize-m1-implementation', 'G0 checkpoint decision mismatch');
  assert(subject.predecessorPhase === 'g0-review' && subject.successorPhase === 'm1-implementation', 'G0 checkpoint phase transition mismatch');
  assert(Number.isSafeInteger(subject.sequence) && subject.sequence >= 0, 'G0 checkpoint sequence is invalid');
  if (subject.sequence === 0) {
    assert(subject.predecessorCheckpointRef === null, 'initial G0 checkpoint must not have a predecessor checkpoint');
  } else {
    exactKeys(subject.predecessorCheckpointRef, ['digestAlgorithm', 'digestValue', 'preimageProfile'], 'predecessor checkpoint reference');
    assert(subject.predecessorCheckpointRef.digestAlgorithm === 'SHA3-512'
      && subject.predecessorCheckpointRef.preimageProfile === V3_G0_CHECKPOINT_PROFILE
      && SHA3_512_HEX.test(subject.predecessorCheckpointRef.digestValue), 'predecessor checkpoint reference is invalid');
  }
  assert(subject.zeroImplementationRootsAtAcceptance === true, 'G0 checkpoint must assert zero implementation roots at acceptance');
  exactKeys(subject.m1DeltaPolicy, [
    'allowedNewProtectedRoots', 'allowedNewRoots', 'existingProtectedFiles', 'newFilesOnly', 'removedProtectedFiles',
  ], 'M1 delta policy');
  assert(sameJson(subject.m1DeltaPolicy.allowedNewRoots, V3_M1_ALLOWED_NEW_ROOTS), 'M1 allowed-new-root set mismatch');
  assert(sameJson(subject.m1DeltaPolicy.allowedNewProtectedRoots, V3_M1_ALLOWED_NEW_PROTECTED_ROOTS), 'M1 allowed protected-root set mismatch');
  assert(subject.m1DeltaPolicy.existingProtectedFiles === 'immutable'
    && subject.m1DeltaPolicy.removedProtectedFiles === 'forbidden'
    && subject.m1DeltaPolicy.newFilesOnly === true, 'M1 delta policy permits mutation of the G0 predecessor');
  for (const [reference, profile, label] of [
    [subject.authorizationReportRef, V3_G0_AUTHORIZATION_REPORT_PROFILE, 'authorization report reference'],
    [subject.dispositionRef, V3_G0_DISPOSITION_PROFILE, 'disposition reference'],
    [subject.groundworkBaselineRef, V3_GROUNDWORK_BASELINE_PROFILE, 'groundwork baseline reference'],
    [subject.readinessReportRef, V3_G0_READINESS_REPORT_PROFILE, 'readiness report reference'],
    [subject.reviewRevisionRef, V3_PRIVATE_REVIEW_BUNDLE_PROFILE, 'review revision reference'],
  ]) {
    exactKeys(reference, ['digestAlgorithm', 'digestValue', 'preimageProfile'], label);
    assert(reference.digestAlgorithm === 'SHA3-512' && reference.preimageProfile === profile && SHA3_512_HEX.test(reference.digestValue), `${label} is invalid`);
  }
}

export function buildV3G0AcceptanceCheckpoint({
  authorizationReport,
  dispositionRecord,
  groundworkBaselineRecord,
  predecessorCheckpointRef = null,
  readinessReport,
  reviewBundleManifest,
  sequence = 0,
  implementationRootsAtAcceptance = [],
}) {
  verifyV3GroundworkBaselineRecord(groundworkBaselineRecord);
  assert(Array.isArray(implementationRootsAtAcceptance) && implementationRootsAtAcceptance.length === 0, 'G0 acceptance checkpoint requires zero implementation roots');
  assert(readinessReport?.ready === true && readinessReport?.blockerCount === 0
    && Array.isArray(readinessReport?.blockers) && readinessReport.blockers.length === 0, 'G0 checkpoint requires a successful zero-blocker readiness report');
  assert(authorizationReport?.result === 'verified-authorized', 'G0 checkpoint requires a verified authorization report');
  assert(dispositionRecord?.status === 'g0-accepted-later-gates-blocked', 'G0 checkpoint requires the accepted G0 disposition state');
  assert(reviewBundleManifest?.format === 'quantum-vault-v3-private-review-bundle-manifest/v1', 'G0 checkpoint review bundle manifest format mismatch');
  const subject = {
    acceptedDecision: 'authorize-m1-implementation',
    authorizationReportRef: v3JsonContentReference(V3_G0_AUTHORIZATION_REPORT_PROFILE, authorizationReport),
    dispositionRef: v3JsonContentReference(V3_G0_DISPOSITION_PROFILE, dispositionRecord),
    groundworkBaselineRef: {
      digestAlgorithm: groundworkBaselineRecord.digestAlgorithm,
      digestValue: groundworkBaselineRecord.digestValue,
      preimageProfile: groundworkBaselineRecord.preimageProfile,
    },
    m1DeltaPolicy: {
      allowedNewProtectedRoots: [...V3_M1_ALLOWED_NEW_PROTECTED_ROOTS],
      allowedNewRoots: [...V3_M1_ALLOWED_NEW_ROOTS],
      existingProtectedFiles: 'immutable',
      newFilesOnly: true,
      removedProtectedFiles: 'forbidden',
    },
    predecessorCheckpointRef,
    predecessorPhase: 'g0-review',
    readinessReportRef: v3JsonContentReference(V3_G0_READINESS_REPORT_PROFILE, readinessReport),
    reviewRevisionRef: v3JsonContentReference(V3_PRIVATE_REVIEW_BUNDLE_PROFILE, reviewBundleManifest),
    sequence,
    successorPhase: 'm1-implementation',
    zeroImplementationRootsAtAcceptance: true,
  };
  verifyCheckpointSubject(subject);
  return {
    digestAlgorithm: 'SHA3-512',
    digestValue: digestJson(subject),
    format: V3_G0_CHECKPOINT_FORMAT,
    preimageProfile: V3_G0_CHECKPOINT_PROFILE,
    subject,
  };
}

export function verifyV3G0AcceptanceCheckpoint({
  authorizationReport,
  checkpoint,
  currentImplementationRoots,
  currentProtectedTree,
  dispositionRecord,
  groundworkBaselineRecord,
  readinessReport,
  reviewBundleManifest,
}) {
  exactKeys(checkpoint, ['digestAlgorithm', 'digestValue', 'format', 'preimageProfile', 'subject'], 'G0 checkpoint');
  assert(checkpoint.format === V3_G0_CHECKPOINT_FORMAT, 'G0 checkpoint format mismatch');
  assert(checkpoint.digestAlgorithm === 'SHA3-512' && checkpoint.preimageProfile === V3_G0_CHECKPOINT_PROFILE, 'G0 checkpoint digest profile mismatch');
  assert(SHA3_512_HEX.test(checkpoint.digestValue), 'G0 checkpoint digest is invalid');
  verifyCheckpointSubject(checkpoint.subject);
  assert(digestJson(checkpoint.subject) === checkpoint.digestValue, 'G0 checkpoint digest mismatch');
  verifyV3GroundworkBaselineRecord(groundworkBaselineRecord);
  verifyContentReference(checkpoint.subject.groundworkBaselineRef, V3_GROUNDWORK_BASELINE_PROFILE, groundworkBaselineRecord.subject, 'groundwork baseline reference');
  assert(checkpoint.subject.groundworkBaselineRef.digestValue === groundworkBaselineRecord.digestValue, 'groundwork baseline record reference mismatch');
  verifyContentReference(checkpoint.subject.authorizationReportRef, V3_G0_AUTHORIZATION_REPORT_PROFILE, authorizationReport, 'authorization report reference');
  verifyContentReference(checkpoint.subject.dispositionRef, V3_G0_DISPOSITION_PROFILE, dispositionRecord, 'disposition reference');
  verifyContentReference(checkpoint.subject.readinessReportRef, V3_G0_READINESS_REPORT_PROFILE, readinessReport, 'readiness report reference');
  verifyContentReference(checkpoint.subject.reviewRevisionRef, V3_PRIVATE_REVIEW_BUNDLE_PROFILE, reviewBundleManifest, 'review revision reference');
  assert(readinessReport?.ready === true && readinessReport?.blockerCount === 0 && readinessReport.blockers?.length === 0, 'checkpoint readiness evidence is not successful');
  assert(authorizationReport?.result === 'verified-authorized', 'checkpoint authorization evidence is not verified');
  assert(dispositionRecord?.status === 'g0-accepted-later-gates-blocked', 'checkpoint disposition is not G0 accepted');
  assert(Array.isArray(currentImplementationRoots), 'current implementation roots are missing');
  assert(currentImplementationRoots.every((root) => V3_M1_ALLOWED_NEW_ROOTS.includes(root)), 'current implementation root is outside the accepted M1 delta policy');
  const comparison = compareV3ProtectedTrees(
    groundworkBaselineRecord.subject.manifest,
    currentProtectedTree,
    { allowedNewRoots: checkpoint.subject.m1DeltaPolicy.allowedNewProtectedRoots },
  );
  assert(comparison.matchesAllowedNewOnly, `current M1 tree changes frozen G0 files: removed=${comparison.removed.join(',') || '-'} changed=${comparison.changed.join(',') || '-'} forbiddenAdded=${comparison.forbiddenAdded.join(',') || '-'}`);
  return {
    checkpointDigest: checkpoint.digestValue,
    implementationRoots: [...currentImplementationRoots].sort(compareText),
    newProtectedFiles: comparison.added.length,
    predecessorFiles: groundworkBaselineRecord.subject.manifest.files.length,
    sequence: checkpoint.subject.sequence,
  };
}
