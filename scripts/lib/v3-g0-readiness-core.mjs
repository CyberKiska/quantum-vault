import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_G0_APPROVAL_REPORT_PROFILE,
  assertV3G0CryptographicallyVerifiedAuthorizationReport,
} from './v3-g0-approval.mjs';

export const V3_G0_PREAUTHORIZATION_READINESS_FORMAT =
  'quantum-vault-v3-g0-preauthorization-readiness/v1';
export const V3_G0_PREAUTHORIZATION_READINESS_PROFILE =
  'QV-G0-PREAUTHORIZATION-READINESS-JCS-v1';
export const V3_G0_FINAL_READINESS_FORMAT = 'quantum-vault-v3-g0-final-readiness/v1';
export const V3_G0_FINAL_READINESS_PROFILE = 'QV-G0-FINAL-READINESS-JCS-v1';

export const V3_G0_READINESS_EVIDENCE_PROFILES = Object.freeze({
  acceptanceSnapshot: 'QV-G0-ACCEPTANCE-SNAPSHOT-JCS-v1',
  dispositionSnapshot: 'QV-G0-DISPOSITION-SNAPSHOT-JCS-v3',
  groundworkBaseline: 'QV-G0-CODE-BASELINE-JCS-v2',
  privateReviewPacket: 'QV-PRIVATE-REVIEW-PACKET-BYTES-v1',
  reviewRevision: 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1',
});

const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const BLOCKER_CODE = /^[A-Z][A-Z0-9_]{2,127}$/;
const MAX_BLOCKERS = 512;
const MAX_SUBJECTS_PER_BLOCKER = 8_192;
const MAX_TEXT_LENGTH = 16_384;
const EVIDENCE_REF_MEMBERS = Object.freeze([
  'acceptanceSnapshot',
  'dispositionSnapshot',
  'groundworkBaseline',
  'privateReviewPacket',
  'reviewRevision',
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

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function sameCanonicalJson(left, right) {
  const leftBytes = canonicalizeJsonToBytes(left);
  const rightBytes = canonicalizeJsonToBytes(right);
  return leftBytes.length === rightBytes.length
    && leftBytes.every((value, index) => value === rightBytes[index]);
}

function verifyContentReference(reference, expectedProfile, label) {
  exactKeys(reference, ['digestAlgorithm', 'digestValue', 'preimageProfile'], label);
  assert(reference.digestAlgorithm === 'SHA3-512', `${label} digest algorithm mismatch`);
  assert(reference.preimageProfile === expectedProfile, `${label} preimage profile mismatch`);
  assert(SHA3_512_HEX.test(reference.digestValue), `${label} digest is invalid`);
  return reference;
}

export function v3G0ReadinessContentReference(preimageProfile, digestValue) {
  assert(
    Object.values(V3_G0_READINESS_EVIDENCE_PROFILES).includes(preimageProfile)
      || [
        V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
        V3_G0_APPROVAL_REPORT_PROFILE,
      ].includes(preimageProfile),
    'G0 readiness content-reference profile is unsupported',
  );
  assert(SHA3_512_HEX.test(digestValue), 'G0 readiness content-reference digest is invalid');
  return { digestAlgorithm: 'SHA3-512', digestValue, preimageProfile };
}

function verifyBlockers(blockers) {
  assert(Array.isArray(blockers) && blockers.length <= MAX_BLOCKERS, 'G0 readiness blockers are invalid or excessive');
  const orderingKeys = [];
  for (const [index, blocker] of blockers.entries()) {
    exactKeys(blocker, ['code', 'message', 'subjects'], `G0 readiness blocker ${index}`);
    assert(typeof blocker.code === 'string' && BLOCKER_CODE.test(blocker.code), `G0 readiness blocker ${index} code is invalid`);
    assert(typeof blocker.message === 'string' && blocker.message.length > 0
      && blocker.message.length <= MAX_TEXT_LENGTH, `G0 readiness blocker ${index} message is invalid`);
    assert(Array.isArray(blocker.subjects) && blocker.subjects.length > 0
      && blocker.subjects.length <= MAX_SUBJECTS_PER_BLOCKER, `G0 readiness blocker ${index} subjects are invalid or excessive`);
    assert(blocker.subjects.every((subject) => typeof subject === 'string'
      && subject.length > 0 && subject.length <= MAX_TEXT_LENGTH), `G0 readiness blocker ${index} subject is invalid`);
    assert(sameJson(blocker.subjects, [...blocker.subjects].sort(compareText))
      && new Set(blocker.subjects).size === blocker.subjects.length, `G0 readiness blocker ${index} subjects must be sorted and unique`);
    orderingKeys.push(`${blocker.code}\u0000${blocker.subjects.join('\u0000')}\u0000${blocker.message}`);
  }
  assert(sameJson(orderingKeys, [...orderingKeys].sort(compareText))
    && new Set(orderingKeys).size === orderingKeys.length, 'G0 readiness blockers must be sorted and unique');
}

function verifyEvaluated(evaluated) {
  exactKeys(evaluated, ['activeCorePreimages', 'adrs', 'g0Findings'], 'G0 readiness evaluated counts');
  for (const [member, label] of [
    ['activeCorePreimages', 'active core preimages'],
    ['adrs', 'ADRs'],
    ['g0Findings', 'G0 findings'],
  ]) {
    assert(Number.isSafeInteger(evaluated[member]) && evaluated[member] >= 0, `G0 readiness ${label} count is invalid`);
  }
}

function verifyEvidenceRefs(evidenceRefs, { requireComplete }) {
  exactKeys(evidenceRefs, EVIDENCE_REF_MEMBERS, 'G0 readiness evidence references');
  for (const member of EVIDENCE_REF_MEMBERS) {
    const reference = evidenceRefs[member];
    if (reference === null) {
      assert(!requireComplete, `G0 readiness ${member} evidence reference is required`);
      continue;
    }
    verifyContentReference(reference, V3_G0_READINESS_EVIDENCE_PROFILES[member], `G0 readiness ${member} evidence reference`);
  }
}

function canonicalBlockers(blockers) {
  assert(Array.isArray(blockers), 'G0 readiness blockers must be an array');
  const canonical = blockers.map((blocker, index) => {
    assert(blocker && typeof blocker === 'object' && !Array.isArray(blocker), `G0 readiness blocker ${index} must be an object`);
    const subjects = [...new Set(blocker.subjects || [])].sort(compareText);
    return { code: blocker.code, message: blocker.message, subjects };
  }).sort((left, right) => compareText(
    `${left.code}\u0000${left.subjects.join('\u0000')}\u0000${left.message}`,
    `${right.code}\u0000${right.subjects.join('\u0000')}\u0000${right.message}`,
  ));
  verifyBlockers(canonical);
  return canonical;
}

function assertAuthorizationReportBindsPreauthorization(authorizationReport, preauthorizationReport) {
  assert(
    authorizationReport.transitionContext.preauthorizationReadinessDigest
      === digestV3G0PreauthorizationReadinessReport(preauthorizationReport),
    'G0 authorization report binds a different preauthorization-readiness report',
  );
  for (const [transitionMember, evidenceMember, label] of [
    ['acceptanceSnapshotDigest', 'acceptanceSnapshot', 'acceptance snapshot'],
    ['groundworkBaselineDigest', 'groundworkBaseline', 'groundwork baseline'],
    ['privateReviewPacketDigest', 'privateReviewPacket', 'private review packet'],
  ]) {
    assert(
      authorizationReport.transitionContext[transitionMember]
        === preauthorizationReport.evidenceRefs[evidenceMember].digestValue,
      `G0 authorization report binds a different ${label}`,
    );
  }
  assert(
    authorizationReport.subjectReviewRevisionDigest
      === preauthorizationReport.evidenceRefs.reviewRevision.digestValue,
    'G0 authorization report binds a different review revision',
  );
  assert(
    authorizationReport.dispositionDigest
      === preauthorizationReport.evidenceRefs.dispositionSnapshot.digestValue,
    'G0 authorization report binds a different disposition snapshot',
  );
}

export function buildV3G0PreauthorizationReadinessReport({ blockers, evaluated, evidenceRefs }) {
  const canonical = canonicalBlockers(blockers);
  const report = {
    blockerCount: canonical.length,
    blockers: canonical,
    evaluated: structuredClone(evaluated),
    evidenceRefs: structuredClone(evidenceRefs),
    format: V3_G0_PREAUTHORIZATION_READINESS_FORMAT,
    gate: 'G0',
    profile: V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
    result: canonical.length === 0 ? 'preauthorized-pending-signatures' : 'blocked',
  };
  assertV3G0PreauthorizationReadinessReportStructure(report);
  return report;
}

export function assertV3G0PreauthorizationReadinessReportStructure(report, { expectedEvidenceRefs } = {}) {
  exactKeys(report, [
    'blockerCount', 'blockers', 'evaluated', 'evidenceRefs', 'format', 'gate', 'profile', 'result',
  ], 'G0 preauthorization-readiness report');
  assert(report.format === V3_G0_PREAUTHORIZATION_READINESS_FORMAT
    && report.profile === V3_G0_PREAUTHORIZATION_READINESS_PROFILE, 'G0 preauthorization-readiness format/profile mismatch');
  assert(report.gate === 'G0', 'G0 preauthorization-readiness gate mismatch');
  verifyBlockers(report.blockers);
  verifyEvaluated(report.evaluated);
  assert(Number.isSafeInteger(report.blockerCount)
    && report.blockerCount === report.blockers.length, 'G0 preauthorization-readiness blocker count mismatch');
  const expectedResult = report.blockerCount === 0 ? 'preauthorized-pending-signatures' : 'blocked';
  assert(report.result === expectedResult, 'G0 preauthorization-readiness result does not match its blockers');
  verifyEvidenceRefs(report.evidenceRefs, { requireComplete: report.blockerCount === 0 });
  if (expectedEvidenceRefs !== undefined) {
    verifyEvidenceRefs(expectedEvidenceRefs, { requireComplete: report.blockerCount === 0 });
    assert(sameCanonicalJson(report.evidenceRefs, expectedEvidenceRefs), 'G0 preauthorization-readiness evidence references differ from recomputed evidence');
  }
  return report;
}

export function digestV3G0PreauthorizationReadinessReport(report) {
  assertV3G0PreauthorizationReadinessReportStructure(report);
  return digestJson(report);
}

export function assertV3G0PreauthorizationReadinessReportEqual(actual, expected, label = 'G0 preauthorization-readiness report') {
  assertV3G0PreauthorizationReadinessReportStructure(actual);
  assertV3G0PreauthorizationReadinessReportStructure(expected);
  assert(sameCanonicalJson(actual, expected), `${label} differs from the independently recomputed report`);
  return true;
}

export function buildV3G0FinalReadinessReport({ authorizationReport, blockers, preauthorizationReport }) {
  assertV3G0PreauthorizationReadinessReportStructure(preauthorizationReport);
  const canonical = canonicalBlockers(blockers);
  if (canonical.length === 0) {
    assertV3G0CryptographicallyVerifiedAuthorizationReport(authorizationReport);
    assertAuthorizationReportBindsPreauthorization(authorizationReport, preauthorizationReport);
  } else {
    assert(authorizationReport === null, 'blocked G0 final-readiness must not carry an authorization report');
  }
  const report = {
    authorizationReportRef: authorizationReport === null
      ? null
      : v3G0ReadinessContentReference(
        V3_G0_APPROVAL_REPORT_PROFILE,
        digestJson(authorizationReport),
      ),
    blockerCount: canonical.length,
    blockers: canonical,
    evaluated: structuredClone(preauthorizationReport.evaluated),
    evidenceRefs: structuredClone(preauthorizationReport.evidenceRefs),
    format: V3_G0_FINAL_READINESS_FORMAT,
    gate: 'G0',
    preauthorizationReadinessRef: v3G0ReadinessContentReference(
      V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
      digestV3G0PreauthorizationReadinessReport(preauthorizationReport),
    ),
    profile: V3_G0_FINAL_READINESS_PROFILE,
    result: canonical.length === 0 ? 'verified-ready' : 'blocked',
  };
  assertV3G0FinalReadinessReportStructure(report, { preauthorizationReport });
  return report;
}

export function assertV3G0FinalReadinessReportStructure(report, { authorizationReport, preauthorizationReport } = {}) {
  exactKeys(report, [
    'authorizationReportRef', 'blockerCount', 'blockers', 'evaluated', 'evidenceRefs', 'format',
    'gate', 'preauthorizationReadinessRef', 'profile', 'result',
  ], 'G0 final-readiness report');
  assert(report.format === V3_G0_FINAL_READINESS_FORMAT
    && report.profile === V3_G0_FINAL_READINESS_PROFILE, 'G0 final-readiness format/profile mismatch');
  assert(report.gate === 'G0', 'G0 final-readiness gate mismatch');
  verifyBlockers(report.blockers);
  verifyEvaluated(report.evaluated);
  assert(Number.isSafeInteger(report.blockerCount)
    && report.blockerCount === report.blockers.length, 'G0 final-readiness blocker count mismatch');
  const expectedResult = report.blockerCount === 0 ? 'verified-ready' : 'blocked';
  assert(report.result === expectedResult, 'G0 final-readiness result does not match its blockers');
  verifyEvidenceRefs(report.evidenceRefs, { requireComplete: report.blockerCount === 0 });
  verifyContentReference(
    report.preauthorizationReadinessRef,
    V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
    'G0 final-readiness preauthorization reference',
  );
  if (report.authorizationReportRef === null) {
    assert(report.blockerCount > 0, 'verified G0 final-readiness requires an authorization report reference');
  } else {
    verifyContentReference(
      report.authorizationReportRef,
      V3_G0_APPROVAL_REPORT_PROFILE,
      'G0 final-readiness authorization report reference',
    );
  }
  if (preauthorizationReport !== undefined) {
    assertV3G0PreauthorizationReadinessReportStructure(preauthorizationReport);
    assert(report.preauthorizationReadinessRef.digestValue
      === digestV3G0PreauthorizationReadinessReport(preauthorizationReport), 'G0 final-readiness binds a different preauthorization report');
    assert(sameCanonicalJson(report.evidenceRefs, preauthorizationReport.evidenceRefs), 'G0 final-readiness evidence differs from its preauthorization report');
    assert(sameCanonicalJson(report.evaluated, preauthorizationReport.evaluated), 'G0 final-readiness evaluated counts differ from its preauthorization report');
    if (report.blockerCount === 0) {
      assert(preauthorizationReport.result === 'preauthorized-pending-signatures', 'verified G0 final-readiness requires successful preauthorization');
    }
  }
  if (authorizationReport !== undefined) {
    assert(preauthorizationReport !== undefined, 'authorization-report inspection requires its preauthorization report');
    assert(report.authorizationReportRef !== null, 'supplied authorization report is not referenced');
    assert(report.authorizationReportRef.digestValue === digestJson(authorizationReport), 'G0 final-readiness binds a different authorization report');
    assertAuthorizationReportBindsPreauthorization(authorizationReport, preauthorizationReport);
  }
  return report;
}

export function digestV3G0FinalReadinessReport(report) {
  assertV3G0FinalReadinessReportStructure(report);
  return digestJson(report);
}

export function assertV3G0FinalReadinessReportEqual(actual, expected, label = 'G0 final-readiness report') {
  assertV3G0FinalReadinessReportStructure(actual);
  assertV3G0FinalReadinessReportStructure(expected);
  assert(sameCanonicalJson(actual, expected), `${label} differs from the independently recomputed report`);
  return true;
}
