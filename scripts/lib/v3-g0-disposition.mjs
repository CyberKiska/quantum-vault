import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';

export const V3_G0_DISPOSITION_SNAPSHOT_FORMAT = 'quantum-vault-v3-g0-disposition-snapshot/v3';
export const V3_G0_DISPOSITION_SNAPSHOT_PROFILE = 'QV-G0-DISPOSITION-SNAPSHOT-JCS-v3';
export const V3_G0_DISPOSITION_CLAIM_LIMITS = Object.freeze([
  'this ledger records candidate findings and blockers but is not an authenticated review or acceptance',
  'an owner role is not an assigned accountable principal',
  'no open blocking finding may be hidden by a green implementation test suite',
  'the provider-audit predicate cannot be replaced by KATs self-audit popularity reproducibility or generic risk acceptance',
  'no conforming V3 bytes or release profile is enabled',
]);

const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const CANONICAL_PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const MAX_COLLECTION_MEMBERS = 8_192;
const MAX_TEXT_LENGTH = 16_384;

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

function boundedText(value, label, { nullable = false } = {}) {
  if (nullable && value === null) return;
  assert(typeof value === 'string' && value.length > 0 && value.length <= MAX_TEXT_LENGTH, `${label} is invalid`);
}

function canonicalPrincipal(value, label, { nullable = false } = {}) {
  if (nullable && value === null) return;
  assert(
    typeof value === 'string' && CANONICAL_PRINCIPAL_ID.test(value),
    `${label} is not a canonical principal`,
  );
}

function textArray(value, label, { sortedUnique = false } = {}) {
  assert(Array.isArray(value) && value.length <= MAX_COLLECTION_MEMBERS, `${label} must be a bounded array`);
  value.forEach((member, index) => boundedText(member, `${label} member ${index}`));
  if (sortedUnique) {
    assert(
      sameJson(value, [...value].sort(compareText)) && new Set(value).size === value.length,
      `${label} must be sorted and unique`,
    );
  }
}

function independentPrincipalArray(value, disallowedPrincipals, label) {
  textArray(value, label, { sortedUnique: true });
  value.forEach((principal, index) => canonicalPrincipal(principal, `${label} member ${index}`));
  const disallowed = new Set(disallowedPrincipals.filter((principal) => principal !== null));
  assert(value.every((principal) => !disallowed.has(principal)), `${label} is not independent of an accountable principal`);
}

function digestJson(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function snapshotCallerJson(value, label) {
  try {
    return structuredClone(value);
  } catch {
    throw new Error(`${label} must be structured-cloneable plain data`);
  }
}

function validateReviewRevision(revision) {
  exactKeys(revision, [
    'digestAlgorithm', 'digestValue', 'preimageProfile', 'sourceKind',
  ], 'G0 disposition registry review revision');
  assert(revision.digestAlgorithm === 'SHA3-512', 'G0 disposition registry review revision digest algorithm mismatch');
  assert(revision.digestValue === null || SHA3_512_HEX.test(revision.digestValue), 'G0 disposition registry review revision digest is invalid');
  boundedText(revision.preimageProfile, 'G0 disposition registry review revision preimage profile');
  boundedText(revision.sourceKind, 'G0 disposition registry review revision source kind');
}

function validateDecisionDispositions(decisions) {
  assert(Array.isArray(decisions) && decisions.length <= MAX_COLLECTION_MEMBERS, 'G0 disposition registry decision dispositions are missing or excessive');
  for (const decision of decisions) {
    exactKeys(decision, [
      'accountableOwner',
      'adr',
      'conformingBytesEnabled',
      'g0DecisionFindingsDispositioned',
      'implementationPrincipal',
      'independentReviewers',
      'status',
    ], `G0 ADR ${decision?.adr || '<unknown>'} disposition`);
    boundedText(decision.adr, 'G0 ADR disposition identifier');
    boundedText(decision.status, `${decision.adr} disposition status`);
    canonicalPrincipal(decision.accountableOwner, `${decision.adr} accountable decision principal`, { nullable: true });
    canonicalPrincipal(decision.implementationPrincipal, `${decision.adr} implementation principal`, { nullable: true });
    independentPrincipalArray(
      decision.independentReviewers,
      [decision.accountableOwner, decision.implementationPrincipal],
      `${decision.adr} independent reviewers`,
    );
    assert(typeof decision.g0DecisionFindingsDispositioned === 'boolean', `${decision.adr} G0 finding-disposition state is invalid`);
    assert(typeof decision.conformingBytesEnabled === 'boolean', `${decision.adr} conforming-byte state is invalid`);
  }
  const order = decisions.map((entry) => entry.adr);
  assert(
    sameJson(order, [...order].sort(compareText)) && new Set(order).size === order.length,
    'G0 ADR dispositions must be sorted and unique',
  );
}

function validateDispositionEvidence(evidence, findingId) {
  assert(Array.isArray(evidence) && evidence.length <= MAX_COLLECTION_MEMBERS, `${findingId} disposition evidence must be a bounded array`);
  for (const [index, entry] of evidence.entries()) {
    exactKeys(entry, [
      'evidenceBundlePath', 'evidenceSha3_512', 'requirement', 'verificationOutcome',
    ], `${findingId} disposition evidence ${index}`);
    boundedText(entry.evidenceBundlePath, `${findingId} disposition evidence ${index} bundle path`);
    assert(SHA3_512_HEX.test(entry.evidenceSha3_512), `${findingId} disposition evidence ${index} digest is invalid`);
    boundedText(entry.requirement, `${findingId} disposition evidence ${index} requirement`);
    boundedText(entry.verificationOutcome, `${findingId} disposition evidence ${index} outcome`);
  }
}

function validateFindings(findings) {
  assert(Array.isArray(findings) && findings.length <= MAX_COLLECTION_MEMBERS, 'G0 disposition registry findings are missing or excessive');
  for (const finding of findings) {
    exactKeys(finding, [
      'affectedAdrs',
      'assignedOwner',
      'dispositionEvidence',
      'gates',
      'id',
      'invariantIds',
      'invariantScope',
      'ownerAssignmentStatus',
      'ownerRole',
      'requiredDispositionEvidence',
      'riskAcceptanceAllowed',
      'severity',
      'status',
    ], `review finding ${finding?.id || '<unknown>'}`);
    boundedText(finding.id, 'review finding identifier');
    textArray(finding.affectedAdrs, `${finding.id} affected ADRs`, { sortedUnique: true });
    canonicalPrincipal(finding.assignedOwner, `${finding.id} assigned accountable principal`, { nullable: true });
    validateDispositionEvidence(finding.dispositionEvidence, finding.id);
    textArray(finding.gates, `${finding.id} gates`, { sortedUnique: true });
    textArray(finding.invariantIds, `${finding.id} invariant IDs`, { sortedUnique: true });
    boundedText(finding.invariantScope, `${finding.id} invariant scope`);
    boundedText(finding.ownerAssignmentStatus, `${finding.id} owner-assignment status`);
    boundedText(finding.ownerRole, `${finding.id} owner role`);
    textArray(finding.requiredDispositionEvidence, `${finding.id} required disposition evidence`, { sortedUnique: true });
    assert(typeof finding.riskAcceptanceAllowed === 'boolean', `${finding.id} risk-acceptance state is invalid`);
    boundedText(finding.severity, `${finding.id} severity`);
    boundedText(finding.status, `${finding.id} status`);
  }
  const order = findings.map((entry) => entry.id);
  assert(
    sameJson(order, [...order].sort(compareText)) && new Set(order).size === order.length,
    'review findings must be sorted and unique',
  );
}

function validateApprovalEvidence(evidence, gate) {
  assert(Array.isArray(evidence) && evidence.length <= MAX_COLLECTION_MEMBERS, `${gate} approval evidence must be a bounded array`);
  for (const [index, entry] of evidence.entries()) {
    exactKeys(entry, [
      'decision',
      'dispositionDigest',
      'principal',
      'role',
      'signatureEnvelopePath',
      'signatureEnvelopeSha3_512',
      'subjectReviewRevisionDigest',
    ], `${gate} approval evidence ${index}`);
    boundedText(entry.decision, `${gate} approval evidence ${index} decision`);
    assert(SHA3_512_HEX.test(entry.dispositionDigest), `${gate} approval evidence ${index} disposition digest is invalid`);
    canonicalPrincipal(entry.principal, `${gate} approval evidence ${index} principal`);
    boundedText(entry.role, `${gate} approval evidence ${index} role`);
    boundedText(entry.signatureEnvelopePath, `${gate} approval evidence ${index} signature-envelope path`);
    assert(SHA3_512_HEX.test(entry.signatureEnvelopeSha3_512), `${gate} approval evidence ${index} signature-envelope digest is invalid`);
    assert(SHA3_512_HEX.test(entry.subjectReviewRevisionDigest), `${gate} approval evidence ${index} review-revision digest is invalid`);
  }
}

function validateGateSignoffs(gateSignoffs) {
  assert(Array.isArray(gateSignoffs) && gateSignoffs.length <= MAX_COLLECTION_MEMBERS, 'G0 disposition registry gate signoffs are missing or excessive');
  for (const signoff of gateSignoffs) {
    exactKeys(signoff, [
      'approvalEvidence',
      'conformingBytesEnabled',
      'corpusBuildEvidenceAvailable',
      'decisionOwner',
      'dispositionDigest',
      'findingsClosed',
      'gate',
      'independentReviewers',
      'status',
      'subjectReviewRevisionDigest',
    ], `gate signoff ${signoff?.gate || '<unknown>'}`);
    boundedText(signoff.gate, 'gate signoff identifier');
    validateApprovalEvidence(signoff.approvalEvidence, signoff.gate);
    assert(typeof signoff.conformingBytesEnabled === 'boolean', `${signoff.gate} conforming-byte state is invalid`);
    assert(typeof signoff.corpusBuildEvidenceAvailable === 'boolean', `${signoff.gate} corpus-build state is invalid`);
    canonicalPrincipal(signoff.decisionOwner, `${signoff.gate} decision owner`, { nullable: true });
    assert(signoff.dispositionDigest === null || SHA3_512_HEX.test(signoff.dispositionDigest), `${signoff.gate} disposition digest is invalid`);
    assert(typeof signoff.findingsClosed === 'boolean', `${signoff.gate} findings-closed state is invalid`);
    independentPrincipalArray(
      signoff.independentReviewers,
      [signoff.decisionOwner],
      `${signoff.gate} independent reviewers`,
    );
    boundedText(signoff.status, `${signoff.gate} status`);
    assert(signoff.subjectReviewRevisionDigest === null || SHA3_512_HEX.test(signoff.subjectReviewRevisionDigest), `${signoff.gate} subject-review digest is invalid`);
  }
  const order = gateSignoffs.map((entry) => entry.gate);
  assert(
    sameJson(order, [...order].sort(compareText)) && new Set(order).size === order.length,
    'gate signoffs must be sorted and unique',
  );
}

function validateCompletionPredicate(predicate) {
  exactKeys(predicate, [
    'met',
    'requiresAssignedOwnersAndIndependentReviewers',
    'requiresEveryFindingDispositioned',
    'requiresNoInvariantBreakingOpenFinding',
    'requiresNormallyNoHighSeverityOpenFinding',
    'scope',
  ], 'G0 disposition registry completion predicate');
  boundedText(predicate.scope, 'G0 disposition registry completion scope');
  for (const member of [
    'met',
    'requiresAssignedOwnersAndIndependentReviewers',
    'requiresEveryFindingDispositioned',
    'requiresNoInvariantBreakingOpenFinding',
    'requiresNormallyNoHighSeverityOpenFinding',
  ]) assert(typeof predicate[member] === 'boolean', `G0 disposition registry completion ${member} is invalid`);
}

function validateRegistry(registry) {
  exactKeys(registry, [
    'claimLimits',
    'completionPredicate',
    'decisionDispositions',
    'findings',
    'format',
    'gateSignoffs',
    'reviewRevision',
    'status',
    'unregisteredInvariantReferences',
  ], 'G0 disposition registry');
  assert(registry.format === 'quantum-vault-v3-review-disposition-registry/v2', 'G0 disposition registry format mismatch');
  assert(
    ['blocked-open-findings', 'g0-accepted-later-gates-blocked'].includes(registry.status),
    'G0 disposition registry status is invalid',
  );
  textArray(registry.claimLimits, 'G0 disposition registry claim limits');
  assert(
    sameJson(registry.claimLimits, V3_G0_DISPOSITION_CLAIM_LIMITS),
    'G0 disposition registry claim limits differ from the fixed nonclaim contract',
  );
  validateCompletionPredicate(registry.completionPredicate);
  validateDecisionDispositions(registry.decisionDispositions);
  validateFindings(registry.findings);
  validateGateSignoffs(registry.gateSignoffs);
  validateReviewRevision(registry.reviewRevision);
  assert(
    Array.isArray(registry.unregisteredInvariantReferences)
      && registry.unregisteredInvariantReferences.length === 0,
    'G0 disposition registry unregistered invariant references must be empty',
  );
}

function projectGateSignoff(signoff) {
  return {
    conformingBytesEnabled: signoff.conformingBytesEnabled,
    corpusBuildEvidenceAvailable: signoff.corpusBuildEvidenceAvailable,
    decisionOwner: signoff.decisionOwner,
    findingsClosed: signoff.findingsClosed,
    gate: signoff.gate,
    independentReviewers: signoff.independentReviewers,
    status: signoff.status,
  };
}

export function buildV3G0DispositionSnapshot(reviewDispositions) {
  const registry = snapshotCallerJson(reviewDispositions, 'G0 disposition registry');
  validateRegistry(registry);
  return {
    format: V3_G0_DISPOSITION_SNAPSHOT_FORMAT,
    ledger: {
      claimLimits: registry.claimLimits,
      completionPredicate: registry.completionPredicate,
      decisionDispositions: registry.decisionDispositions,
      findings: registry.findings,
      format: registry.format,
      gateSignoffs: registry.gateSignoffs.map(projectGateSignoff),
      reviewRevision: registry.reviewRevision,
      status: registry.status,
      unregisteredInvariantReferences: registry.unregisteredInvariantReferences,
    },
  };
}

export function computeV3G0DispositionDigest(reviewDispositions) {
  return digestJson(buildV3G0DispositionSnapshot(reviewDispositions));
}
