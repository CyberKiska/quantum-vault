import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJsonStrict } from './lib/strict-json.mjs';
import { V3_G0_DISPOSITION_CLAIM_LIMITS } from './lib/v3-g0-disposition.mjs';

const EXPECTED_FINDINGS = [
  'F-M0-001',
  'F-M0-002',
  'F-M0-003',
  'F-M0-004',
  'F-M0-005',
  'F-M1-001',
  'F-M3-001',
  'F-M3-002',
  'F-M3-003',
  'F-M5-001',
];
const EXPECTED_GATES = ['G0', 'G1', 'G2', 'G3', 'G4', 'G5', 'G6'];
const ALLOWED_FINDING_STATUSES = new Set([
  'fix-required',
  'not-applicable-with-rationale',
  'open',
  'risk-accepted-with-narrowed-claim',
  'superseded',
  'verified-fixed',
]);
const ALLOWED_SCOPES = new Set([
  'adr-ledger-001-through-015',
  'all-adr-owned-invariants',
  'all-corpus-invariants',
  'explicit',
]);
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const REVIEW_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/review-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const APPROVAL_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/approval-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const REVIEW_DISPOSITION_FORMAT = 'quantum-vault-v3-review-disposition-registry/v2';
const CANONICAL_PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const REVIEW_DISPOSITION_KEYS = Object.freeze([
  'claimLimits',
  'completionPredicate',
  'decisionDispositions',
  'findings',
  'format',
  'gateSignoffs',
  'reviewRevision',
  'status',
  'unregisteredInvariantReferences',
]);
const DECISION_DISPOSITION_KEYS = Object.freeze([
  'accountableOwner',
  'adr',
  'conformingBytesEnabled',
  'g0DecisionFindingsDispositioned',
  'implementationPrincipal',
  'independentReviewers',
  'status',
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sameJson(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function exactKeys(value, expected, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  assert(
    sameJson(Object.keys(value).sort(compareText), [...expected].sort(compareText)),
    `${label} member set mismatch`,
  );
}

function assertSortedUnique(values, label) {
  assert(Array.isArray(values), `${label} must be an array`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
}

function immutableFindingDefinition(finding) {
  return {
    id: finding.id,
    invariantIds: finding.invariantIds,
    invariantScope: finding.invariantScope,
    gates: finding.gates,
    severity: finding.severity,
    ownerRole: finding.ownerRole,
    riskAcceptanceAllowed: finding.riskAcceptanceAllowed,
    affectedAdrs: finding.affectedAdrs,
    requiredDispositionEvidence: finding.requiredDispositionEvidence,
  };
}

function isCanonicalPrincipal(value) {
  return typeof value === 'string' && CANONICAL_PRINCIPAL_ID.test(value);
}

function normalizedIdentity(value) {
  return typeof value === 'string' ? value.trim().toLocaleLowerCase('en-US') : '';
}

function assertIndependentReviewers(reviewers, disallowedPrincipals, label) {
  assertSortedUnique(reviewers, label);
  assert(reviewers.every(isCanonicalPrincipal), `${label} must contain canonical principals`);
  const disallowedIdentities = new Set(disallowedPrincipals.map(normalizedIdentity));
  assert(reviewers.every((reviewer) => !disallowedIdentities.has(normalizedIdentity(reviewer))), `${label} must differ from the decision owner and implementation principal`);
}

function validateDispositionEvidence(finding, { requireComplete = false } = {}) {
  assert(Array.isArray(finding.dispositionEvidence), `${finding.id}.dispositionEvidence must be an array`);
  const requirements = finding.dispositionEvidence.map((entry) => entry.requirement);
  assertSortedUnique(requirements, `${finding.id}.dispositionEvidence requirements`);
  assert(requirements.every((requirement) => finding.requiredDispositionEvidence.includes(requirement)), `${finding.id}.dispositionEvidence cites an unknown requirement`);
  if (requireComplete) {
    assert(sameJson(requirements, finding.requiredDispositionEvidence), `${finding.id}.dispositionEvidence must satisfy every required evidence role`);
  }
  for (const entry of finding.dispositionEvidence) {
    assert(sameJson(Object.keys(entry).sort(compareText), [
      'evidenceBundlePath', 'evidenceSha3_512', 'requirement', 'verificationOutcome',
    ]), `${finding.id}/${entry.requirement} evidence record must have an exact closed shape`);
    assert(REVIEW_EVIDENCE_PATH.test(entry.evidenceBundlePath) && !entry.evidenceBundlePath.split('/').includes('..'), `${finding.id}/${entry.requirement} evidence path is invalid`);
    assert(SHA3_512_HEX.test(entry.evidenceSha3_512), `${finding.id}/${entry.requirement} evidence digest is invalid`);
    assert(entry.verificationOutcome === 'verified-satisfied', `${finding.id}/${entry.requirement} evidence outcome is not satisfied`);
  }
}

function validateApprovalEvidence(gate, { requireComplete = false } = {}) {
  assert(Array.isArray(gate.approvalEvidence), `${gate.gate}.approvalEvidence must be an array`);
  const principalRoles = gate.approvalEvidence.map((entry) => `${entry.role}\u0000${entry.principal}`);
  assertSortedUnique(principalRoles, `${gate.gate}.approvalEvidence principals`);
  for (const entry of gate.approvalEvidence) {
    assert(sameJson(Object.keys(entry).sort(compareText), [
      'decision', 'dispositionDigest', 'principal', 'role', 'signatureEnvelopePath',
      'signatureEnvelopeSha3_512', 'subjectReviewRevisionDigest',
    ]), `${gate.gate} approval evidence must have an exact closed shape`);
    assert(['decision-owner', 'independent-reviewer'].includes(entry.role), `${gate.gate} approval role is invalid`);
    assert(isCanonicalPrincipal(entry.principal), `${gate.gate} approval principal is invalid`);
    assert(entry.decision === `accept-${gate.gate.toLowerCase()}-disabled`, `${gate.gate} approval decision is invalid`);
    assert(SHA3_512_HEX.test(entry.subjectReviewRevisionDigest), `${gate.gate} approval subject digest is invalid`);
    assert(SHA3_512_HEX.test(entry.dispositionDigest), `${gate.gate} approval disposition digest is invalid`);
    assert(APPROVAL_EVIDENCE_PATH.test(entry.signatureEnvelopePath) && !entry.signatureEnvelopePath.split('/').includes('..'), `${gate.gate} signature-envelope path is invalid`);
    assert(SHA3_512_HEX.test(entry.signatureEnvelopeSha3_512), `${gate.gate} signature-envelope digest is invalid`);
  }
  if (requireComplete) {
    const expected = [
      `decision-owner\u0000${gate.decisionOwner}`,
      ...gate.independentReviewers.map((principal) => `independent-reviewer\u0000${principal}`),
    ].sort(compareText);
    assert(sameJson(principalRoles, expected), `${gate.gate} approval evidence must cover its exact owner and independent reviewers`);
    assert(gate.approvalEvidence.every((entry) => entry.subjectReviewRevisionDigest === gate.subjectReviewRevisionDigest
      && entry.dispositionDigest === gate.dispositionDigest), `${gate.gate} approval evidence does not bind the sign-off digests`);
  }
}

function validateImmutableFindingReferences({ findingsRegistry, dependencies, reviewInvariants, corpusIndex }) {
  assert(reviewInvariants?.format === 'quantum-vault-v3-review-invariant-registry/v1', 'review invariant registry is missing');
  assert(corpusIndex?.format === 'quantum-vault-v3-corpus-index/v1', 'corpus index is missing');
  const knownAdrs = new Set(Object.keys(dependencies.records));
  const registeredInvariants = new Set(reviewInvariants.invariants);
  const corpusInvariants = new Set(corpusIndex.invariants.map((entry) => entry.id));
  assert(sameJson([...registeredInvariants].sort(compareText), [...corpusInvariants].sort(compareText)), 'review and corpus invariant sets differ');
  for (const finding of findingsRegistry.findings) {
    assertSortedUnique(finding.invariantIds, `${finding.id}.invariantIds`);
    assert(ALLOWED_SCOPES.has(finding.invariantScope), `${finding.id} has an unknown invariant scope`);
    assertSortedUnique(finding.gates, `${finding.id}.gates`);
    assert(finding.gates.length === 1 && EXPECTED_GATES.includes(finding.gates[0]), `${finding.id} must name exactly one known gate`);
    assertSortedUnique(finding.affectedAdrs, `${finding.id}.affectedAdrs`);
    assert(finding.affectedAdrs.length > 0 && finding.affectedAdrs.every((adr) => knownAdrs.has(adr)), `${finding.id} cites an unknown ADR`);
    assert(finding.severity === 'blocking' && finding.riskAcceptanceAllowed === false, `${finding.id} blocking risk policy is invalid`);
    assertSortedUnique(finding.requiredDispositionEvidence, `${finding.id}.requiredDispositionEvidence`);
    assert(finding.requiredDispositionEvidence.length > 0, `${finding.id} must require disposition evidence`);
    if (finding.invariantScope === 'explicit') {
      assert(finding.invariantIds.length > 0 && finding.invariantIds.every((id) => registeredInvariants.has(id)), `${finding.id} cites an unknown invariant`);
    } else {
      assert(finding.invariantIds.length === 0, `${finding.id} non-explicit scope must not carry a partial invariant list`);
    }
  }
  assert(sameJson(findingsRegistry.unregisteredInvariantReferences, []), 'immutable finding registry contains unregistered invariant references');
}

export function verifyV3ReviewDispositions({ ledger, findingsRegistry, dependencies, reviewInvariants, corpusIndex }) {
  exactKeys(ledger, REVIEW_DISPOSITION_KEYS, 'review disposition registry');
  assert(ledger.format === REVIEW_DISPOSITION_FORMAT, 'review disposition format mismatch');
  assert(findingsRegistry?.format === 'quantum-vault-v3-review-finding-registry/v1', 'review finding registry format mismatch');
  assert(findingsRegistry.status === 'proposed-review-input', 'review finding registry status mismatch');
  assert(ledger.status === 'blocked-open-findings', 'candidate review ledger must remain blocked');
  assert(sameJson(ledger.claimLimits, V3_G0_DISPOSITION_CLAIM_LIMITS), 'review disposition claim limits mismatch');
  validateImmutableFindingReferences({ findingsRegistry, dependencies, reviewInvariants, corpusIndex });
  assert(sameJson(Object.keys(ledger.reviewRevision || {}).sort(compareText), [
    'digestAlgorithm', 'digestValue', 'preimageProfile', 'sourceKind',
  ]), 'private review revision binding must have an exact closed shape');
  assert(ledger.reviewRevision.sourceKind === 'private-content-addressed-review-bundle', 'private review revision must identify an immutable private bundle');
  assert(ledger.reviewRevision.digestAlgorithm === 'SHA3-512', 'private review revision must use SHA3-512');
  assert(ledger.reviewRevision.preimageProfile === 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1', 'private review revision must identify the deterministic bundle preimage');
  assert(ledger.reviewRevision.digestValue === null, 'blocked snapshot must not invent a private review-bundle digest');
  const expectedAdrs = Object.keys(dependencies.records).sort(compareText);
  const decisionAdrs = ledger.decisionDispositions.map((entry) => entry.adr);
  assert(sameJson(decisionAdrs, expectedAdrs), 'decision disposition set must match the ADR dependency registry');
  for (const decision of ledger.decisionDispositions) {
    exactKeys(decision, DECISION_DISPOSITION_KEYS, `ADR ${decision?.adr || '<unknown>'} decision disposition`);
    assert(decision.status === 'proposed', `ADR ${decision.adr} must remain proposed`);
    assert(decision.accountableOwner === null, `ADR ${decision.adr} must not invent an accountable owner`);
    assert(decision.implementationPrincipal === null, `ADR ${decision.adr} must not invent an implementation principal`);
    assertSortedUnique(decision.independentReviewers, `ADR ${decision.adr}.independentReviewers`);
    assert(decision.independentReviewers.length === 0, `ADR ${decision.adr} must not invent independent reviewers`);
    assert(decision.g0DecisionFindingsDispositioned === false, `ADR ${decision.adr} cannot claim G0 decision findings are dispositioned`);
    assert(decision.conformingBytesEnabled === false, `ADR ${decision.adr} must not enable conforming bytes`);
  }

  const findingIds = ledger.findings.map((entry) => entry.id);
  assert(sameJson(findingIds, EXPECTED_FINDINGS), 'review finding set mismatch');
  assert(sameJson(findingsRegistry.findings.map((entry) => entry.id), EXPECTED_FINDINGS), 'immutable review finding set mismatch');
  for (let index = 0; index < EXPECTED_FINDINGS.length; index += 1) {
    assert(sameJson(
      immutableFindingDefinition(ledger.findings[index]),
      immutableFindingDefinition(findingsRegistry.findings[index]),
    ), `${EXPECTED_FINDINGS[index]} disposition ledger alters its immutable finding definition`);
  }
  const registeredInvariants = new Set(reviewInvariants.invariants);
  const corpusInvariants = new Set(corpusIndex.invariants.map((entry) => entry.id));
  const unknownReferences = new Map();
  for (const finding of ledger.findings) {
    assertSortedUnique(finding.invariantIds, `${finding.id}.invariantIds`);
    assert(ALLOWED_SCOPES.has(finding.invariantScope), `${finding.id} has an unknown invariant scope`);
    assertSortedUnique(finding.gates, `${finding.id}.gates`);
    assert(finding.gates.every((gate) => EXPECTED_GATES.includes(gate)), `${finding.id} cites an unknown gate`);
    assert(finding.severity === 'blocking', `${finding.id} severity must remain blocking`);
    assert(typeof finding.ownerRole === 'string' && finding.ownerRole.length > 0, `${finding.id} must name an accountable owner role`);
    assert(finding.assignedOwner === null && finding.ownerAssignmentStatus === 'unassigned', `${finding.id} must not invent an assigned owner`);
    assert(ALLOWED_FINDING_STATUSES.has(finding.status), `${finding.id} has an invalid status`);
    assert(finding.status === 'open', `${finding.id} must remain open until independently dispositioned`);
    validateDispositionEvidence(finding);
    assert(finding.dispositionEvidence.length === 0, `${finding.id} blocked snapshot cannot claim disposition evidence`);
    assert(finding.riskAcceptanceAllowed === false, `${finding.id} cannot be risk-accepted in the unassigned candidate ledger`);
    assertSortedUnique(finding.affectedAdrs, `${finding.id}.affectedAdrs`);
    assert(finding.affectedAdrs.every((adr) => expectedAdrs.includes(adr)), `${finding.id} cites an unknown ADR`);
    assertSortedUnique(finding.requiredDispositionEvidence, `${finding.id}.requiredDispositionEvidence`);
    assert(finding.requiredDispositionEvidence.length > 0, `${finding.id} must name disposition evidence`);
    if (finding.invariantScope === 'explicit') {
      assert(finding.invariantIds.length > 0, `${finding.id} explicit scope needs invariant IDs`);
    } else {
      assert(finding.invariantIds.length === 0, `${finding.id} non-explicit scope cannot mix explicit invariant IDs`);
    }
    for (const invariant of finding.invariantIds) {
      if (!registeredInvariants.has(invariant) || !corpusInvariants.has(invariant)) {
        const findingSet = unknownReferences.get(invariant) || new Set();
        findingSet.add(finding.id);
        unknownReferences.set(invariant, findingSet);
      }
    }
  }

  const declaredUnknownIds = ledger.unregisteredInvariantReferences.map((entry) => entry.id);
  assert(sameJson(ledger.unregisteredInvariantReferences, findingsRegistry.unregisteredInvariantReferences), 'disposition ledger invariant conflicts must match the immutable finding registry');
  assertSortedUnique(declaredUnknownIds, 'unregisteredInvariantReferences IDs');
  assert(sameJson(declaredUnknownIds, [...unknownReferences.keys()].sort(compareText)), 'unregistered invariant references must exactly report finding/registry conflicts');
  for (const entry of ledger.unregisteredInvariantReferences) {
    assertSortedUnique(entry.findingIds, `${entry.id}.findingIds`);
    assert(sameJson(entry.findingIds, [...unknownReferences.get(entry.id)].sort(compareText)), `${entry.id} finding references mismatch`);
    assert(entry.status === 'blocking-registry-conflict', `${entry.id} must remain a blocking registry conflict`);
    assert(typeof entry.resolution === 'string' && entry.resolution.length > 0, `${entry.id} needs an explicit resolution path`);
  }

  const providerAudit = ledger.findings.find((entry) => entry.id === 'F-M0-003');
  assert(providerAudit.invariantIds.includes('INV-PROVIDER-AUDIT-001'), 'hard provider-audit finding must retain its invariant reference');
  assert(providerAudit.riskAcceptanceAllowed === false, 'provider audit finding cannot be risk accepted');

  const gateIds = ledger.gateSignoffs.map((entry) => entry.gate);
  assert(sameJson(gateIds, EXPECTED_GATES), 'gate sign-off set mismatch');
  for (const gate of ledger.gateSignoffs) {
    assert(gate.decisionOwner === null, `${gate.gate} must not invent a decision owner`);
    assertSortedUnique(gate.independentReviewers, `${gate.gate}.independentReviewers`);
    assert(gate.independentReviewers.length === 0, `${gate.gate} must not invent reviewers`);
    assert(gate.corpusBuildEvidenceAvailable === false, `${gate.gate} cannot claim corpus/build evidence`);
    assert(gate.findingsClosed === false, `${gate.gate} cannot claim findings are closed`);
    assert(['blocked', 'research-blocked'].includes(gate.status), `${gate.gate} cannot be signed off`);
    assert(gate.conformingBytesEnabled === false, `${gate.gate} must not enable conforming bytes`);
    assert(gate.subjectReviewRevisionDigest === null, `${gate.gate} blocked snapshot cannot claim a reviewed subject digest`);
    assert(gate.dispositionDigest === null, `${gate.gate} blocked snapshot cannot claim a disposition digest`);
    validateApprovalEvidence(gate);
    assert(gate.approvalEvidence.length === 0, `${gate.gate} blocked snapshot cannot claim approval evidence`);
  }
  assert(ledger.completionPredicate.met === false, 'review completion predicate cannot be met with open blocking findings');
  assert(ledger.completionPredicate.scope === 'all-gates-release', 'review completion predicate must state its all-gates release scope');
  assert(Object.entries(ledger.completionPredicate)
    .filter(([key]) => !['met', 'scope'].includes(key))
    .every(([, value]) => value === true), 'review completion requirements must stay explicit');

  return {
    decisions: decisionAdrs.length,
    findings: findingIds.length,
    openBlocking: ledger.findings.filter((entry) => entry.status === 'open' && entry.severity === 'blocking').length,
    unassignedFindings: ledger.findings.filter((entry) => entry.assignedOwner === null).length,
    unregisteredInvariantReferences: unknownReferences.size,
    signedOffGates: ledger.gateSignoffs.filter((entry) => !['blocked', 'research-blocked'].includes(entry.status)).length,
    enabledBytes: ledger.decisionDispositions.filter((entry) => entry.conformingBytesEnabled).length,
  };
}

/** Validate consistent partial G0 progress without treating it as G0 readiness. */
export function verifyV3ReviewProgress({ ledger, findingsRegistry, dependencies, reviewInvariants, corpusIndex }) {
  exactKeys(ledger, REVIEW_DISPOSITION_KEYS, 'review disposition registry');
  assert(ledger.format === REVIEW_DISPOSITION_FORMAT, 'review disposition format mismatch');
  assert(['blocked-open-findings', 'g0-review-in-progress'].includes(ledger.status), 'review progress cannot assert terminal G0 acceptance; the composed readiness verifier owns that claim');
  assert(findingsRegistry?.format === 'quantum-vault-v3-review-finding-registry/v1', 'review finding registry format mismatch');
  assert(sameJson(ledger.claimLimits, V3_G0_DISPOSITION_CLAIM_LIMITS), 'review disposition claim limits mismatch');
  validateImmutableFindingReferences({ findingsRegistry, dependencies, reviewInvariants, corpusIndex });
  const expectedAdrs = Object.keys(dependencies.records).sort(compareText);
  assert(sameJson(ledger.decisionDispositions.map((entry) => entry.adr), expectedAdrs), 'decision disposition set must match the ADR dependency registry');
  for (const decision of ledger.decisionDispositions) {
    exactKeys(decision, DECISION_DISPOSITION_KEYS, `ADR ${decision?.adr || '<unknown>'} decision disposition`);
    assert(['proposed', 'accepted', 'frozen'].includes(decision.status), `ADR ${decision.adr} review status is invalid`);
    assert(decision.accountableOwner === null || isCanonicalPrincipal(decision.accountableOwner), `ADR ${decision.adr} accountable decision principal is invalid`);
    assert(decision.implementationPrincipal === null || isCanonicalPrincipal(decision.implementationPrincipal), `ADR ${decision.adr} implementation principal is invalid`);
    assertIndependentReviewers(
      decision.independentReviewers,
      [decision.accountableOwner, decision.implementationPrincipal],
      `ADR ${decision.adr}.independentReviewers`,
    );
    assert(typeof decision.g0DecisionFindingsDispositioned === 'boolean', `ADR ${decision.adr} G0 disposition flag must be explicit`);
    assert(decision.conformingBytesEnabled === false, `ADR ${decision.adr} cannot enable conforming bytes before G0`);
    if (['accepted', 'frozen'].includes(decision.status)) {
      assert(isCanonicalPrincipal(decision.accountableOwner), `ADR ${decision.adr} accepted status requires an accountable decision principal`);
      assert(isCanonicalPrincipal(decision.implementationPrincipal), `ADR ${decision.adr} accepted status requires an accountable implementation principal`);
      assert(decision.independentReviewers.length > 0, `ADR ${decision.adr} accepted status requires independent reviewers`);
      assert(decision.g0DecisionFindingsDispositioned === true, `ADR ${decision.adr} accepted status requires G0 decision findings dispositioned`);
    }
  }

  const findingIds = ledger.findings.map((entry) => entry.id);
  assert(sameJson(findingIds, EXPECTED_FINDINGS), 'review finding set mismatch');
  assert(sameJson(findingsRegistry.findings.map((entry) => entry.id), EXPECTED_FINDINGS), 'immutable review finding set mismatch');
  for (let index = 0; index < EXPECTED_FINDINGS.length; index += 1) {
    const finding = ledger.findings[index];
    const definition = findingsRegistry.findings[index];
    assert(sameJson(immutableFindingDefinition(finding), immutableFindingDefinition(definition)), `${finding.id} disposition ledger alters its immutable finding definition`);
    assert(ALLOWED_FINDING_STATUSES.has(finding.status), `${finding.id} has an invalid status`);
    assert(['assigned', 'unassigned'].includes(finding.ownerAssignmentStatus), `${finding.id} owner assignment status is invalid`);
    assert((finding.assignedOwner === null) === (finding.ownerAssignmentStatus === 'unassigned'), `${finding.id} owner assignment fields disagree`);
    if (finding.assignedOwner !== null) assert(isCanonicalPrincipal(finding.assignedOwner), `${finding.id} assigned accountable principal is invalid`);
    if (!['open', 'fix-required'].includes(finding.status)) {
      assert(finding.ownerAssignmentStatus === 'assigned', `${finding.id} closed disposition requires an assigned owner`);
      assert(finding.status === 'verified-fixed', `${finding.id} has no registered discriminated closure contract for ${finding.status}`);
    }
    validateDispositionEvidence(finding, { requireComplete: !['open', 'fix-required'].includes(finding.status) });
    if (finding.status === 'open') assert(finding.dispositionEvidence.length === 0, `${finding.id} open status cannot claim disposition evidence`);
  }
  assert(sameJson(ledger.unregisteredInvariantReferences, findingsRegistry.unregisteredInvariantReferences), 'disposition ledger invariant conflicts must match the immutable finding registry');

  assert(sameJson(ledger.gateSignoffs.map((entry) => entry.gate), EXPECTED_GATES), 'gate sign-off set mismatch');
  for (const gate of ledger.gateSignoffs) {
    assert(gate.conformingBytesEnabled === false, `${gate.gate} cannot enable conforming bytes at G0`);
    assertIndependentReviewers(gate.independentReviewers, [gate.decisionOwner], `${gate.gate}.independentReviewers`);
    assert((gate.subjectReviewRevisionDigest === null || /^[0-9a-f]{128}$/.test(gate.subjectReviewRevisionDigest)), `${gate.gate} subject revision digest is invalid`);
    assert((gate.dispositionDigest === null || /^[0-9a-f]{128}$/.test(gate.dispositionDigest)), `${gate.gate} disposition digest is invalid`);
    assert(['blocked', 'research-blocked'].includes(gate.status), `${gate.gate} must remain blocked during nonterminal G0 review`);
    assert(gate.findingsClosed === false, `${gate.gate} cannot claim findings closed while blocked`);
    assert(gate.subjectReviewRevisionDigest === null && gate.dispositionDigest === null, `${gate.gate} blocked status cannot claim sign-off digest bindings`);
    validateApprovalEvidence(gate);
    assert(gate.approvalEvidence.length === 0, `${gate.gate} blocked status cannot claim approval evidence`);
  }
  assert(ledger.completionPredicate?.scope === 'all-gates-release' && ledger.completionPredicate?.met === false, 'G0 review cannot claim all-gates release completion');
  return {
    decisions: ledger.decisionDispositions.length,
    acceptedDecisions: ledger.decisionDispositions.filter((entry) => ['accepted', 'frozen'].includes(entry.status)).length,
    closedG0Findings: ledger.findings.filter((entry) => entry.gates.includes('G0') && !['open', 'fix-required'].includes(entry.status)).length,
  };
}

export async function runV3ReviewDispositionCheck({ registryDir, corpusPath } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRegistryDir = registryDir || resolve(scriptDir, '../docs/schema/v3/registry');
  const resolvedCorpusPath = corpusPath || resolve(scriptDir, '../docs/schema/corpus/v3/index.json');
  const readRegistry = async (name) => readJsonStrict(resolve(resolvedRegistryDir, name));
  return verifyV3ReviewDispositions({
    ledger: await readRegistry('review-dispositions.json'),
    findingsRegistry: await readRegistry('review-findings.json'),
    dependencies: await readRegistry('adr-dependencies.json'),
    reviewInvariants: await readRegistry('review-invariants.json'),
    corpusIndex: await readJsonStrict(resolvedCorpusPath),
  });
}

export async function runV3ReviewProgressCheck({ registryDir, corpusPath } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRegistryDir = registryDir || resolve(scriptDir, '../docs/schema/v3/registry');
  const resolvedCorpusPath = corpusPath || resolve(scriptDir, '../docs/schema/corpus/v3/index.json');
  const readRegistry = async (name) => readJsonStrict(resolve(resolvedRegistryDir, name));
  return verifyV3ReviewProgress({
    ledger: await readRegistry('review-dispositions.json'),
    findingsRegistry: await readRegistry('review-findings.json'),
    dependencies: await readRegistry('adr-dependencies.json'),
    reviewInvariants: await readRegistry('review-invariants.json'),
    corpusIndex: await readJsonStrict(resolvedCorpusPath),
  });
}

async function main() {
  const report = await runV3ReviewDispositionCheck();
  console.log(`V3 review dispositions: VALID BLOCKED SNAPSHOT (${report.decisions} proposed ADRs, ${report.findings} open findings/${report.unassignedFindings} unassigned, ${report.unregisteredInvariantReferences} invariant registry conflict, ${report.signedOffGates} gates signed off, ${report.enabledBytes} byte paths enabled)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 review dispositions: FAIL: ${error.message}`);
    process.exit(1);
  });
}
