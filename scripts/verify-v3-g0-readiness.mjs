import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseJsonBytesStrict } from './lib/strict-json.mjs';
import { buildV3PrivateReviewBundle, readBoundedV3ReviewFile } from './build-v3-private-review-bundle.mjs';
import { parseAdrPrincipalList, scanInternalAdrMarkdownRecords } from './verify-v3-adr-completeness.mjs';
import {
  parseAcceptanceDependencyHeader,
  parseDocumentedLayers,
  verifyDecisionDependencyModel,
} from './verify-v3-decision-dependencies.mjs';
import {
  verifyAcceptedV3PreimageGrammar,
  verifyAcceptedV3PreimageVectorRecord,
  verifyV3RegistryDocuments,
} from './verify-v3-registries.mjs';
import { verifyV3ConstructionGates } from './verify-v3-construction-gates.mjs';
import { verifyV3ProviderMatrix } from './verify-v3-provider-matrix.mjs';
import { verifyV3BrowserContract } from './verify-v3-browser-contract.mjs';
import { verifyV3ResourceMeasurementPlan } from './verify-v3-resource-plan.mjs';
import { extractReviewInvariantIds, verifyV3CorpusManifest } from './verify-v3-corpus-manifest.mjs';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { verifyV3ReleaseEvidenceProgress } from './verify-v3-release-evidence.mjs';
import { verifyV3PreimageKat } from './lib/v3-preimage-kat.mjs';

const ACCEPTED_ADR_STATUSES = new Set(['accepted', 'frozen']);
const EXPECTED_G0_ADRS = Array.from({ length: 16 }, (_, index) => String(index).padStart(3, '0'));
const EXPECTED_G0_FINDINGS = ['F-M0-001', 'F-M0-002', 'F-M0-003', 'F-M0-004', 'F-M0-005'];
const EXPECTED_ALL_FINDINGS = [
  ...EXPECTED_G0_FINDINGS,
  'F-M1-001',
  'F-M3-001',
  'F-M3-002',
  'F-M3-003',
  'F-M5-001',
];
const EXPECTED_GATES = ['G0', 'G1', 'G2', 'G3', 'G4', 'G5', 'G6'];
const EXPECTED_G0_PREIMAGES = [
  'buildArtifactId',
  'ceremonyResultId',
  'closureCommitment',
  'cohortId',
  'envelopeId',
  'fragmentCommitment',
  'merkleLeafHash',
  'merkleNodeHash',
  'merkleRoot',
  'packageObjectId',
  'packageSnapshotId',
  'participantSetId',
  'payloadId',
  'publicDescriptionRef',
  'publicKeyRef',
  'recoveryRouteId',
  'representationManifestRef',
  'shareCommitment',
  'signatureRequestMatchingDigest',
  'stateId',
];
const EXPECTED_RELEASE_EVIDENCE_OBJECT_TYPES = [
  'audit-scope',
  'implementation-manifest',
  'offline-input-archive',
  'provenance',
  'release-evidence-snapshot',
  'release-preservation-inventory',
  'reproduction',
  'sbom-envelope',
  'test-evidence',
  'vulnerability-snapshot',
];
const REVIEW_REVISION_SOURCE_KIND = 'private-content-addressed-review-bundle';
const REVIEW_REVISION_DIGEST_ALGORITHM = 'SHA3-512';
const REVIEW_REVISION_PREIMAGE_PROFILE = 'QV-PRIVATE-REVIEW-BUNDLE-JCS-v1';
const SHA3_512_HEX = /^[0-9a-f]{128}$/;
const HUMAN_PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const REVIEW_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/review-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const APPROVAL_EVIDENCE_PROFILE = 'QV-G0-AUTHORIZED-APPROVAL-RECEIPTS-v1';
const APPROVAL_AUTHORITY_PROFILE = 'QV-G0-LOCAL-AUTHORITY-POLICY-v1';
const APPROVAL_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/approval-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const APPROVAL_VERIFIER_PATH = /^scripts\/verify-v3-[A-Za-z0-9._-]+\.mjs$/;
const KEY_ID = /^QV-KEYID-SHA3-512:[0-9a-f]{128}$/;

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function isNamedHuman(value) {
  return typeof value === 'string' && HUMAN_PRINCIPAL_ID.test(value);
}

function normalizedIdentity(value) {
  return typeof value === 'string' ? value.trim().toLocaleLowerCase('en-US') : '';
}

function hasIndependentReviewers(value, disallowedIdentities = []) {
  const disallowed = new Set(disallowedIdentities.map(normalizedIdentity));
  return Array.isArray(value)
    && value.length > 0
    && new Set(value).size === value.length
    && value.every(isNamedHuman)
    && value.every((reviewer) => !disallowed.has(normalizedIdentity(reviewer)));
}

function addBlocker(blockers, code, subjects, message) {
  const normalizedSubjects = [...new Set(subjects)].sort(compareText);
  if (normalizedSubjects.length > 0) {
    blockers.push({ code, subjects: normalizedSubjects, message });
  }
}

function assertInputShape({
  adrCompleteness,
  algorithms,
  approvalVerification,
  browserInventorySchema,
  browserPlan,
  browserSentinels,
  computedReviewBundle,
  computedReviewRevision,
  constructionGates,
  coreSchemas,
  corpusIndex,
  dependencies,
  dependencyHeaderRecords,
  documentedDependencyLayers,
  errorCodes,
  internalAdrRecords,
  internalDependencyManifest,
  internalInvariantIds,
  objectTypes,
  preimages,
  providerAuditScopes,
  providerCandidates,
  providerOperations,
  providerProbes,
  releaseEvidenceRegistry,
  releaseEvidenceInventory,
  releaseEvidencePlan,
  releaseEvidenceSchemaFiles,
  releaseEvidenceSchemas,
  releaseEvidenceLockfile,
  reviewDispositions,
  reviewFindings,
  reviewInvariants,
  resourcePlan,
  signaturePurposes,
}) {
  assert(adrCompleteness && Array.isArray(adrCompleteness.records), 'ADR completeness records are missing');
  assert(dependencies && dependencies.records && typeof dependencies.records === 'object' && !Array.isArray(dependencies.records), 'ADR dependency records are missing');
  assert(reviewDispositions && Array.isArray(reviewDispositions.decisionDispositions), 'ADR review dispositions are missing');
  assert(Array.isArray(reviewDispositions.findings), 'review findings are missing');
  assert(reviewFindings && Array.isArray(reviewFindings.findings), 'immutable review finding definitions are missing');
  assert(Array.isArray(reviewDispositions.gateSignoffs), 'gate sign-offs are missing');
  assert(objectTypes && Array.isArray(objectTypes.objectTypes), 'object-type entries are missing');
  assert(releaseEvidenceRegistry && Array.isArray(releaseEvidenceRegistry.profiles), 'release-evidence profile registry is missing');
  assert(releaseEvidenceInventory && typeof releaseEvidenceInventory === 'object', 'release-evidence offline input inventory is missing');
  assert(releaseEvidencePlan && typeof releaseEvidencePlan === 'object', 'release-evidence reproducibility plan is missing');
  assert(releaseEvidenceLockfile && typeof releaseEvidenceLockfile === 'object', 'release-evidence lockfile is missing');
  assert(Array.isArray(releaseEvidenceSchemaFiles), 'release-evidence schema file inventory is missing');
  assert(releaseEvidenceSchemas && typeof releaseEvidenceSchemas === 'object' && !Array.isArray(releaseEvidenceSchemas), 'release-evidence schemas are missing');
  assert(preimages && Array.isArray(preimages.entries), 'preimage entries are missing');
  assert(computedReviewRevision && typeof computedReviewRevision === 'object', 'computed private review revision is missing');
  assert(computedReviewBundle?.manifest && Array.isArray(computedReviewBundle.manifest.files), 'computed private review bundle manifest is missing');
  assert(Array.isArray(internalAdrRecords), 'private ADR source records are missing');
  assert(algorithms && errorCodes && signaturePurposes, 'core registry inputs are missing');
  assert(constructionGates && corpusIndex && reviewInvariants, 'construction/corpus review inputs are missing');
  assert(coreSchemas?.archiveState && coreSchemas?.custodyCohort && coreSchemas?.commonTypes, 'core schema inputs are missing');
  assert(providerOperations && providerCandidates && providerProbes && providerAuditScopes, 'provider review inputs are missing');
  assert(dependencyHeaderRecords && documentedDependencyLayers && internalDependencyManifest, 'private dependency model inputs are missing');
  assert(Array.isArray(internalInvariantIds), 'private invariant list is missing');
  assert(approvalVerification && typeof approvalVerification === 'object', 'approval verification state is missing');
  assert(browserPlan && browserInventorySchema && browserSentinels, 'browser execution contract inputs are missing');
  assert(resourcePlan && typeof resourcePlan === 'object', 'resource measurement plan is missing');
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

export function computeV3G0DispositionDigest(reviewDispositions) {
  const g0FindingDispositions = reviewDispositions.findings
    .filter((finding) => Array.isArray(finding.gates) && finding.gates.includes('G0'))
    .map((finding) => ({
      assignedOwner: finding.assignedOwner,
      dispositionEvidence: finding.dispositionEvidence,
      id: finding.id,
      ownerAssignmentStatus: finding.ownerAssignmentStatus,
      status: finding.status,
    }));
  const snapshot = {
    decisionDispositions: reviewDispositions.decisionDispositions,
    format: 'quantum-vault-v3-g0-disposition-snapshot/v1',
    g0FindingDispositions,
    reviewRevision: reviewDispositions.reviewRevision,
  };
  return createHash('sha3-512').update(canonicalizeJsonToBytes(snapshot)).digest('hex');
}

function reviewRevisionIsBound(reviewRevision, computedReviewRevision) {
  if (!reviewRevision || typeof reviewRevision !== 'object' || Array.isArray(reviewRevision)) return false;
  const keys = Object.keys(reviewRevision).sort(compareText);
  if (JSON.stringify(keys) !== JSON.stringify(['digestAlgorithm', 'digestValue', 'preimageProfile', 'sourceKind'])) return false;
  return reviewRevision.sourceKind === REVIEW_REVISION_SOURCE_KIND
    && reviewRevision.digestAlgorithm === REVIEW_REVISION_DIGEST_ALGORITHM
    && reviewRevision.preimageProfile === REVIEW_REVISION_PREIMAGE_PROFILE
    && SHA3_512_HEX.test(reviewRevision.digestValue)
    && reviewRevision.sourceKind === computedReviewRevision.sourceKind
    && reviewRevision.digestAlgorithm === computedReviewRevision.digestAlgorithm
    && reviewRevision.preimageProfile === computedReviewRevision.preimageProfile
    && reviewRevision.digestValue === computedReviewRevision.digestValue;
}

function preimageFieldsAreComplete(entry) {
  try {
    verifyAcceptedV3PreimageGrammar(entry);
    return true;
  } catch {
    return false;
  }
}

function preimageVectorIsBound(entry, bundleFilesByPath, bundleBytesByPath) {
  try {
    verifyAcceptedV3PreimageVectorRecord(entry);
    const path = entry.conformanceVector.bundlePath;
    const manifestEntry = bundleFilesByPath.get(path);
    const bytes = bundleBytesByPath?.[path];
    if (!manifestEntry
      || !(bytes instanceof Uint8Array)
      || manifestEntry.sha3_512 !== entry.conformanceVector.bundleSha3_512
      || createHash('sha3-512').update(bytes).digest('hex') !== entry.conformanceVector.bundleSha3_512) return false;
    verifyV3PreimageKat({ entry, vectorBytes: bytes });
    return true;
  } catch {
    return false;
  }
}

function preimageSourcesAreResolved(entry, bundleFilesByPath, bundleBytesByPath, objectTypesById) {
  const schemaCache = new Map();
  const loadClosedSchema = (path) => {
    if (schemaCache.has(path)) return schemaCache.get(path);
    const manifestEntry = bundleFilesByPath.get(path);
    const bytes = bundleBytesByPath?.[path];
    if (!manifestEntry || !(bytes instanceof Uint8Array)
      || createHash('sha3-512').update(bytes).digest('hex') !== manifestEntry.sha3_512) throw new Error('schema is not bundle-bound');
    const schema = parseJsonBytesStrict(bytes, { source: path, maxBytes: 16 * 1024 * 1024, maxDepth: 256 });
    if (schema.$schema !== 'https://json-schema.org/draft/2020-12/schema'
      || schema.type !== 'object'
      || schema.additionalProperties !== false
      || !schema.properties
      || !Array.isArray(schema.required)
      || JSON.stringify([...schema.required].sort(compareText)) !== JSON.stringify(Object.keys(schema.properties).sort(compareText))) {
      throw new Error('source schema is not an exact closed object schema');
    }
    schemaCache.set(path, schema);
    return schema;
  };
  try {
    for (const field of entry.fields) {
      const source = field.source;
      if (source.kind === 'object-member' || source.kind === 'object-member-bytes') {
        const schema = loadClosedSchema(source.schemaBundlePath);
        const property = schema.properties[source.member];
        if (!property || !schema.required.includes(source.member)) return false;
        if (source.kind === 'object-member') {
          const exactAscii = property.type === 'string'
            && property.maxLength <= 128
            && property.minLength >= 1
            && property.pattern === '^[A-Za-z0-9][A-Za-z0-9._/-]*$';
          const constantAscii = typeof property.const === 'string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(property.const);
          if (!exactAscii && !constantAscii) return false;
        } else if (property.type !== 'string'
          || property.pattern !== '^(?:[0-9a-f]{2})*$'
          || property.minLength !== source.minimumBytes * 2
          || property.maxLength !== source.maximumBytes * 2) return false;
      } else if (source.kind === 'closed-schema-object') {
        const schema = loadClosedSchema(source.schemaBundlePath);
        if (source.excludedMembers.some((member) => !schema.required.includes(member))
          || source.excludedMembers.length >= schema.required.length) return false;
      } else if (source.kind === 'preimage-digest') {
        if (!entry.dependsOn.includes(source.preimageId)) return false;
      } else if (source.kind === 'artifact-bytes') {
        const objectType = objectTypesById.get(source.objectType);
        if (!objectType || objectType.eligibility !== 'accepted-disabled') return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

function exactFindingEvidenceIsBound(finding, bundleFilesByPath) {
  if (!Array.isArray(finding.dispositionEvidence)) return false;
  const requirements = finding.dispositionEvidence.map((entry) => entry?.requirement);
  if (JSON.stringify(requirements) !== JSON.stringify(finding.requiredDispositionEvidence)) return false;
  return finding.dispositionEvidence.every((entry) => {
    if (!entry || Object.keys(entry).sort(compareText).join('\0')
      !== ['evidenceBundlePath', 'evidenceSha3_512', 'requirement', 'verificationOutcome'].join('\0')) return false;
    if (!REVIEW_EVIDENCE_PATH.test(entry.evidenceBundlePath)
      || entry.evidenceBundlePath.split('/').includes('..')
      || entry.verificationOutcome !== 'verified-satisfied'
      || !SHA3_512_HEX.test(entry.evidenceSha3_512)) return false;
    const bundled = bundleFilesByPath.get(entry.evidenceBundlePath);
    return bundled?.sha3_512 === entry.evidenceSha3_512;
  });
}

function exactApprovalEvidenceIsStructurallyBound(gate) {
  if (!Array.isArray(gate?.approvalEvidence)) return false;
  const expected = [
    `decision-owner\u0000${gate.decisionOwner}`,
    ...gate.independentReviewers.map((principal) => `independent-reviewer\u0000${principal}`),
  ].sort(compareText);
  const actual = gate.approvalEvidence
    .map((entry) => `${entry?.role}\u0000${entry?.principal}`)
    .sort(compareText);
  return JSON.stringify(actual) === JSON.stringify(expected)
    && new Set(actual).size === actual.length
    && gate.approvalEvidence.every((entry) => entry
      && JSON.stringify(Object.keys(entry).sort(compareText)) === JSON.stringify([
        'decision', 'dispositionDigest', 'principal', 'role', 'signatureEnvelopePath',
        'signatureEnvelopeSha3_512', 'subjectReviewRevisionDigest',
      ])
      && entry.decision === 'accept-g0-disabled'
      && entry.subjectReviewRevisionDigest === gate.subjectReviewRevisionDigest
      && entry.dispositionDigest === gate.dispositionDigest
      && APPROVAL_EVIDENCE_PATH.test(entry.signatureEnvelopePath)
      && !entry.signatureEnvelopePath.split('/').includes('..')
      && SHA3_512_HEX.test(entry.signatureEnvelopeSha3_512));
}

function approvalVerificationIsBound(gate, verification, bundleFilesByPath) {
  if (!gate || !exactApprovalEvidenceIsStructurallyBound(gate) || !verification || typeof verification !== 'object') return false;
  if (JSON.stringify(Object.keys(verification).sort(compareText)) !== JSON.stringify([
    'authorityInputPath', 'authorityInputSha3_512', 'authorityPolicyProfile', 'profile',
    'status', 'verifiedReceipts', 'verifierBundlePath', 'verifierSha3_512',
  ])) return false;
  if (verification.profile !== APPROVAL_EVIDENCE_PROFILE
    || verification.authorityPolicyProfile !== APPROVAL_AUTHORITY_PROFILE
    || verification.status !== 'verified-authorized-signatures'
    || !APPROVAL_EVIDENCE_PATH.test(verification.authorityInputPath)
    || verification.authorityInputPath.split('/').includes('..')
    || !SHA3_512_HEX.test(verification.authorityInputSha3_512)
    || !APPROVAL_VERIFIER_PATH.test(verification.verifierBundlePath)
    || !SHA3_512_HEX.test(verification.verifierSha3_512)
    || bundleFilesByPath.get(verification.verifierBundlePath)?.sha3_512 !== verification.verifierSha3_512
    || !Array.isArray(verification.verifiedReceipts)) return false;

  const evidenceByPath = new Map(gate.approvalEvidence.map((entry) => [entry.signatureEnvelopePath, entry]));
  if (evidenceByPath.size !== gate.approvalEvidence.length
    || verification.verifiedReceipts.length !== gate.approvalEvidence.length) return false;
  const seenPaths = new Set();
  const seenDigests = new Set();
  const seenPrincipals = new Set();
  const seenKeyIds = new Set();
  const seenAuthorityRecords = new Set();
  for (const receipt of verification.verifiedReceipts) {
    if (!receipt || JSON.stringify(Object.keys(receipt).sort(compareText)) !== JSON.stringify([
      'envelopePath', 'envelopeSha3_512', 'verifiedClaims',
    ])) return false;
    const claims = receipt.verifiedClaims;
    if (!claims || JSON.stringify(Object.keys(claims).sort(compareText)) !== JSON.stringify([
      'authorityRecordSha3_512', 'authorizationKeyId', 'decision', 'dispositionDigest',
      'principal', 'role', 'subjectReviewRevisionDigest',
    ])) return false;
    const evidence = evidenceByPath.get(receipt.envelopePath);
    if (!evidence
      || receipt.envelopeSha3_512 !== evidence.signatureEnvelopeSha3_512
      || claims.decision !== evidence.decision
      || claims.dispositionDigest !== evidence.dispositionDigest
      || claims.principal !== evidence.principal
      || claims.role !== evidence.role
      || claims.subjectReviewRevisionDigest !== evidence.subjectReviewRevisionDigest
      || !KEY_ID.test(claims.authorizationKeyId)
      || !SHA3_512_HEX.test(claims.authorityRecordSha3_512)) return false;
    if (seenPaths.has(receipt.envelopePath)
      || seenDigests.has(receipt.envelopeSha3_512)
      || seenPrincipals.has(normalizedIdentity(claims.principal))
      || seenKeyIds.has(claims.authorizationKeyId)
      || seenAuthorityRecords.has(claims.authorityRecordSha3_512)) return false;
    seenPaths.add(receipt.envelopePath);
    seenDigests.add(receipt.envelopeSha3_512);
    seenPrincipals.add(normalizedIdentity(claims.principal));
    seenKeyIds.add(claims.authorizationKeyId);
    seenAuthorityRecords.add(claims.authorityRecordSha3_512);
  }
  return seenPaths.size === evidenceByPath.size;
}

function addValidationBlocker(blockers, code, subject, message, validate) {
  try {
    validate();
  } catch (error) {
    blockers.push({
      code,
      subjects: [`${subject}:${error?.message || error}`],
      message,
    });
  }
}

/**
 * Evaluate whether the public machine ledgers authorize starting work behind G0.
 *
 * This intentionally does not reuse the blocked-snapshot validators: those prove
 * that today's proposed state is honestly recorded, while this predicate proves
 * that the state has actually advanced through accountable review and sign-off.
 */
export function evaluateV3G0Readiness(inputs) {
  assertInputShape(inputs);
  const {
    adrCompleteness,
    algorithms,
    approvalVerification,
    browserInventorySchema,
    browserPlan,
    browserSentinels,
    computedReviewBundle,
    computedReviewRevision,
    constructionGates,
    corpusIndex,
    dependencies,
    dependencyHeaderRecords,
    documentedDependencyLayers,
    errorCodes,
    internalAdrRecords,
    internalDependencyManifest,
    internalInvariantIds,
    objectTypes,
    providerAuditScopes,
    providerCandidates,
    providerOperations,
    providerProbes,
    releaseEvidenceRegistry,
    releaseEvidenceInventory,
    releaseEvidencePlan,
    releaseEvidenceSchemaFiles,
    releaseEvidenceSchemas,
    releaseEvidenceLockfile,
    reviewDispositions,
    reviewFindings,
    reviewInvariants,
    resourcePlan,
    signaturePurposes,
    preimages,
  } = inputs;
  const blockers = [];
  const bundleFilesByPath = new Map(
    computedReviewBundle.manifest.files.map((entry) => [entry.path, entry]),
  );
  blockers.push({
    code: 'G0_PRIVATE_REVIEW_LANE_UNAVAILABLE',
    subjects: ['offline-private-review-input'],
    message: 'G0 remains fail-closed until a clean checkout can consume the exact content-addressed private review packet through an explicit offline input lane without publishing it or depending on a live service.',
  });
  blockers.push({
    code: 'G0_PROTECTED_BASELINE_MANIFEST_UNAVAILABLE',
    subjects: ['groundwork-protected-baseline'],
    message: 'G0 remains fail-closed until the protected groundwork baseline preserves a canonical per-file manifest, aggregate digest, source revision, dirty-state provenance, and the applicable filesystem-entry rules.',
  });
  blockers.push({
    code: 'G0_PRIVATE_BUNDLE_CONTAINMENT_UNAVAILABLE',
    subjects: ['private-review-bundle-filesystem'],
    message: 'G0 remains fail-closed until private review-bundle collection is proven root-contained for every path component, applies one snapshot policy to included and excluded inputs, and passes adversarial alias, replacement, omission, and resource tests.',
  });
  addBlocker(
    blockers,
    'G0_REGISTRY_STATE_INCONSISTENT',
    [
      ...(adrCompleteness.format === 'quantum-vault-v3-adr-completeness-registry/v1' && adrCompleteness.status === 'g0-accepted' ? [] : ['adr-completeness']),
      ...(dependencies.format === 'quantum-vault-v3-adr-dependency-registry/v1' && dependencies.status === 'accepted' ? [] : ['adr-dependencies']),
      ...(reviewFindings.format === 'quantum-vault-v3-review-finding-registry/v1' && reviewFindings.status === 'accepted-review-input' ? [] : ['review-findings']),
      ...(reviewInvariants.format === 'quantum-vault-v3-review-invariant-registry/v1' && reviewInvariants.status === 'accepted-review-input' ? [] : ['review-invariants']),
      ...(reviewDispositions.format === 'quantum-vault-v3-review-disposition-registry/v1' ? [] : ['review-dispositions-format']),
      ...(algorithms.format === 'quantum-vault-v3-algorithm-registry/v1' && algorithms.status === 'accepted-disabled' ? [] : ['algorithms']),
      ...(objectTypes.format === 'quantum-vault-v3-object-type-registry/v1' && objectTypes.status === 'accepted-disabled' ? [] : ['object-types']),
      ...(preimages.format === 'quantum-vault-v3-preimage-registry/v1' && preimages.status === 'accepted-disabled' ? [] : ['preimages']),
      ...(errorCodes.format === 'quantum-vault-v3-error-code-registry/v1' && errorCodes.status === 'accepted-disabled' ? [] : ['error-codes']),
      ...(signaturePurposes.format === 'quantum-vault-v3-signature-purpose-registry/v1' && signaturePurposes.status === 'accepted-disabled' ? [] : ['signature-purposes']),
      ...(constructionGates.format === 'quantum-vault-v3-construction-gate-registry/v1' && constructionGates.status === 'accepted-disabled' ? [] : ['construction-gates']),
      ...(providerOperations.format === 'quantum-vault-v3-provider-operation-registry/v1' && providerOperations.status === 'accepted-disabled' ? [] : ['provider-operations']),
      ...(providerCandidates.format === 'quantum-vault-v3-provider-candidate-registry/v1' && providerCandidates.status === 'accepted-candidate-set-no-qualified-providers' ? [] : ['provider-candidates']),
      ...(providerProbes.format === 'quantum-vault-v3-provider-probe-registry/v1' && providerProbes.status === 'accepted-qualification-plan-no-production-qualification' ? [] : ['provider-probes']),
      ...(providerAuditScopes.format === 'quantum-vault-v3-provider-audit-scope-registry/v1' && providerAuditScopes.status === 'accepted-blocker-ledger' ? [] : ['provider-audit-scopes']),
      ...(releaseEvidenceRegistry.format === 'quantum-vault-v3-release-evidence-registry/v1' && releaseEvidenceRegistry.status === 'accepted-disabled' ? [] : ['release-evidence']),
    ],
    'Every G0-owned registry must explicitly record its accepted-but-disabled state; a proposed snapshot cannot authorize M1.',
  );
  if (reviewDispositions.status !== 'g0-accepted-later-gates-blocked') {
    blockers.push({
      code: 'G0_LEDGER_STATE_INCONSISTENT',
      subjects: ['review-dispositions.status'],
      message: 'The review ledger must explicitly record G0 acceptance while preserving later gate blockers.',
    });
  }
  if (reviewFindings.format !== 'quantum-vault-v3-review-finding-registry/v1') {
    blockers.push({
      code: 'REVIEW_FINDING_REGISTRY_INVALID',
      subjects: ['review-findings.format'],
      message: 'G0 requires the immutable bundle-bound review finding registry.',
    });
  }
  addValidationBlocker(
    blockers,
    'G0_DEPENDENCY_MODEL_INVALID',
    'adr-dependencies',
    'The accepted dependency graph, every private ADR header, and the documented layer table must be one identical acyclic model.',
    () => {
      assert(internalDependencyManifest.format === 'quantum-vault-v3-adr-dependencies/v1', 'private dependency manifest format mismatch');
      assert(internalDependencyManifest.status === 'accepted', 'private dependency manifest is not accepted');
      assert(JSON.stringify(internalDependencyManifest.records) === JSON.stringify(dependencies.records), 'private dependency records differ from the checked-in registry');
      assert(JSON.stringify(internalDependencyManifest.layers) === JSON.stringify(dependencies.layers), 'private dependency layers differ from the checked-in registry');
      const report = verifyDecisionDependencyModel({
        records: dependencies.records,
        layers: dependencies.layers,
        headerRecords: dependencyHeaderRecords,
        documentedLayers: documentedDependencyLayers,
      });
      assert(report.ok, report.issues.join('; '));
    },
  );
  addValidationBlocker(
    blockers,
    'G0_CORE_REGISTRIES_INVALID',
    'core-registries',
    'Every core registry and entry must pass the same accepted-disabled validator that ordinary M1 CI will run.',
    () => verifyV3RegistryDocuments({
      algorithms,
      objectTypes,
      preimages,
      errorCodes,
      signaturePurposes,
      schemas: inputs.coreSchemas,
    }, { validationMode: 'accepted-disabled' }),
  );
  addValidationBlocker(
    blockers,
    'G0_CONSTRUCTION_CONTRACT_INVALID',
    'construction-gates',
    'The accepted-disabled construction contract must preserve every qualification blocker and enable no bytes.',
    () => verifyV3ConstructionGates({
      gateRegistry: constructionGates,
      algorithms,
      signaturePurposes,
      providerOperations,
      providerCandidates,
    }, { validationMode: 'accepted-disabled' }),
  );
  addValidationBlocker(
    blockers,
    'G0_PROVIDER_CONTRACT_INVALID',
    'provider-registries',
    'The provider operation, probe, candidate, and hard audit-scope contracts must be accepted while every unqualified path remains disabled.',
    () => verifyV3ProviderMatrix({
      operationsRegistry: providerOperations,
      candidatesRegistry: providerCandidates,
      probesRegistry: providerProbes,
      auditRegistry: providerAuditScopes,
    }, { validationMode: 'accepted-disabled' }),
  );
  addValidationBlocker(
    blockers,
    'G0_BROWSER_EXECUTION_CONTRACT_INVALID',
    'browser-execution-contract',
    'The exact browser execution, offline provisioning, persistence-surface, sentinel, and no-qualified-tuple contract must remain valid at G0.',
    () => verifyV3BrowserContract({
      plan: browserPlan,
      inventorySchema: browserInventorySchema,
      sentinels: browserSentinels,
      reviewInvariants,
      providerCandidates,
      localCapabilitySchema: releaseEvidenceSchemas['local-capability-report.schema.json'],
    }),
  );
  addValidationBlocker(
    blockers,
    'G0_RESOURCE_MEASUREMENT_CONTRACT_INVALID',
    'resource-measurement-plan',
    'The bounded cross-runtime resource, allocation, padding, cancellation, and claim-limit plan must remain exact at G0.',
    () => verifyV3ResourceMeasurementPlan(resourcePlan),
  );
  addValidationBlocker(
    blockers,
    'G0_INVARIANT_CORPUS_CONTRACT_INVALID',
    'review-invariants',
    'The accepted invariant set, private review brief, and planned three-lane corpus must agree exactly before M1.',
    () => {
      assert(JSON.stringify(internalInvariantIds) === JSON.stringify(reviewInvariants.invariants), 'private review-brief invariants differ from the checked-in registry');
      verifyV3CorpusManifest(corpusIndex, reviewInvariants.invariants);
    },
  );
  const expectedAdrs = EXPECTED_G0_ADRS;
  const dependencyAdrs = Object.keys(dependencies.records).sort(compareText);
  addBlocker(
    blockers,
    'ADR_DEPENDENCY_SET_MISMATCH',
    [
      ...expectedAdrs.filter((adr) => !dependencyAdrs.includes(adr)).map((adr) => `missing:${adr}`),
      ...dependencyAdrs.filter((adr) => !expectedAdrs.includes(adr)).map((adr) => `unexpected:${adr}`),
    ],
    'G0 requires the closed ADR 000 through 015 dependency set.',
  );
  const completenessAdrs = adrCompleteness.records.map((record) => record.adr);
  const dispositionAdrs = reviewDispositions.decisionDispositions.map((record) => record.adr);
  const sourceAdrs = internalAdrRecords.map((record) => record.adr);
  const completenessByAdr = new Map(adrCompleteness.records.map((record) => [record.adr, record]));
  const dispositionsByAdr = new Map(reviewDispositions.decisionDispositions.map((record) => [record.adr, record]));
  const sourcesByAdr = new Map(internalAdrRecords.map((record) => [record.adr, record]));

  addBlocker(
    blockers,
    'ADR_RECORD_SET_MISMATCH',
    [
      ...expectedAdrs.filter((adr) => !completenessByAdr.has(adr) || !dispositionsByAdr.has(adr)).map((adr) => `missing:${adr}`),
      ...completenessAdrs.filter((adr, index) => completenessAdrs.indexOf(adr) !== index).map((adr) => `duplicate-completeness:${adr}`),
      ...dispositionAdrs.filter((adr, index) => dispositionAdrs.indexOf(adr) !== index).map((adr) => `duplicate-disposition:${adr}`),
      ...sourceAdrs.filter((adr, index) => sourceAdrs.indexOf(adr) !== index).map((adr) => `duplicate-source:${adr}`),
      ...completenessAdrs.filter((adr) => !expectedAdrs.includes(adr)).map((adr) => `unexpected-completeness:${adr}`),
      ...dispositionAdrs.filter((adr) => !expectedAdrs.includes(adr)).map((adr) => `unexpected-disposition:${adr}`),
      ...sourceAdrs.filter((adr) => !expectedAdrs.includes(adr)).map((adr) => `unexpected-source:${adr}`),
      ...expectedAdrs.filter((adr) => !sourcesByAdr.has(adr)).map((adr) => `missing-source:${adr}`),
    ],
    'Completeness and disposition records must each match the dependency-registry ADR set exactly once.',
  );

  addBlocker(
    blockers,
    'ADR_SOURCE_LEDGER_MISMATCH',
    expectedAdrs.filter((adr) => {
      const source = sourcesByAdr.get(adr);
      const completeness = completenessByAdr.get(adr);
      return !source
        || !completeness
        || source.sourceStatus !== completeness.sourceStatus
        || JSON.stringify(source.ownerStates) !== JSON.stringify(completeness.ownerStates)
        || source.grammarPreimageApplicable !== completeness.grammarPreimageApplicable
        || (source.grammarPreimageApplicable === false
          && source.grammarPreimageNotApplicableRationale !== adrCompleteness.grammarPreimageNotApplicableRationales?.[adr])
        || (source.grammarPreimageApplicable === true
          && Object.hasOwn(adrCompleteness.grammarPreimageNotApplicableRationales || {}, adr))
        || JSON.stringify(source.missingHeaders) !== JSON.stringify(completeness.missingHeaders)
        || JSON.stringify(source.missingAreas) !== JSON.stringify(completeness.missingAreas);
    }),
    'The private ADR sources and checked-in mechanical completeness facts must agree exactly.',
  );

  addBlocker(
    blockers,
    'ADR_STATUS_NOT_ACCEPTED',
    expectedAdrs.filter((adr) => {
      const completeness = completenessByAdr.get(adr);
      const disposition = dispositionsByAdr.get(adr);
      return !completeness
        || !disposition
        || !ACCEPTED_ADR_STATUSES.has(completeness.sourceStatus)
        || disposition.status !== completeness.sourceStatus;
    }),
    'Every G0 ADR must have one matching accepted or frozen status in both ledgers.',
  );

  addBlocker(
    blockers,
    'ADR_STRUCTURE_INCOMPLETE',
    expectedAdrs.filter((adr) => {
      const record = completenessByAdr.get(adr);
      return !record
        || !Array.isArray(record.missingHeaders)
        || record.missingHeaders.length > 0
        || !Array.isArray(record.missingAreas)
        || record.missingAreas.length > 0;
    }),
    'Every accepted ADR must have all required headers and semantic areas.',
  );

  addBlocker(
    blockers,
    'ADR_ACCOUNTABILITY_INCOMPLETE',
    expectedAdrs.filter((adr) => {
      const completeness = completenessByAdr.get(adr);
      const disposition = dispositionsByAdr.get(adr);
      return !completeness
        || completeness.ownerStates?.decisionOwner !== 'named'
        || completeness.ownerStates?.implementationOwner !== 'named'
        || !disposition
        || !isNamedHuman(disposition.accountableOwner);
    }),
    'Every ADR needs a named implementation owner and an accountable human decision owner.',
  );

  addBlocker(
    blockers,
    'ADR_INDEPENDENT_REVIEW_INCOMPLETE',
    expectedAdrs.filter((adr) => {
      const completeness = completenessByAdr.get(adr);
      const disposition = dispositionsByAdr.get(adr);
      return !completeness
        || completeness.ownerStates?.independentReviewers !== 'named'
        || completeness.semanticCompleteness !== 'independently-reviewed'
        || completeness.acceptanceEligible !== true
        || !disposition
        || !hasIndependentReviewers(disposition.independentReviewers, [disposition.accountableOwner]);
    }),
    'Every ADR needs independent semantic review, reviewer identity, and explicit acceptance eligibility.',
  );
  const principalBindingMismatches = [];
  for (const adr of expectedAdrs) {
    const source = sourcesByAdr.get(adr);
    const disposition = dispositionsByAdr.get(adr);
    if (!source || !disposition || source.sourceHeaders?.decisionOwner !== disposition.accountableOwner) {
      principalBindingMismatches.push(adr);
      continue;
    }
    try {
      const sourceReviewers = parseAdrPrincipalList(
        source.sourceHeaders?.independentReviewers ?? null,
        `ADR ${adr} independent-reviewer header`,
      );
      if (JSON.stringify(sourceReviewers) !== JSON.stringify(disposition.independentReviewers)) {
        principalBindingMismatches.push(adr);
      }
    } catch {
      principalBindingMismatches.push(adr);
    }
  }
  addBlocker(
    blockers,
    'ADR_PRINCIPAL_BINDING_MISMATCH',
    principalBindingMismatches,
    'Each accepted ADR must name the exact same canonical decision-owner and independent-reviewer principals in its source header and disposition record.',
  );
  blockers.push({
    code: 'G0_IMPLEMENTATION_PRINCIPAL_BINDING_UNAVAILABLE',
    subjects: ['canonical-implementation-principals'],
    message: 'G0 remains fail-closed until each ADR carries a canonical accountable implementation principal, distinct from descriptive module/team scope, and the exact principal set is bound by the reviewed disposition digest and authenticated approval receipts.',
  });

  if (!reviewRevisionIsBound(reviewDispositions.reviewRevision, computedReviewRevision)) {
    blockers.push({
      code: 'REVIEW_REVISION_UNBOUND',
      subjects: ['review-dispositions.reviewRevision'],
      message: `Bind the recomputed private review bundle with {sourceKind:"${REVIEW_REVISION_SOURCE_KIND}",digestAlgorithm:"${REVIEW_REVISION_DIGEST_ALGORITHM}",preimageProfile:"${REVIEW_REVISION_PREIMAGE_PROFILE}",digestValue:<computed 128 lowercase hex>}.`,
    });
  }

  const immutableFindingIds = reviewFindings.findings.map((finding) => finding.id);
  const dispositionFindingIds = reviewDispositions.findings.map((finding) => finding.id);
  addBlocker(
    blockers,
    'REVIEW_FINDING_SET_MISMATCH',
    [
      ...EXPECTED_ALL_FINDINGS.filter((id) => !immutableFindingIds.includes(id)).map((id) => `missing:${id}`),
      ...immutableFindingIds.filter((id, index) => immutableFindingIds.indexOf(id) !== index).map((id) => `duplicate:${id}`),
      ...immutableFindingIds.filter((id) => !EXPECTED_ALL_FINDINGS.includes(id)).map((id) => `unexpected:${id}`),
      ...EXPECTED_ALL_FINDINGS.filter((id) => !dispositionFindingIds.includes(id)).map((id) => `missing-disposition:${id}`),
      ...dispositionFindingIds.filter((id, index) => dispositionFindingIds.indexOf(id) !== index).map((id) => `duplicate-disposition:${id}`),
      ...dispositionFindingIds.filter((id) => !EXPECTED_ALL_FINDINGS.includes(id)).map((id) => `unexpected-disposition:${id}`),
    ],
    'The immutable finding registry must retain every G0 definition exactly once.',
  );
  const registeredInvariantIds = new Set(reviewInvariants.invariants);
  const findingReferenceProblems = [];
  for (const finding of reviewFindings.findings) {
    const prefix = finding.id || '<unknown>';
    if (!Array.isArray(finding.gates) || finding.gates.length !== 1 || !EXPECTED_GATES.includes(finding.gates[0])) findingReferenceProblems.push(`${prefix}:gates`);
    if (!Array.isArray(finding.affectedAdrs)
      || finding.affectedAdrs.length === 0
      || new Set(finding.affectedAdrs).size !== finding.affectedAdrs.length
      || JSON.stringify(finding.affectedAdrs) !== JSON.stringify([...finding.affectedAdrs].sort(compareText))
      || finding.affectedAdrs.some((adr) => !expectedAdrs.includes(adr))) findingReferenceProblems.push(`${prefix}:affectedAdrs`);
    if (!Array.isArray(finding.invariantIds)
      || new Set(finding.invariantIds).size !== finding.invariantIds.length
      || JSON.stringify(finding.invariantIds) !== JSON.stringify([...finding.invariantIds].sort(compareText))
      || finding.invariantIds.some((id) => !registeredInvariantIds.has(id))) findingReferenceProblems.push(`${prefix}:invariantIds`);
    if (finding.invariantScope === 'explicit' && finding.invariantIds.length === 0) findingReferenceProblems.push(`${prefix}:explicit-empty`);
    if (finding.invariantScope !== 'explicit' && finding.invariantIds.length !== 0) findingReferenceProblems.push(`${prefix}:nonexplicit-list`);
    if (!['adr-ledger-001-through-015', 'all-adr-owned-invariants', 'all-corpus-invariants', 'explicit'].includes(finding.invariantScope)) findingReferenceProblems.push(`${prefix}:invariantScope`);
    if (finding.severity !== 'blocking' || finding.riskAcceptanceAllowed !== false) findingReferenceProblems.push(`${prefix}:risk-policy`);
    if (!Array.isArray(finding.requiredDispositionEvidence)
      || finding.requiredDispositionEvidence.length === 0
      || new Set(finding.requiredDispositionEvidence).size !== finding.requiredDispositionEvidence.length
      || JSON.stringify(finding.requiredDispositionEvidence) !== JSON.stringify([...finding.requiredDispositionEvidence].sort(compareText))) findingReferenceProblems.push(`${prefix}:requiredDispositionEvidence`);
  }
  if (JSON.stringify(reviewFindings.unregisteredInvariantReferences) !== JSON.stringify([])
    || JSON.stringify(reviewDispositions.unregisteredInvariantReferences) !== JSON.stringify([])) {
    findingReferenceProblems.push('unregisteredInvariantReferences');
  }
  addBlocker(
    blockers,
    'REVIEW_FINDING_REFERENCES_INVALID',
    findingReferenceProblems,
    'Every immutable finding must retain one known gate, known ADR/invariant references, a closed blocking risk policy, and sorted nonempty disposition-evidence requirements.',
  );
  const immutableFindingsById = new Map(reviewFindings.findings.map((finding) => [finding.id, finding]));
  const allDispositionsById = new Map(reviewDispositions.findings.map((finding) => [finding.id, finding]));
  addBlocker(
    blockers,
    'REVIEW_FINDING_DEFINITION_MISMATCH',
    EXPECTED_ALL_FINDINGS.filter((id) => {
      const mutable = allDispositionsById.get(id);
      const immutable = immutableFindingsById.get(id);
      return !mutable || !immutable
        || JSON.stringify(immutableFindingDefinition(mutable)) !== JSON.stringify(immutableFindingDefinition(immutable));
    }),
    'Every mutable disposition must retain its exact bundle-bound finding definition.',
  );
  const declaredG0Findings = reviewDispositions.findings.filter(
    (finding) => Array.isArray(finding.gates) && finding.gates.includes('G0'),
  );
  const g0FindingIds = declaredG0Findings.map((finding) => finding.id);
  addBlocker(
    blockers,
    'G0_FINDING_SET_MISMATCH',
    [
      ...EXPECTED_G0_FINDINGS.filter((id) => !g0FindingIds.includes(id)).map((id) => `missing:${id}`),
      ...g0FindingIds.filter((id, index) => g0FindingIds.indexOf(id) !== index).map((id) => `duplicate:${id}`),
      ...g0FindingIds.filter((id) => !EXPECTED_G0_FINDINGS.includes(id)).map((id) => `unexpected:${id}`),
    ],
    'G0 requires each registered F-M0 finding exactly once; removing a finding cannot make the gate ready.',
  );
  const g0FindingsById = new Map(declaredG0Findings.map((finding) => [finding.id, finding]));
  const g0Findings = EXPECTED_G0_FINDINGS.map((id) => g0FindingsById.get(id)).filter(Boolean);
  addBlocker(
    blockers,
    'G0_FINDINGS_NOT_DISPOSITIONED',
    g0Findings.filter((finding) => {
      return finding.status !== 'verified-fixed'
        || finding.ownerAssignmentStatus !== 'assigned'
        || !isNamedHuman(finding.assignedOwner);
    }).map((finding) => finding.id),
    'Every G0 finding needs an assigned accountable human and a verified-fixed disposition; other closure modes remain disabled until they have a discriminated evidence contract.',
  );
  addBlocker(
    blockers,
    'G0_FINDING_EVIDENCE_INCOMPLETE',
    g0Findings
      .filter((finding) => !exactFindingEvidenceIsBound(finding, bundleFilesByPath))
      .map((finding) => finding.id),
    'Every G0 finding must resolve each immutable evidence requirement to a verified SHA3-512 file in the exact reviewed private bundle.',
  );
  const laterFindingIds = reviewFindings.findings
    .filter((finding) => !finding.gates.includes('G0'))
    .map((finding) => finding.id);
  const laterFindingsById = new Map(reviewDispositions.findings.map((finding) => [finding.id, finding]));
  addBlocker(
    blockers,
    'LATER_FINDINGS_NOT_BLOCKED',
    laterFindingIds.filter((id) => {
      const finding = laterFindingsById.get(id);
      return !finding
        || finding.status !== 'open'
        || finding.assignedOwner !== null
        || finding.ownerAssignmentStatus !== 'unassigned';
    }),
    'G0 acceptance cannot close or silently erase later implementation and release findings.',
  );
  addBlocker(
    blockers,
    'ADR_G0_DISPOSITION_FLAGS_INCOMPLETE',
    expectedAdrs.filter((adr) => {
      const disposition = dispositionsByAdr.get(adr);
      return !disposition
        || disposition.g0DecisionFindingsDispositioned !== true
        || disposition.conformingBytesEnabled !== false;
    }),
    'Every accepted G0 ADR must record its decision findings as dispositioned without enabling conforming bytes at the decision gate.',
  );

  const registeredPreimageIds = preimages.entries.map((entry) => entry.id);
  addBlocker(
    blockers,
    'G0_PREIMAGE_SET_MISMATCH',
    [
      ...EXPECTED_G0_PREIMAGES.filter((id) => !registeredPreimageIds.includes(id)).map((id) => `missing:${id}`),
      ...registeredPreimageIds.filter((id, index) => registeredPreimageIds.indexOf(id) !== index && EXPECTED_G0_PREIMAGES.includes(id)).map((id) => `duplicate:${id}`),
    ],
    'Every required core preimage must remain registered exactly once; deleting an incomplete entry cannot make the gate ready.',
  );
  const preimagesById = new Map(preimages.entries.map((entry) => [entry.id, entry]));
  const activeCorePreimages = EXPECTED_G0_PREIMAGES.map((id) => preimagesById.get(id)).filter(Boolean);
  addBlocker(
    blockers,
    'G0_PREIMAGES_INCOMPLETE',
    activeCorePreimages.filter((entry) => !preimageFieldsAreComplete(entry)).map((entry) => entry.id),
    'Every active core preimage needs a nonempty, contiguous, typed field sequence with exact semantics.',
  );
  addBlocker(
    blockers,
    'G0_PREIMAGE_VECTORS_INCOMPLETE',
    activeCorePreimages
      .filter((entry) => !preimageVectorIsBound(entry, bundleFilesByPath, computedReviewBundle.fileBytesByPath))
      .map((entry) => entry.id),
    'Every active core preimage needs a bundle-bound known-answer vector whose exact frame and SHA3-512 result recompute successfully.',
  );
  const acceptedObjectTypesById = new Map(objectTypes.objectTypes.map((entry) => [entry.id, entry]));
  addBlocker(
    blockers,
    'G0_PREIMAGE_SOURCES_UNRESOLVED',
    activeCorePreimages
      .filter((entry) => !preimageSourcesAreResolved(
        entry,
        bundleFilesByPath,
        computedReviewBundle.fileBytesByPath,
        acceptedObjectTypesById,
      ))
      .map((entry) => entry.id),
    'Every dynamic preimage field source must resolve to an exact bundle-bound closed schema/member, registered dependency, or accepted artifact object type.',
  );
  blockers.push({
    code: 'G0_PREIMAGE_EXTRACTION_VERIFIER_UNAVAILABLE',
    subjects: ['preimage-source-extraction'],
    message: 'G0 remains fail-closed until a reviewed extractor validates a KAT source instance against the authoritative object-type/schema mapping and derives every framed field from that instance.',
  });

  const releaseObjectTypeIds = objectTypes.objectTypes.map((entry) => entry.id);
  const releaseObjectTypesById = new Map(objectTypes.objectTypes.map((entry) => [entry.id, entry]));
  addBlocker(
    blockers,
    'G0_RELEASE_EVIDENCE_IDENTITIES_INCOMPLETE',
    [
      ...EXPECTED_RELEASE_EVIDENCE_OBJECT_TYPES.filter((id) => {
        const entry = releaseObjectTypesById.get(id);
        return !entry
          || entry.ownerAdr !== '015'
          || entry.eligibility !== 'accepted-disabled'
          || entry.identityFamily !== 'package-object'
          || entry.identityPurpose !== 'package-object-id/v1';
      }),
      ...releaseObjectTypeIds.filter((id, index) => (
        EXPECTED_RELEASE_EVIDENCE_OBJECT_TYPES.includes(id)
        && releaseObjectTypeIds.indexOf(id) !== index
      )).map((id) => `duplicate:${id}`),
    ],
    'Every release-evidence reference role needs one registered ADR 015 semantic object type in the package-object identity family.',
  );
  const releaseProfilesByObjectType = new Map(releaseEvidenceRegistry.profiles.map((entry) => [entry.objectType, entry]));
  const releaseGraphSubjects = [
    ...EXPECTED_RELEASE_EVIDENCE_OBJECT_TYPES.filter((objectType) => {
      const profile = releaseProfilesByObjectType.get(objectType);
      return !profile || !releaseEvidenceSchemaFiles.includes(profile.schema);
    }),
    ...(releaseEvidenceRegistry.referenceDag?.completeness === 'complete' ? [] : ['reference-dag']),
    ...((releaseEvidenceRegistry.referenceDag?.omittedObjectTypes || []).map((objectType) => `omitted:${objectType}`)),
  ];
  try {
    verifyV3ReleaseEvidenceProgress({
      registry: releaseEvidenceRegistry,
      schemas: releaseEvidenceSchemas,
      inventory: releaseEvidenceInventory,
      plan: releaseEvidencePlan,
      lockfile: releaseEvidenceLockfile,
      requireComplete: true,
    });
  } catch (error) {
    releaseGraphSubjects.push(`validation:${error?.message || error}`);
  }
  addBlocker(
    blockers,
    'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE',
    releaseGraphSubjects,
    'ADR 015 needs a closed schema and a complete declared reference graph for every content-addressed release-evidence role.',
  );
  blockers.push({
    code: 'G0_RELEASE_EVIDENCE_INSTANCE_VERIFIER_UNAVAILABLE',
    subjects: ['release-evidence-cross-object-joins'],
    message: 'G0 remains fail-closed until ADR 015 defines and a verifier enforces exact digest/reference joins, implementation-subject agreement, coverage/count claims, and advisory-input closure across release-evidence instances.',
  });

  const g0Signoffs = reviewDispositions.gateSignoffs.filter((entry) => entry.gate === 'G0');
  const g0Signoff = g0Signoffs.length === 1 ? g0Signoffs[0] : null;
  const expectedDispositionDigest = computeV3G0DispositionDigest(reviewDispositions);
  if (!g0Signoff
    || JSON.stringify(Object.keys(g0Signoff).sort(compareText)) !== JSON.stringify([
      'approvalEvidence', 'conformingBytesEnabled', 'corpusBuildEvidenceAvailable', 'decisionOwner',
      'dispositionDigest', 'findingsClosed', 'gate', 'independentReviewers', 'status',
      'subjectReviewRevisionDigest',
    ])
    || g0Signoff.status !== 'accepted'
    || !isNamedHuman(g0Signoff.decisionOwner)
    || !hasIndependentReviewers(g0Signoff.independentReviewers, [g0Signoff.decisionOwner])
    || g0Signoff.findingsClosed !== true
    || g0Signoff.conformingBytesEnabled !== false
    || g0Signoff.subjectReviewRevisionDigest !== computedReviewRevision.digestValue
    || g0Signoff.dispositionDigest !== expectedDispositionDigest) {
    blockers.push({
      code: 'G0_SIGNOFF_ABSENT',
      subjects: ['G0'],
      message: 'G0 needs one accepted sign-off with a decision owner, independent reviewer(s), findingsClosed=true, and exact subject/disposition digest bindings.',
    });
  }
  const approvalVerified = approvalVerificationIsBound(
    g0Signoff,
    approvalVerification,
    bundleFilesByPath,
  );
  if (!approvalVerified) {
    blockers.push({
      code: 'G0_AUTHENTICATED_APPROVAL_UNAVAILABLE',
      subjects: ['G0'],
      message: 'Names and booleans are not approval. G0 requires independently verified signed approval receipts from the exact owner/reviewer principals over the subject and disposition digests; the production verifier is not yet implemented.',
    });
  }
  const gateIds = reviewDispositions.gateSignoffs.map((entry) => entry.gate);
  addBlocker(
    blockers,
    'GATE_SIGNOFF_SET_MISMATCH',
    [
      ...EXPECTED_GATES.filter((gate) => !gateIds.includes(gate)).map((gate) => `missing:${gate}`),
      ...gateIds.filter((gate, index) => gateIds.indexOf(gate) !== index).map((gate) => `duplicate:${gate}`),
      ...gateIds.filter((gate) => !EXPECTED_GATES.includes(gate)).map((gate) => `unexpected:${gate}`),
    ],
    'Every gate sign-off record must remain present exactly once.',
  );
  const laterGates = EXPECTED_GATES.slice(1).map(
    (gate) => reviewDispositions.gateSignoffs.find((entry) => entry.gate === gate),
  ).filter(Boolean);
  addBlocker(
    blockers,
    'LATER_GATES_NOT_BLOCKED',
    laterGates.filter((entry) => entry.status !== (entry.gate === 'G6' ? 'research-blocked' : 'blocked')
      || entry.findingsClosed !== false
      || entry.conformingBytesEnabled !== false
      || entry.corpusBuildEvidenceAvailable !== false
      || entry.decisionOwner !== null
      || !Array.isArray(entry.independentReviewers)
      || entry.independentReviewers.length !== 0
      || !Array.isArray(entry.approvalEvidence)
      || entry.approvalEvidence.length !== 0
      || entry.subjectReviewRevisionDigest !== null
      || entry.dispositionDigest !== null).map((entry) => entry.gate),
    'G0 acceptance must leave every later gate blocked and must not enable conforming bytes.',
  );
  if (JSON.stringify(reviewDispositions.completionPredicate) !== JSON.stringify({
    scope: 'all-gates-release',
    met: false,
    requiresAssignedOwnersAndIndependentReviewers: true,
    requiresEveryFindingDispositioned: true,
    requiresNoInvariantBreakingOpenFinding: true,
    requiresNormallyNoHighSeverityOpenFinding: true,
  })) {
    blockers.push({
      code: 'RELEASE_COMPLETION_STATE_INCONSISTENT',
      subjects: ['review-dispositions.completionPredicate'],
      message: 'G0 acceptance is not all-gates release completion.',
    });
  }

  return {
    gate: 'G0',
    ready: blockers.length === 0,
    blockerCount: blockers.length,
    blockers,
    evaluated: {
      adrs: expectedAdrs.length,
      g0Findings: g0Findings.length,
      activeCorePreimages: activeCorePreimages.length,
    },
  };
}

function reviewBundleBytes(bundle, path) {
  const bytes = bundle.fileBytesByPath?.[path];
  if (!(bytes instanceof Uint8Array)) throw new Error(`private review bundle is missing ${path}`);
  return bytes;
}

function reviewBundleJson(bundle, path) {
  return parseJsonBytesStrict(reviewBundleBytes(bundle, path), {
    source: path,
    maxBytes: 16 * 1024 * 1024,
    maxDepth: 256,
  });
}

function reviewBundleText(bundle, path) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(reviewBundleBytes(bundle, path));
  } catch (error) {
    throw new Error(`${path}: invalid UTF-8: ${error?.message || error}`);
  }
}

export async function loadV3G0ReadinessInputs({ registryDir, releaseEvidenceDir, rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const defaultRegistryDir = resolve(resolvedRoot, 'docs/schema/v3/registry');
  const defaultReleaseEvidenceDir = resolve(resolvedRoot, 'docs/schema/v3/release-evidence');
  assert(!registryDir || resolve(registryDir) === defaultRegistryDir, 'G0 exact-snapshot loading does not permit an alternate registry directory');
  assert(!releaseEvidenceDir || resolve(releaseEvidenceDir) === defaultReleaseEvidenceDir, 'G0 exact-snapshot loading does not permit an alternate release-evidence directory');
  const privateReviewBundle = await buildV3PrivateReviewBundle({ rootDir: resolvedRoot, includeFileBytes: true });
  const registryPath = (name) => `docs/schema/v3/registry/${name}`;
  const readRegistry = (name) => reviewBundleJson(privateReviewBundle, registryPath(name));
  const adrCompleteness = readRegistry('adr-completeness.json');
  const internalAdrEntries = privateReviewBundle.manifest.files
    .map((entry) => entry.path)
    .filter((path) => /^docs\/internal\/rework-v3\/decisions\/\d{3}-.*\.md$/.test(path))
    .map((path) => ({
      markdown: reviewBundleText(privateReviewBundle, path),
      name: path.slice(path.lastIndexOf('/') + 1),
    }))
    .sort((left, right) => compareText(left.name, right.name));
  const internalAdrRecords = scanInternalAdrMarkdownRecords(internalAdrEntries);
  const dependencyHeaderRecords = Object.fromEntries(internalAdrEntries.map((entry) => [
    entry.name.slice(0, 3),
    parseAcceptanceDependencyHeader(entry.markdown, entry.name),
  ]));
  const releaseEvidenceSchemaFiles = privateReviewBundle.manifest.files
    .map((entry) => entry.path)
    .filter((path) => /^docs\/schema\/v3\/release-evidence\/[^/]+\.schema\.json$/.test(path))
    .map((path) => path.slice(path.lastIndexOf('/') + 1))
    .sort(compareText);
  const releaseEvidenceSchemas = {};
  for (const name of releaseEvidenceSchemaFiles) {
    releaseEvidenceSchemas[name] = reviewBundleJson(privateReviewBundle, `docs/schema/v3/release-evidence/${name}`);
  }
  return {
    adrCompleteness,
    algorithms: readRegistry('algorithms.json'),
    approvalVerification: {
      authorityInputPath: null,
      authorityInputSha3_512: null,
      authorityPolicyProfile: APPROVAL_AUTHORITY_PROFILE,
      profile: APPROVAL_EVIDENCE_PROFILE,
      status: 'unsupported-no-production-verifier',
      verifiedReceipts: [],
      verifierBundlePath: null,
      verifierSha3_512: null,
    },
    browserInventorySchema: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/browser-execution/browser-persistence-surface-inventory.schema.json',
    ),
    browserPlan: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/browser-execution/qualification-plan.json',
    ),
    browserSentinels: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/browser-execution/sentinels.json',
    ),
    computedReviewBundle: privateReviewBundle,
    computedReviewRevision: privateReviewBundle.reviewRevision,
    constructionGates: readRegistry('construction-gates.json'),
    coreSchemas: {
      archiveState: reviewBundleJson(privateReviewBundle, 'docs/schema/v3/archive-state.schema.json'),
      custodyCohort: reviewBundleJson(privateReviewBundle, 'docs/schema/v3/custody-cohort.schema.json'),
      commonTypes: reviewBundleJson(privateReviewBundle, 'docs/schema/v3/common-types.schema.json'),
    },
    corpusIndex: reviewBundleJson(privateReviewBundle, 'docs/schema/corpus/v3/index.json'),
    dependencies: readRegistry('adr-dependencies.json'),
    dependencyHeaderRecords,
    documentedDependencyLayers: parseDocumentedLayers(
      reviewBundleText(privateReviewBundle, 'docs/internal/rework-v3/decisions/README.md'),
    ),
    errorCodes: readRegistry('error-codes.json'),
    internalAdrRecords,
    internalDependencyManifest: reviewBundleJson(
      privateReviewBundle,
      'docs/internal/rework-v3/decisions/dependencies.json',
    ),
    internalInvariantIds: extractReviewInvariantIds(
      reviewBundleText(privateReviewBundle, 'docs/internal/rework-v3/review-brief.md'),
    ),
    objectTypes: readRegistry('object-types.json'),
    preimages: readRegistry('preimages.json'),
    providerAuditScopes: readRegistry('provider-audit-scopes.json'),
    providerCandidates: readRegistry('provider-candidates.json'),
    providerOperations: readRegistry('provider-operations.json'),
    providerProbes: readRegistry('provider-probes.json'),
    releaseEvidenceRegistry: reviewBundleJson(privateReviewBundle, 'docs/schema/v3/release-evidence/registry.json'),
    releaseEvidenceInventory: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/release-evidence/offline-input-inventory.json',
    ),
    releaseEvidencePlan: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/release-evidence/reproducibility-plan.json',
    ),
    releaseEvidenceSchemaFiles,
    releaseEvidenceSchemas,
    releaseEvidenceLockfile: reviewBundleJson(privateReviewBundle, 'package-lock.json'),
    reviewDispositions: parseJsonBytesStrict(
      await readBoundedV3ReviewFile(
        resolve(resolvedRoot, 'docs/schema/v3/registry/review-dispositions.json'),
        16 * 1024 * 1024,
        'docs/schema/v3/registry/review-dispositions.json',
      ),
      {
        source: 'docs/schema/v3/registry/review-dispositions.json',
        maxBytes: 16 * 1024 * 1024,
        maxDepth: 256,
      },
    ),
    reviewFindings: readRegistry('review-findings.json'),
    reviewInvariants: readRegistry('review-invariants.json'),
    resourcePlan: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/resource-measurements/plan.json',
    ),
    signaturePurposes: readRegistry('signature-purposes.json'),
  };
}

export async function runV3G0ReadinessCheck(options) {
  return evaluateV3G0Readiness(await loadV3G0ReadinessInputs(options));
}

async function main() {
  const report = await runV3G0ReadinessCheck();
  if (report.ready) {
    console.log(`V3 G0 readiness: READY (${report.evaluated.adrs} ADRs, ${report.evaluated.g0Findings} G0 findings, ${report.evaluated.activeCorePreimages} active core preimages)`);
    return;
  }

  console.error(`V3 G0 readiness: BLOCKED (${report.blockerCount} blocker classes)`);
  for (const blocker of report.blockers) {
    console.error(`- ${blocker.code} [${blocker.subjects.join(', ')}]: ${blocker.message}`);
  }
  process.exitCode = 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 G0 readiness: FAIL: ${error.message}`);
    process.exit(1);
  });
}
