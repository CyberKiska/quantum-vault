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
import {
  V3_RELEASE_EVIDENCE_COMPLETE_ROLE_GRAPH_STATE,
  verifyV3ReleaseEvidenceG0AcceptedDisabledCandidate,
} from './verify-v3-release-evidence.mjs';
import { verifyV3PreimageKat } from './lib/v3-preimage-kat.mjs';
import { verifyV3PreimageKatBundle } from './verify-v3-preimage-kats.mjs';
import {
  loadV3PrivateReviewPacketFile,
  V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS,
} from './lib/v3-private-review-packet.mjs';
import {
  summarizeV3PreimageSourceContract,
  verifyV3PreimageSourceContract,
} from './lib/v3-preimage-source-extractor.mjs';
import {
  V3_RELEASE_EVIDENCE_RELATIONSHIPS,
} from './lib/v3-release-evidence-graph.mjs';
import { verifyV3ReleaseEvidenceInstanceBundle } from './verify-v3-release-evidence-instances.mjs';
import {
  V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
  verifyV3GroundworkBaselineAgainstCurrent,
  verifyV3GroundworkBaselineRecord,
} from './lib/v3-groundwork-baseline.mjs';
import {
  captureV3GroundworkBaseline,
  verifyV3GroundworkBaselineSourceAgainstRepository,
} from './capture-v3-groundwork-baseline.mjs';
import {
  assertV3G0CryptographicallyVerifiedAuthorizationReport,
  verifyV3G0ApprovalSet,
} from './lib/v3-g0-approval.mjs';
import {
  V3_G0_SUCCESSOR_PHASE,
  V3_M1_DELTA_POLICY_DIGEST,
} from './lib/v3-g0-transition.mjs';
import {
  V3_G0_DISPOSITION_SNAPSHOT_PROFILE,
  buildV3G0DispositionSnapshot,
  computeV3G0DispositionDigest,
} from './lib/v3-g0-disposition.mjs';
import {
  V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
  assertV3G0AcceptanceSnapshotEqual,
  captureV3G0AcceptanceSnapshot,
  verifyV3G0AcceptanceSnapshot,
} from './lib/v3-g0-acceptance-snapshot.mjs';
import {
  V3_REVIEW_PHASE_MAX_BYTES,
  V3_REVIEW_PHASE_PATH,
  assertV3ReviewPhaseRecord,
} from './lib/v3-phase.mjs';
import {
  V3_G0_PREAUTHORIZATION_READINESS_PROFILE,
  buildV3G0FinalReadinessReport,
  buildV3G0PreauthorizationReadinessReport,
  digestV3G0PreauthorizationReadinessReport,
  v3G0ReadinessContentReference,
} from './lib/v3-g0-readiness-core.mjs';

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
  'representationEntryId',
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
const PRINCIPAL_ID = /^principal:[a-z0-9][a-z0-9._-]{2,63}$/;
const REVIEW_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/review-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const APPROVAL_EVIDENCE_PATH = /^docs\/internal\/rework-v3\/approval-evidence\/[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;
const RELEASE_RELATIONSHIP_CONTRACT_SHA3_512 = 'ab208f1a0a6f7a55efdb6413ada9575ac444185db19c26bb5d8c129896a45f2ab313024e6dced551d1706a12039c3e7de0f3fc0f073eaf1f18d80ba414ece540';
const MAX_AUTHORITY_POLICY_BYTES = 16 * 1024 * 1024;
const MAX_APPROVAL_ENVELOPE_BYTES = 1024 * 1024;
const RUNTIME_REVIEW_CLOSURE_PATHS = Object.freeze([...new Set([
  ...V3_PRIVATE_REVIEW_BUNDLED_SCRIPT_PATHS,
  'scripts/lib/v3-g0-acceptance-snapshot.mjs',
  'scripts/lib/v3-g0-disposition.mjs',
  'scripts/lib/v3-g0-readiness-core.mjs',
  'scripts/lib/v3-g0-transition.mjs',
  'src/core/crypto/manifest/jcs.js',
  'src/core/crypto/manifest/strict-json.js',
])]);
const RELEASE_INSTANCE_SCHEMA_FILES = Object.freeze([
  'audit-scope.schema.json',
  'common.schema.json',
  'implementation-manifest.schema.json',
  'offline-input-archive.schema.json',
  'provenance.schema.json',
  'release-evidence-snapshot.schema.json',
  'release-preservation-inventory.schema.json',
  'reproduction.schema.json',
  'sbom-envelope.schema.json',
  'test-evidence.schema.json',
  'vulnerability-snapshot.schema.json',
]);

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function isCanonicalPrincipal(value) {
  return typeof value === 'string' && PRINCIPAL_ID.test(value);
}

function normalizedIdentity(value) {
  return typeof value === 'string' ? value.trim().toLocaleLowerCase('en-US') : '';
}

function hasIndependentReviewers(value, disallowedIdentities = []) {
  const disallowed = new Set(disallowedIdentities.map(normalizedIdentity));
  return Array.isArray(value)
    && value.length > 0
    && new Set(value).size === value.length
    && value.every(isCanonicalPrincipal)
    && value.every((reviewer) => !disallowed.has(normalizedIdentity(reviewer)));
}

function addBlocker(blockers, code, subjects, message) {
  const normalizedSubjects = [...new Set(subjects)].sort(compareText);
  if (normalizedSubjects.length > 0) {
    blockers.push({ code, subjects: normalizedSubjects, message });
  }
}

function assertInputShape({
  acceptanceSnapshotVerification,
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
  groundworkBaselineVerification,
  internalAdrRecords,
  internalDependencyManifest,
  internalInvariantIds,
  objectTypes,
  preimages,
  preimageSourceVerification,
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
  releaseEvidenceVerifierVerification,
  reviewInputVerification,
  reviewDispositions,
  reviewFindings,
  reviewInvariants,
  reviewPhaseVerification,
  resourcePlan,
  signaturePurposes,
}) {
  assert(acceptanceSnapshotVerification && typeof acceptanceSnapshotVerification === 'object', 'G0 acceptance-snapshot verification state is missing');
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
  assert(preimageSourceVerification && typeof preimageSourceVerification === 'object', 'preimage source-verifier state is missing');
  assert(computedReviewRevision && typeof computedReviewRevision === 'object', 'computed private review revision is missing');
  assert(computedReviewBundle?.manifest && Array.isArray(computedReviewBundle.manifest.files), 'computed private review bundle manifest is missing');
  assert(reviewInputVerification && typeof reviewInputVerification === 'object', 'private review input-verification state is missing');
  assert(reviewPhaseVerification && typeof reviewPhaseVerification === 'object', 'review-phase verification state is missing');
  assert(groundworkBaselineVerification && typeof groundworkBaselineVerification === 'object', 'groundwork baseline-verification state is missing');
  assert(releaseEvidenceVerifierVerification && typeof releaseEvidenceVerifierVerification === 'object', 'release-evidence verifier state is missing');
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

export { computeV3G0DispositionDigest };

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

function preimageVectorIsBound(entry, bundleFilesByPath, bundleBytesByPath, preimageSourceVerification) {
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
    if (entry.sourceContract != null
      && (!Array.isArray(preimageSourceVerification?.verifiedKatIds)
        || !preimageSourceVerification.verifiedKatIds.includes(entry.id))) return false;
    return true;
  } catch {
    return false;
  }
}

function preimageSourcesAreResolved(
  entry,
  bundleFilesByPath,
  bundleBytesByPath,
  objectTypesById,
  preimageSourceVerification,
) {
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
    if (entry.sourceContract != null) {
      if (preimageSourceVerification.status !== 'verified-bundled-source-contract'
        || !Array.isArray(preimageSourceVerification.sourceBindings)) return false;
      const binding = preimageSourceVerification.sourceBindings.find((candidate) => candidate.preimageId === entry.id);
      if (!binding || binding.entrySha3_512 !== entry.sourceContract.entrySha3_512) return false;
      if (entry.sourceContract.bundlePath !== 'docs/schema/v3/preimage-sources/registry.json'
        || entry.sourceContract.format !== 'quantum-vault-v3-preimage-source-registry/v1'
        || entry.sourceContract.preimageId !== entry.id) return false;
      return JSON.stringify(entry.fields.map((field) => ({ id: field.id, source: field.source, type: field.type })))
        === JSON.stringify(binding.fields);
    }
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
  if (!Array.isArray(gate?.approvalEvidence) || !Array.isArray(gate?.independentReviewers)) return false;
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

function verifiedAuthorizationReport(gate, verification, expectedTransitionContext) {
  try {
    if (!gate || !exactApprovalEvidenceIsStructurallyBound(gate)
      || !verification || typeof verification !== 'object' || Array.isArray(verification)) return null;
    if (JSON.stringify(Object.keys(verification).sort(compareText)) !== JSON.stringify([
      'authorityInputSha3_512', 'envelopeInputPaths', 'envelopeInputSha3_512', 'envelopes',
      'policy', 'status',
    ])) return null;
    if (verification.status !== 'loaded-pinned-local-inputs'
      || !SHA3_512_HEX.test(verification.authorityInputSha3_512)
      || !Array.isArray(verification.envelopeInputSha3_512)
      || !Array.isArray(verification.envelopeInputPaths)
      || !Array.isArray(verification.envelopes)
      || verification.envelopeInputSha3_512.length !== verification.envelopes.length
      || verification.envelopeInputPaths.length !== verification.envelopes.length
      || new Set(verification.envelopeInputSha3_512).size !== verification.envelopeInputSha3_512.length) return null;
    const authorityDigest = createHash('sha3-512')
      .update(canonicalizeJsonToBytes(verification.policy)).digest('hex');
    if (authorityDigest !== verification.authorityInputSha3_512) return null;
    for (const [index, envelope] of verification.envelopes.entries()) {
      const digest = createHash('sha3-512').update(canonicalizeJsonToBytes(envelope)).digest('hex');
      if (digest !== verification.envelopeInputSha3_512[index]) return null;
    }
    const report = verifyV3G0ApprovalSet({
      policy: verification.policy,
      envelopes: verification.envelopes,
      expectedAuthorityPolicyDigest: verification.authorityInputSha3_512,
      subjectReviewRevisionDigest: gate.subjectReviewRevisionDigest,
      dispositionDigest: gate.dispositionDigest,
      expectedTransitionContext,
    });
    assertV3G0CryptographicallyVerifiedAuthorizationReport(report);
    const evidenceByPrincipalRole = new Map(gate.approvalEvidence.map((entry) => [
      `${entry.role}\u0000${entry.principal}`,
      entry,
    ]));
    if (evidenceByPrincipalRole.size !== gate.approvalEvidence.length
      || report.verifiedReceipts.length !== gate.approvalEvidence.length) return null;
    const inputPathByDigest = new Map(verification.envelopeInputSha3_512.map((digest, index) => [
      digest,
      verification.envelopeInputPaths[index],
    ]));
    for (const receipt of report.verifiedReceipts) {
      const evidence = evidenceByPrincipalRole.get(`${receipt.role}\u0000${receipt.principal}`);
      if (!evidence
        || receipt.envelopeSha3_512 !== evidence.signatureEnvelopeSha3_512
        || inputPathByDigest.get(receipt.envelopeSha3_512) !== evidence.signatureEnvelopePath) return null;
    }
    return report.subjectReviewRevisionDigest === gate.subjectReviewRevisionDigest
      && report.dispositionDigest === gate.dispositionDigest
      ? report
      : null;
  } catch {
    return null;
  }
}

function tryVerifyV3G0PinnedAuthorizationInputs(options) {
  exactOptionKeys(
    options,
    new Set(['expectedTransitionContext', 'gateSignoff', 'verification']),
    'pinned G0 authorization verification options',
  );
  return verifiedAuthorizationReport(
    options.gateSignoff,
    options.verification,
    options.expectedTransitionContext,
  );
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
 * Computes the authorization-independent G0 predicate. The resulting canonical
 * report binds the exact non-circular disposition-ledger projection. The
 * projection excludes only approval evidence and the two gate-level digests
 * that are independently checked during final authorization verification.
 */
function evaluateV3G0PreauthorizationReadiness(inputs) {
  assertInputShape(inputs);
  const {
    acceptanceSnapshotVerification,
    adrCompleteness,
    algorithms,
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
    groundworkBaselineVerification,
    internalAdrRecords,
    internalDependencyManifest,
    internalInvariantIds,
    objectTypes,
    providerAuditScopes,
    providerCandidates,
    providerOperations,
    providerProbes,
    preimageSourceVerification,
    releaseEvidenceRegistry,
    releaseEvidenceInventory,
    releaseEvidencePlan,
    releaseEvidenceSchemaFiles,
    releaseEvidenceSchemas,
    releaseEvidenceLockfile,
    releaseEvidenceVerifierVerification,
    reviewInputVerification,
    reviewDispositions,
    reviewFindings,
    reviewInvariants,
    reviewPhaseVerification,
    resourcePlan,
    signaturePurposes,
    preimages,
  } = inputs;
  const blockers = [];
  const bundleFilesByPath = new Map(
    computedReviewBundle.manifest.files.map((entry) => [entry.path, entry]),
  );
  if (reviewInputVerification.status !== 'verified-whole-packet-runtime-closure') {
    blockers.push({
      code: 'G0_PRIVATE_REVIEW_LANE_UNAVAILABLE',
      subjects: ['offline-private-review-input'],
      message: 'G0 requires an immutable private review packet authenticated by an independently supplied whole-packet SHA3-512 digest; a live-directory bundle or reviewRevision alone is diagnostic only.',
    });
    blockers.push({
      code: 'G0_PRIVATE_BUNDLE_CONTAINMENT_UNAVAILABLE',
      subjects: ['private-review-bundle-filesystem'],
      message: 'G0 requires the bounded non-extracting packet parser and its exact bundled runtime closure; live userspace directory collection remains generation-only.',
    });
  }
  if (groundworkBaselineVerification.status !== 'verified-exact-current-protected-tree') {
    blockers.push({
      code: 'G0_PROTECTED_BASELINE_MANIFEST_UNAVAILABLE',
      subjects: ['groundwork-protected-baseline'],
      message: 'G0 requires an externally file-digest-pinned v2 groundwork baseline record whose protected manifest exactly matches a fresh clean-tree capture.',
    });
  }
  if (reviewPhaseVerification.status !== 'verified-packet-live-g0-review'
    || reviewPhaseVerification.phaseRecord?.phase !== 'g0-review') {
    blockers.push({
      code: 'G0_REVIEW_PHASE_NOT_BOUND',
      subjects: [reviewPhaseVerification.phaseRecord?.phase || 'unavailable-review-phase'],
      message: 'G0 preauthorization requires the exact closed g0-review phase record to be byte-identical in the authenticated private packet and live Git-pinned control, and to bind the supplied v2 groundwork baseline.',
    });
  }
  let acceptanceSnapshotBound = false;
  try {
    const snapshot = acceptanceSnapshotVerification.snapshot;
    verifyV3G0AcceptanceSnapshot(snapshot);
    assert(acceptanceSnapshotVerification.status === 'verified-live-acceptance-snapshot', 'acceptance snapshot was not verifier-captured');
    assert(groundworkBaselineVerification.status === 'verified-exact-current-protected-tree', 'acceptance snapshot lacks a verified groundwork baseline');
    assert(snapshot.subject.groundworkBaselineRef.digestValue
      === groundworkBaselineVerification.recordDigestValue, 'acceptance snapshot binds a different groundwork baseline');
    acceptanceSnapshotBound = true;
  } catch {
    blockers.push({
      code: 'G0_ACCEPTANCE_SNAPSHOT_UNAVAILABLE',
      subjects: ['verifier-owned-acceptance-snapshot'],
      message: 'G0 requires a verifier-captured acceptance snapshot that re-establishes the exact protected baseline and absence of every fixed M1 implementation root.',
    });
  }
  addBlocker(
    blockers,
    'G0_REGISTRY_STATE_INCONSISTENT',
    [
      ...(adrCompleteness.format === 'quantum-vault-v3-adr-completeness-registry/v2' && adrCompleteness.status === 'g0-accepted' ? [] : ['adr-completeness']),
      ...(dependencies.format === 'quantum-vault-v3-adr-dependency-registry/v1' && dependencies.status === 'accepted' ? [] : ['adr-dependencies']),
      ...(reviewFindings.format === 'quantum-vault-v3-review-finding-registry/v1' && reviewFindings.status === 'accepted-review-input' ? [] : ['review-findings']),
      ...(reviewInvariants.format === 'quantum-vault-v3-review-invariant-registry/v1' && reviewInvariants.status === 'accepted-review-input' ? [] : ['review-invariants']),
      ...(reviewDispositions.format === 'quantum-vault-v3-review-disposition-registry/v2' ? [] : ['review-dispositions-format']),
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
        || completeness.ownerStates?.implementationPrincipal !== 'named'
        || !disposition
        || !isCanonicalPrincipal(disposition.accountableOwner)
        || !isCanonicalPrincipal(disposition.implementationPrincipal);
    }),
    'Every ADR needs canonical accountable decision and implementation principals; a descriptive implementation scope is not authority.',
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
        || !hasIndependentReviewers(disposition.independentReviewers, [
          disposition.accountableOwner,
          disposition.implementationPrincipal,
        ]);
    }),
    'Every ADR needs independent semantic review, reviewer identity, and explicit acceptance eligibility.',
  );
  const principalBindingMismatches = [];
  for (const adr of expectedAdrs) {
    const source = sourcesByAdr.get(adr);
    const disposition = dispositionsByAdr.get(adr);
    if (!source
      || !disposition
      || source.sourceHeaders?.decisionOwner !== disposition.accountableOwner
      || source.sourceHeaders?.implementationPrincipal !== disposition.implementationPrincipal) {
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
    'Each accepted ADR must name the exact same canonical decision-owner, implementation, and independent-reviewer principals in its source header and disposition record.',
  );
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
        || !isCanonicalPrincipal(finding.assignedOwner);
    }).map((finding) => finding.id),
    'Every G0 finding needs an assigned canonical accountable principal and a verified-fixed disposition; other closure modes remain disabled until they have a discriminated evidence contract.',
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
      .filter((entry) => !preimageVectorIsBound(
        entry,
        bundleFilesByPath,
        computedReviewBundle.fileBytesByPath,
        preimageSourceVerification,
      ))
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
        preimageSourceVerification,
      ))
      .map((entry) => entry.id),
    'Every dynamic preimage field source must resolve to an exact bundle-bound closed schema/member, registered dependency, or accepted artifact object type.',
  );
  if (preimageSourceVerification.status !== 'verified-bundled-source-contract') {
    blockers.push({
      code: 'G0_PREIMAGE_EXTRACTION_VERIFIER_UNAVAILABLE',
      subjects: ['preimage-source-extraction'],
      message: 'G0 requires the exact packet-bundled extractor runtime, verified closed preimage source contract, and source-instance-to-frame-to-SHA3-512 KAT joins. Residual preimage grammars remain separate blockers.',
    });
  }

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
    ...(releaseEvidenceRegistry.referenceDag?.completeness === V3_RELEASE_EVIDENCE_COMPLETE_ROLE_GRAPH_STATE ? [] : ['reference-dag']),
    ...((releaseEvidenceRegistry.referenceDag?.omittedObjectTypes || []).map((objectType) => `omitted:${objectType}`)),
  ];
  try {
    verifyV3ReleaseEvidenceG0AcceptedDisabledCandidate({
      registry: releaseEvidenceRegistry,
      schemas: releaseEvidenceSchemas,
      inventory: releaseEvidenceInventory,
      plan: releaseEvidencePlan,
      lockfile: releaseEvidenceLockfile,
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
  if (releaseEvidenceVerifierVerification.status !== 'verified-bundled-positive-adversarial-instance-contract') {
    blockers.push({
      code: 'G0_RELEASE_EVIDENCE_INSTANCE_VERIFIER_UNAVAILABLE',
      subjects: [
        'release-evidence-portable-carrier-and-transitive-resources',
        'release-evidence-positive-adversarial-instance-vectors',
      ],
      message: 'G0 requires the exact packet-bundled instance verifier, portable carrier/resource closure, and positive plus adversarial bundle-bound vectors. A negative missing-root probe proves only fail-closed mechanism wiring and does not clear cross-object, carrier, identity, graph, or later release-evidence requirements.',
    });
  }

  let dispositionSnapshotRef = null;
  try {
    buildV3G0DispositionSnapshot(reviewDispositions);
    dispositionSnapshotRef = v3G0ReadinessContentReference(
      V3_G0_DISPOSITION_SNAPSHOT_PROFILE,
      computeV3G0DispositionDigest(reviewDispositions),
    );
  } catch (error) {
    blockers.push({
      code: 'G0_DISPOSITION_SNAPSHOT_INVALID',
      subjects: [`G0-disposition-snapshot:${error?.message || error}`],
      message: 'G0 requires one exact authorization-independent disposition snapshot over every non-circular review-ledger semantic.',
    });
  }

  return buildV3G0PreauthorizationReadinessReport({
    blockers,
    evaluated: {
      activeCorePreimages: activeCorePreimages.length,
      adrs: expectedAdrs.length,
      g0Findings: g0Findings.length,
    },
    evidenceRefs: {
      acceptanceSnapshot: acceptanceSnapshotBound
        ? v3G0ReadinessContentReference(
          V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
          acceptanceSnapshotVerification.snapshot.digestValue,
        )
        : null,
      dispositionSnapshot: dispositionSnapshotRef,
      groundworkBaseline: groundworkBaselineVerification.status === 'verified-exact-current-protected-tree'
        ? v3G0ReadinessContentReference(
          groundworkBaselineVerification.record.preimageProfile,
          groundworkBaselineVerification.recordDigestValue,
        )
        : null,
      privateReviewPacket: reviewInputVerification.status === 'verified-whole-packet-runtime-closure'
        ? v3G0ReadinessContentReference(
          computedReviewBundle.packetIdentity.preimageProfile,
          reviewInputVerification.packetDigestValue,
        )
        : null,
      reviewRevision: reviewInputVerification.status === 'verified-whole-packet-runtime-closure'
        ? v3G0ReadinessContentReference(
          computedReviewRevision.preimageProfile,
          computedReviewRevision.digestValue,
        )
        : null,
    },
  });
}

/**
 * Recomputes preauthorization from raw loaded evidence, then verifies the
 * separate deployment-local sign-off and cryptographic approval receipts over
 * that exact preauthorization digest. No caller-supplied readiness report is
 * accepted by this API.
 */
function recomputeV3G0Readiness(inputs) {
  const preauthorizationReport = evaluateV3G0PreauthorizationReadiness(inputs);
  const blockers = preauthorizationReport.result === 'blocked'
    ? structuredClone(preauthorizationReport.blockers)
    : [];
  let authorizationReport = null;
  let transitionContext = null;

  if (preauthorizationReport.result === 'preauthorized-pending-signatures') {
    const { approvalVerification, computedReviewRevision, reviewDispositions } = inputs;
    if (reviewDispositions.status !== 'g0-accepted-later-gates-blocked') {
      blockers.push({
        code: 'G0_LEDGER_STATE_INCONSISTENT',
        subjects: ['review-dispositions.status'],
        message: 'Final G0 readiness requires the ledger to record G0 acceptance while preserving every later gate blocker.',
      });
    }

    const g0Signoffs = reviewDispositions.gateSignoffs.filter((entry) => entry.gate === 'G0');
    const g0Signoff = g0Signoffs.length === 1 ? g0Signoffs[0] : null;
    const expectedDispositionDigest = preauthorizationReport.evidenceRefs.dispositionSnapshot.digestValue;
    if (!g0Signoff
      || JSON.stringify(Object.keys(g0Signoff).sort(compareText)) !== JSON.stringify([
        'approvalEvidence', 'conformingBytesEnabled', 'corpusBuildEvidenceAvailable', 'decisionOwner',
        'dispositionDigest', 'findingsClosed', 'gate', 'independentReviewers', 'status',
        'subjectReviewRevisionDigest',
      ])
      || g0Signoff.status !== 'accepted'
      || !isCanonicalPrincipal(g0Signoff.decisionOwner)
      || !hasIndependentReviewers(g0Signoff.independentReviewers, [g0Signoff.decisionOwner])
      || g0Signoff.findingsClosed !== true
      || g0Signoff.conformingBytesEnabled !== false
      || g0Signoff.corpusBuildEvidenceAvailable !== false
      || g0Signoff.subjectReviewRevisionDigest !== computedReviewRevision.digestValue
      || g0Signoff.dispositionDigest !== expectedDispositionDigest) {
      blockers.push({
        code: 'G0_SIGNOFF_ABSENT',
        subjects: ['G0'],
        message: 'Final G0 readiness requires one exact accepted sign-off with a canonical decision owner, distinct independent reviewer(s), closed G0 findings, disabled conforming bytes, and the recomputed review/disposition bindings.',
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
      'Final G0 readiness requires every gate record to remain present exactly once.',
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
      'Final G0 readiness must leave every later gate blocked and must not enable conforming bytes.',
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

    transitionContext = {
      acceptanceSnapshotDigest: preauthorizationReport.evidenceRefs.acceptanceSnapshot.digestValue,
      groundworkBaselineDigest: preauthorizationReport.evidenceRefs.groundworkBaseline.digestValue,
      m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST,
      preauthorizationReadinessDigest: digestV3G0PreauthorizationReadinessReport(preauthorizationReport),
      privateReviewPacketDigest: preauthorizationReport.evidenceRefs.privateReviewPacket.digestValue,
      successorPhase: V3_G0_SUCCESSOR_PHASE,
    };
    authorizationReport = verifiedAuthorizationReport(
      g0Signoff,
      approvalVerification,
      transitionContext,
    );
    if (authorizationReport === null) {
      blockers.push({
        code: 'G0_AUTHENTICATED_APPROVAL_UNAVAILABLE',
        subjects: ['G0'],
        message: 'Final G0 readiness requires quorum-valid ML-DSA-87 receipts under an independently digest-pinned deployment-local authority policy over the exact review revision, disposition snapshot, private packet, baseline, acceptance snapshot, preauthorization report, M1 policy, and successor phase.',
      });
    }
  }

  if (blockers.length > 0) authorizationReport = null;
  const finalReport = buildV3G0FinalReadinessReport({
    authorizationReport,
    blockers,
    preauthorizationReport,
  });
  return structuredClone({
    authorizationReport,
    finalReport,
    preauthorizationReport,
    transitionContext,
  });
}

function evaluateV3G0Readiness(inputs) {
  return recomputeV3G0Readiness(inputs).finalReport;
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

function digestHex(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function exactOptionKeys(options, allowedKeys, label) {
  assert(options && typeof options === 'object' && !Array.isArray(options), `${label} must be an object`);
  for (const key of Object.keys(options)) assert(allowedKeys.has(key), `${label} has unknown member ${key}`);
}

function optionPairIsComplete(options, pathMember, digestMember, label) {
  const hasPath = options[pathMember] !== undefined;
  const hasDigest = options[digestMember] !== undefined;
  assert(hasPath === hasDigest, `${label} requires both ${pathMember} and ${digestMember}`);
  if (!hasPath) return false;
  assert(typeof options[pathMember] === 'string' && options[pathMember].length > 0, `${label} path must be nonempty`);
  assert(typeof options[digestMember] === 'string' && SHA3_512_HEX.test(options[digestMember]), `${label} digest must be 128 lowercase hexadecimal characters`);
  return true;
}

function normalizeV3G0ReadinessOptions(options = {}) {
  exactOptionKeys(options, new Set([
    'approvalEnvelopes',
    'authorityPolicyPath',
    'authorityPolicySha3_512',
    'groundworkBaselinePath',
    'groundworkBaselineSha3_512',
    'registryDir',
    'releaseEvidenceDir',
    'reviewPacketPath',
    'reviewPacketSha3_512',
    'rootDir',
  ]), 'G0 readiness options');
  const normalized = {
    ...options,
    ...(Array.isArray(options.approvalEnvelopes) ? {
      approvalEnvelopes: options.approvalEnvelopes.map((entry) => (
        entry && typeof entry === 'object' && !Array.isArray(entry) ? { ...entry } : entry
      )),
    } : {}),
  };
  const hasPacket = optionPairIsComplete(normalized, 'reviewPacketPath', 'reviewPacketSha3_512', 'private review packet input');
  const hasBaseline = optionPairIsComplete(normalized, 'groundworkBaselinePath', 'groundworkBaselineSha3_512', 'groundwork baseline input');
  const hasAuthority = optionPairIsComplete(normalized, 'authorityPolicyPath', 'authorityPolicySha3_512', 'G0 authority policy input');
  const hasEnvelopes = normalized.approvalEnvelopes !== undefined;
  if (hasAuthority || hasEnvelopes) {
    assert(hasAuthority, 'G0 approval input requires a digest-pinned authority policy');
    assert(hasPacket, 'G0 approval input requires a digest-pinned private review packet');
    assert(hasBaseline, 'G0 approval input requires a verified digest-pinned groundwork baseline');
    assert(Array.isArray(normalized.approvalEnvelopes)
      && normalized.approvalEnvelopes.length > 0
      && normalized.approvalEnvelopes.length <= 64, 'G0 approval input requires one to 64 envelope inputs');
    const paths = new Set();
    const digests = new Set();
    for (const [index, envelope] of normalized.approvalEnvelopes.entries()) {
      exactOptionKeys(envelope, new Set(['path', 'sha3_512']), `G0 approval envelope input ${index}`);
      assert(typeof envelope.path === 'string'
        && APPROVAL_EVIDENCE_PATH.test(envelope.path)
        && !envelope.path.split('/').includes('..'), `G0 approval envelope input ${index} path must be one canonical portable approval-evidence path`);
      assert(typeof envelope.sha3_512 === 'string' && SHA3_512_HEX.test(envelope.sha3_512), `G0 approval envelope input ${index} digest is invalid`);
      assert(!paths.has(envelope.path), `G0 approval envelope input repeats path ${envelope.path}`);
      assert(!digests.has(envelope.sha3_512), `G0 approval envelope input repeats digest ${envelope.sha3_512}`);
      paths.add(envelope.path);
      digests.add(envelope.sha3_512);
    }
  } else {
    assert(!hasAuthority && !hasEnvelopes, 'G0 approval inputs are incomplete');
    normalized.approvalEnvelopes = [];
  }
  if (Array.isArray(normalized.approvalEnvelopes)) {
    normalized.approvalEnvelopes = Object.freeze(normalized.approvalEnvelopes.map((entry) => Object.freeze(entry)));
  }
  return Object.freeze({ ...normalized, hasApproval: hasAuthority, hasBaseline, hasPacket });
}

export function parseV3G0ReadinessArguments(args) {
  assert(Array.isArray(args), 'G0 readiness arguments must be an array');
  const singletonMembers = new Map([
    ['--review-packet', 'reviewPacketPath'],
    ['--review-packet-sha3-512', 'reviewPacketSha3_512'],
    ['--groundwork-baseline', 'groundworkBaselinePath'],
    ['--groundwork-baseline-sha3-512', 'groundworkBaselineSha3_512'],
    ['--authority-policy', 'authorityPolicyPath'],
    ['--authority-policy-sha3-512', 'authorityPolicySha3_512'],
  ]);
  const parsed = { approvalEnvelopes: [] };
  const envelopePaths = [];
  const envelopeDigests = [];
  for (let index = 0; index < args.length; index += 2) {
    const option = args[index];
    const value = args[index + 1];
    assert(typeof option === 'string' && option.startsWith('--'), `unexpected G0 readiness argument ${option}`);
    assert(typeof value === 'string' && value.length > 0 && !value.startsWith('--'), `${option} requires one value`);
    if (option === '--approval-envelope') {
      envelopePaths.push(value);
      continue;
    }
    if (option === '--approval-envelope-sha3-512') {
      envelopeDigests.push(value);
      continue;
    }
    const member = singletonMembers.get(option);
    assert(member, `unknown G0 readiness argument ${option}`);
    assert(parsed[member] === undefined, `duplicate G0 readiness argument ${option}`);
    parsed[member] = value;
  }
  assert(envelopePaths.length === envelopeDigests.length, 'each --approval-envelope requires one --approval-envelope-sha3-512');
  parsed.approvalEnvelopes = envelopePaths.map((path, index) => ({ path, sha3_512: envelopeDigests[index] }));
  if (parsed.approvalEnvelopes.length === 0) delete parsed.approvalEnvelopes;
  const checked = normalizeV3G0ReadinessOptions(parsed);
  if (parsed.approvalEnvelopes) parsed.approvalEnvelopes = checked.approvalEnvelopes;
  return Object.freeze(parsed);
}

async function assertPacketRuntimeClosure(bundle, rootDir) {
  for (const path of RUNTIME_REVIEW_CLOSURE_PATHS) {
    const bundled = reviewBundleBytes(bundle, path);
    const local = await readBoundedV3ReviewFile(
      resolve(rootDir, path),
      16 * 1024 * 1024,
      path,
      { rootDir },
    );
    assert(Buffer.from(local).equals(Buffer.from(bundled)), `private review packet runtime source differs from executing source: ${path}`);
  }
  const phaseRecord = parseJsonBytesStrict(
    reviewBundleBytes(bundle, V3_REVIEW_PHASE_PATH),
    {
      source: V3_REVIEW_PHASE_PATH,
      maxBytes: V3_REVIEW_PHASE_MAX_BYTES,
      maxDepth: 16,
    },
  );
  assertV3ReviewPhaseRecord(phaseRecord);
  const baselinePath = `docs/schema/v3/registry/groundwork-baselines/${phaseRecord.groundworkBaselineRef.digestValue}.json`;
  const baselineRecord = parseJsonBytesStrict(
    reviewBundleBytes(bundle, baselinePath),
    {
      source: baselinePath,
      maxBytes: V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
      maxDepth: 64,
    },
  );
  verifyV3GroundworkBaselineRecord(baselineRecord);
  assert(
    baselineRecord.digestAlgorithm === phaseRecord.groundworkBaselineRef.digestAlgorithm
      && baselineRecord.preimageProfile === phaseRecord.groundworkBaselineRef.preimageProfile
      && baselineRecord.digestValue === phaseRecord.groundworkBaselineRef.digestValue,
    'private review packet phase does not bind its bundled groundwork baseline record',
  );
}

function verifyBundledPreimageSourceMechanism(bundle, preimages, objectTypes) {
  const registryPath = 'docs/schema/v3/preimage-sources/registry.json';
  const registry = reviewBundleJson(bundle, registryPath);
  const schemaPaths = new Set();
  for (const record of registry.supportSchemas || []) schemaPaths.add(record.bundlePath);
  for (const entry of registry.entries || []) {
    if (entry?.source?.kind === 'fixed-schema') schemaPaths.add(entry.source.schemaBundlePath);
    for (const record of entry?.source?.schemas || []) schemaPaths.add(record.schemaBundlePath);
  }
  const schemaDocumentsByPath = new Map();
  for (const path of [...schemaPaths].sort(compareText)) {
    schemaDocumentsByPath.set(path, reviewBundleJson(bundle, path));
  }
  const contract = verifyV3PreimageSourceContract({ registry, schemaDocumentsByPath, preimages, objectTypes });
  const summary = summarizeV3PreimageSourceContract(contract);
  const katIndexPath = 'docs/schema/corpus/v3/preimages/index.json';
  const katIndex = reviewBundleJson(bundle, katIndexPath);
  const katFileBytesByPath = new Map();
  for (const record of katIndex.vectors || []) {
    katFileBytesByPath.set(record.katPath, reviewBundleBytes(bundle, record.katPath));
    katFileBytesByPath.set(record.sourcePath, reviewBundleBytes(bundle, record.sourcePath));
  }
  const katVerification = verifyV3PreimageKatBundle({
    contract,
    fileBytesByPath: katFileBytesByPath,
    indexBytes: reviewBundleBytes(bundle, katIndexPath),
    preimageRegistryBytes: reviewBundleBytes(bundle, 'docs/schema/v3/registry/preimages.json'),
  });
  return {
    extractablePreimages: contract.registry.entries.length,
    residualPreimages: contract.registry.residuals.length,
    sourceBindings: contract.registry.entries.map((entry) => ({
      entrySha3_512: digestHex(canonicalizeJsonToBytes(entry)),
      fields: entry.fields.map(({ id, source, type }) => ({ id, source, type })),
      preimageId: entry.preimageId,
    })),
    sourceRegistryTransitionSha3_512: summary.sourceRegistryTransitionSha3_512,
    status: 'verified-bundled-source-contract',
    verifiedKatIds: katVerification.extractablePreimages,
  };
}

function verifyBundledReleaseEvidenceMechanism(bundle, schemas) {
  const relationshipDigest = digestHex(canonicalizeJsonToBytes(V3_RELEASE_EVIDENCE_RELATIONSHIPS));
  assert(relationshipDigest === RELEASE_RELATIONSHIP_CONTRACT_SHA3_512, 'release-evidence relationship contract digest mismatch');
  const instanceSchemas = Object.fromEntries([...RELEASE_INSTANCE_SCHEMA_FILES, 'carrier-manifest.schema.json'].map((name) => {
    assert(schemas[name], `release-evidence instance schema is missing: ${name}`);
    return [name, schemas[name]];
  }));
  const indexPath = 'docs/schema/corpus/v3/release-evidence/index.json';
  const indexBytes = reviewBundleBytes(bundle, indexPath);
  const index = parseJsonBytesStrict(indexBytes, { source: indexPath, maxBytes: 64 * 1024, maxDepth: 16 });
  const carrierBytes = reviewBundleBytes(bundle, index.positive.carrierPath);
  const instance = verifyV3ReleaseEvidenceInstanceBundle({ carrierBytes, indexBytes, schemas: instanceSchemas });
  return {
    adversarialCases: instance.adversarialCases,
    carrierSha3_512: instance.carrierSha3_512,
    entries: instance.entries,
    relationshipContractSha3_512: relationshipDigest,
    status: instance.status,
  };
}

export function verifyV3G0GroundworkBaselineSnapshot({
  baselineBytes,
  currentRecord,
  expectedBaselineFileSha3_512,
}) {
  assert(baselineBytes instanceof Uint8Array, 'groundwork baseline input must be bytes');
  assert(baselineBytes.byteLength <= V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES, `groundwork baseline input exceeds ${V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES} bytes`);
  assert(SHA3_512_HEX.test(expectedBaselineFileSha3_512), 'expected groundwork baseline file digest is invalid');
  assert(digestHex(baselineBytes) === expectedBaselineFileSha3_512, 'groundwork baseline input file digest mismatch');
  const record = parseJsonBytesStrict(baselineBytes, {
    source: '<groundwork-baseline-input>',
    maxBytes: V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
    maxDepth: 64,
  });
  verifyV3GroundworkBaselineRecord(record);
  verifyV3GroundworkBaselineRecord(currentRecord);
  assert(JSON.stringify(record.subject.manifest.paths) === JSON.stringify(currentRecord.subject.manifest.paths), 'groundwork baseline protected path set differs from the current phase');
  verifyV3GroundworkBaselineAgainstCurrent(record, currentRecord.subject.manifest);
  return {
    inputFileSha3_512: expectedBaselineFileSha3_512,
    record,
    recordDigestValue: record.digestValue,
    status: 'verified-exact-current-protected-tree',
  };
}

export function parseV3G0PinnedCanonicalJsonBytes({ bytes, expectedSha3_512, inputKind }) {
  const maximumBytes = inputKind === 'authority-policy'
    ? MAX_AUTHORITY_POLICY_BYTES
    : inputKind === 'approval-envelope'
      ? MAX_APPROVAL_ENVELOPE_BYTES
      : null;
  assert(maximumBytes !== null, 'pinned G0 JSON input kind is invalid');
  assert(bytes instanceof Uint8Array, `G0 ${inputKind} input must be bytes`);
  assert(bytes.byteLength <= maximumBytes, `G0 ${inputKind} input exceeds ${maximumBytes} bytes`);
  assert(SHA3_512_HEX.test(expectedSha3_512), `G0 ${inputKind} expected digest is invalid`);
  assert(digestHex(bytes) === expectedSha3_512, `G0 ${inputKind} input file digest mismatch`);
  const value = parseJsonBytesStrict(bytes, {
    source: `<G0-${inputKind}-input>`,
    maxBytes: maximumBytes,
    maxDepth: 64,
  });
  assert(Buffer.from(canonicalizeJsonToBytes(value)).equals(Buffer.from(bytes)), `G0 ${inputKind} must be exact RFC8785 canonical JSON bytes`);
  return value;
}

async function readCanonicalPinnedJson(path, expectedSha3_512, inputKind, label, { rootDir } = {}) {
  assert(typeof path === 'string' && path.length > 0, `${label} path is missing`);
  assert(SHA3_512_HEX.test(expectedSha3_512), `${label} expected digest is invalid`);
  assert(['authority-policy', 'approval-envelope'].includes(inputKind), `${label} input kind is invalid`);
  const maximumBytes = inputKind === 'authority-policy'
    ? MAX_AUTHORITY_POLICY_BYTES
    : MAX_APPROVAL_ENVELOPE_BYTES;
  const bytes = await readBoundedV3ReviewFile(
    rootDir ? resolve(rootDir, path) : resolve(path),
    maximumBytes,
    label,
    rootDir ? { rootDir } : undefined,
  );
  return parseV3G0PinnedCanonicalJsonBytes({ bytes, expectedSha3_512, inputKind });
}

async function loadV3G0ReviewPhaseVerification({
  groundworkBaselineVerification,
  privateReviewBundle,
  resolvedRoot,
  verifiedPacket,
}) {
  const phasePath = V3_REVIEW_PHASE_PATH;
  const liveBytes = await readBoundedV3ReviewFile(
    resolve(resolvedRoot, phasePath),
    V3_REVIEW_PHASE_MAX_BYTES,
    phasePath,
    { rootDir: resolvedRoot },
  );
  const phaseRecord = parseJsonBytesStrict(liveBytes, {
    source: phasePath,
    maxBytes: V3_REVIEW_PHASE_MAX_BYTES,
    maxDepth: 16,
  });
  const packetBytes = verifiedPacket ? reviewBundleBytes(privateReviewBundle, phasePath) : null;
  let phaseValidationError = null;
  try {
    assertV3ReviewPhaseRecord(phaseRecord);
  } catch (error) {
    phaseValidationError = error;
  }
  const baselinePath = phaseValidationError
    ? null
    : `docs/schema/v3/registry/groundwork-baselines/${phaseRecord.groundworkBaselineRef.digestValue}.json`;
  let packetBaselineBytes = null;
  if (verifiedPacket && baselinePath !== null) {
    try {
      packetBaselineBytes = reviewBundleBytes(privateReviewBundle, baselinePath);
    } catch {
      // Converted to an explicit fail-closed status below.
    }
  }
  let status = 'live-directory-diagnostic';
  if (phaseValidationError) {
    status = 'invalid-closed-phase-record';
  } else if (verifiedPacket && !Buffer.from(packetBytes).equals(Buffer.from(liveBytes))) {
    status = 'packet-live-phase-divergence';
  } else if (verifiedPacket && packetBaselineBytes === null) {
    status = 'packet-missing-phase-baseline-record';
  } else if (verifiedPacket
    && groundworkBaselineVerification.status === 'verified-exact-current-protected-tree'
    && digestHex(packetBaselineBytes) !== groundworkBaselineVerification.inputFileSha3_512) {
    status = 'packet-external-baseline-divergence';
  } else if (verifiedPacket && phaseRecord.phase !== 'g0-review') {
    status = 'verified-packet-live-non-review-phase';
  } else if (verifiedPacket
    && (groundworkBaselineVerification.status !== 'verified-exact-current-protected-tree'
      || phaseRecord.groundworkBaselineRef.digestAlgorithm !== 'SHA3-512'
      || phaseRecord.groundworkBaselineRef.preimageProfile
        !== groundworkBaselineVerification.record.preimageProfile
      || phaseRecord.groundworkBaselineRef.digestValue
        !== groundworkBaselineVerification.recordDigestValue
      || JSON.stringify(phaseRecord.groundworkProtectedPaths)
        !== JSON.stringify(groundworkBaselineVerification.record.subject.manifest.paths))) {
    status = 'phase-baseline-binding-mismatch';
  } else if (verifiedPacket) {
    status = 'verified-packet-live-g0-review';
  }
  return {
    liveFileSha3_512: digestHex(liveBytes),
    packetBaselineFileSha3_512: packetBaselineBytes === null ? null : digestHex(packetBaselineBytes),
    packetBaselinePath: baselinePath,
    packetFileSha3_512: packetBytes === null ? null : digestHex(packetBytes),
    phaseRecord,
    status,
  };
}

async function loadV3G0ReadinessInputs(options = {}) {
  const normalizedOptions = normalizeV3G0ReadinessOptions(options);
  const {
    registryDir,
    releaseEvidenceDir,
    rootDir,
  } = normalizedOptions;
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const defaultRegistryDir = resolve(resolvedRoot, 'docs/schema/v3/registry');
  const defaultReleaseEvidenceDir = resolve(resolvedRoot, 'docs/schema/v3/release-evidence');
  assert(!registryDir || resolve(registryDir) === defaultRegistryDir, 'G0 exact-snapshot loading does not permit an alternate registry directory');
  assert(!releaseEvidenceDir || resolve(releaseEvidenceDir) === defaultReleaseEvidenceDir, 'G0 exact-snapshot loading does not permit an alternate release-evidence directory');
  let privateReviewBundle;
  let reviewInputVerification;
  if (normalizedOptions.hasPacket) {
    privateReviewBundle = await loadV3PrivateReviewPacketFile({
      packetPath: resolve(normalizedOptions.reviewPacketPath),
      expectedPacketDigestValue: normalizedOptions.reviewPacketSha3_512,
      expectedReviewRevision: null,
    });
    await assertPacketRuntimeClosure(privateReviewBundle, resolvedRoot);
    reviewInputVerification = {
      packetDigestValue: privateReviewBundle.packetIdentity.digestValue,
      status: 'verified-whole-packet-runtime-closure',
    };
  } else {
    privateReviewBundle = await buildV3PrivateReviewBundle({ rootDir: resolvedRoot, includeFileBytes: true });
    reviewInputVerification = {
      packetDigestValue: null,
      status: 'live-directory-diagnostic',
    };
  }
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
  const preimages = readRegistry('preimages.json');
  const objectTypes = readRegistry('object-types.json');
  const preimageSourceVerification = normalizedOptions.hasPacket
    ? verifyBundledPreimageSourceMechanism(privateReviewBundle, preimages, objectTypes)
    : { extractablePreimages: 0, residualPreimages: EXPECTED_G0_PREIMAGES.length, status: 'unavailable-without-verified-packet' };
  const releaseEvidenceVerifierVerification = normalizedOptions.hasPacket
    ? verifyBundledReleaseEvidenceMechanism(privateReviewBundle, releaseEvidenceSchemas)
    : { relationshipContractSha3_512: null, status: 'unavailable-without-verified-packet' };
  let groundworkBaselineVerification = {
    inputFileSha3_512: null,
    record: null,
    recordDigestValue: null,
    status: 'not-supplied',
  };
  if (normalizedOptions.hasBaseline) {
    const baselineBytes = await readBoundedV3ReviewFile(
      resolve(normalizedOptions.groundworkBaselinePath),
      V3_GROUNDWORK_BASELINE_MAX_RECORD_BYTES,
      'groundwork baseline input',
    );
    const currentRecord = await captureV3GroundworkBaseline({ rootDir: resolvedRoot });
    groundworkBaselineVerification = verifyV3G0GroundworkBaselineSnapshot({
      baselineBytes,
      currentRecord,
      expectedBaselineFileSha3_512: normalizedOptions.groundworkBaselineSha3_512,
    });
    await verifyV3GroundworkBaselineSourceAgainstRepository({
      record: groundworkBaselineVerification.record,
      rootDir: resolvedRoot,
    });
  }
  let acceptanceSnapshotVerification = {
    snapshot: null,
    status: 'unavailable-without-verified-baseline',
  };
  if (groundworkBaselineVerification.status === 'verified-exact-current-protected-tree') {
    const snapshot = await captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: groundworkBaselineVerification.record,
      rootDir: resolvedRoot,
    });
    acceptanceSnapshotVerification = {
      snapshot,
      status: 'verified-live-acceptance-snapshot',
    };
  }
  const reviewPhaseVerification = await loadV3G0ReviewPhaseVerification({
    groundworkBaselineVerification,
    privateReviewBundle,
    resolvedRoot,
    verifiedPacket: normalizedOptions.hasPacket,
  });
  const reviewDispositions = parseJsonBytesStrict(
    await readBoundedV3ReviewFile(
      resolve(resolvedRoot, 'docs/schema/v3/registry/review-dispositions.json'),
      16 * 1024 * 1024,
      'docs/schema/v3/registry/review-dispositions.json',
      { rootDir: resolvedRoot },
    ),
    {
      source: 'docs/schema/v3/registry/review-dispositions.json',
      maxBytes: 16 * 1024 * 1024,
      maxDepth: 256,
    },
  );
  let approvalVerification = {
    authorityInputSha3_512: null,
    envelopeInputPaths: [],
    envelopeInputSha3_512: [],
    envelopes: [],
    policy: null,
    status: 'not-supplied',
  };
  if (normalizedOptions.hasApproval) {
    const policy = await readCanonicalPinnedJson(
      normalizedOptions.authorityPolicyPath,
      normalizedOptions.authorityPolicySha3_512,
      'authority-policy',
      'G0 authority policy input',
    );
    const envelopes = [];
    for (const [index, envelopeInput] of normalizedOptions.approvalEnvelopes.entries()) {
      envelopes.push(await readCanonicalPinnedJson(
        envelopeInput.path,
        envelopeInput.sha3_512,
        'approval-envelope',
        `G0 approval envelope input ${index}`,
        { rootDir: resolvedRoot },
      ));
    }
    approvalVerification = {
      authorityInputSha3_512: normalizedOptions.authorityPolicySha3_512,
      envelopeInputPaths: normalizedOptions.approvalEnvelopes.map((entry) => entry.path),
      envelopeInputSha3_512: normalizedOptions.approvalEnvelopes.map((entry) => entry.sha3_512),
      envelopes,
      policy,
      status: 'loaded-pinned-local-inputs',
    };
  }
  return {
    acceptanceSnapshotVerification,
    adrCompleteness,
    algorithms: readRegistry('algorithms.json'),
    approvalVerification,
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
    groundworkBaselineVerification,
    internalAdrRecords,
    internalDependencyManifest: reviewBundleJson(
      privateReviewBundle,
      'docs/internal/rework-v3/decisions/dependencies.json',
    ),
    internalInvariantIds: extractReviewInvariantIds(
      reviewBundleText(privateReviewBundle, 'docs/internal/rework-v3/review-brief.md'),
    ),
    objectTypes,
    preimages,
    preimageSourceVerification,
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
    releaseEvidenceVerifierVerification,
    reviewInputVerification,
    reviewDispositions,
    reviewFindings: readRegistry('review-findings.json'),
    reviewInvariants: readRegistry('review-invariants.json'),
    reviewPhaseVerification,
    resourcePlan: reviewBundleJson(
      privateReviewBundle,
      'docs/schema/v3/resource-measurements/plan.json',
    ),
    signaturePurposes: readRegistry('signature-purposes.json'),
  };
}

async function assertV3G0LoadedEvidenceStable(inputs, normalizedOptions) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = normalizedOptions.rootDir || resolve(scriptDir, '..');
  if (inputs.groundworkBaselineVerification.status === 'verified-exact-current-protected-tree') {
    const finalAcceptanceSnapshot = await captureV3G0AcceptanceSnapshot({
      groundworkBaselineRecord: inputs.groundworkBaselineVerification.record,
      rootDir: resolvedRoot,
    });
    assertV3G0AcceptanceSnapshotEqual(
      inputs.acceptanceSnapshotVerification.snapshot,
      finalAcceptanceSnapshot,
      'G0 acceptance snapshot changed before readiness result',
    );
  }
  const finalReviewPhaseVerification = await loadV3G0ReviewPhaseVerification({
    groundworkBaselineVerification: inputs.groundworkBaselineVerification,
    privateReviewBundle: inputs.computedReviewBundle,
    resolvedRoot,
    verifiedPacket: normalizedOptions.hasPacket,
  });
  assert(Buffer.from(canonicalizeJsonToBytes(finalReviewPhaseVerification))
    .equals(Buffer.from(canonicalizeJsonToBytes(inputs.reviewPhaseVerification))), 'review-phase control changed before readiness result');
  const finalDispositionBytes = await readBoundedV3ReviewFile(
    resolve(resolvedRoot, 'docs/schema/v3/registry/review-dispositions.json'),
    16 * 1024 * 1024,
    'docs/schema/v3/registry/review-dispositions.json',
    { rootDir: resolvedRoot },
  );
  const finalDispositionRecord = parseJsonBytesStrict(finalDispositionBytes, {
    source: 'docs/schema/v3/registry/review-dispositions.json',
    maxBytes: 16 * 1024 * 1024,
    maxDepth: 256,
  });
  assert(Buffer.from(canonicalizeJsonToBytes(finalDispositionRecord))
    .equals(Buffer.from(canonicalizeJsonToBytes(inputs.reviewDispositions))), 'review-disposition control changed before readiness result');
}

/**
 * Authoritative G0 readiness entry point. It accepts only raw file/digest
 * options, snapshots them before asynchronous work, loads every input itself,
 * recomputes both readiness stages, and checks live controls for TOCTOU drift
 * before returning. No assembled input graph or caller-supplied report is
 * accepted here.
 */
export async function captureV3G0ReadinessEvidenceFromRawOptions(options = {}) {
  let optionSnapshot;
  try {
    optionSnapshot = structuredClone(options);
  } catch {
    throw new Error('G0 readiness raw options must be structured-cloneable plain data');
  }
  const normalizedOptions = normalizeV3G0ReadinessOptions(optionSnapshot);
  const inputs = await loadV3G0ReadinessInputs(optionSnapshot);
  const recomputed = recomputeV3G0Readiness(inputs);
  await assertV3G0LoadedEvidenceStable(inputs, normalizedOptions);
  return {
    inputs,
    recomputed,
  };
}

// These exports exist only for mutation-oriented unit tests. They accept
// assembled mutable graphs and must never be used to make an authorization,
// checkpoint, release, or deployment decision.
export const unsafeLoadV3G0ReadinessInputsForTesting = loadV3G0ReadinessInputs;
export const unsafeEvaluateV3G0PreauthorizationReadinessForTesting =
  evaluateV3G0PreauthorizationReadiness;
export const unsafeRecomputeV3G0ReadinessFromAssembledInputsForTesting =
  recomputeV3G0Readiness;
export const unsafeEvaluateV3G0ReadinessFromAssembledInputsForTesting =
  evaluateV3G0Readiness;
export const unsafeTryVerifyV3G0PinnedAuthorizationInputsForTesting =
  tryVerifyV3G0PinnedAuthorizationInputs;

export async function runV3G0ReadinessCheck(options) {
  const { recomputed } = await captureV3G0ReadinessEvidenceFromRawOptions(options);
  return recomputed.finalReport;
}

async function main() {
  const report = await runV3G0ReadinessCheck(parseV3G0ReadinessArguments(process.argv.slice(2)));
  if (report.result === 'verified-ready') {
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
