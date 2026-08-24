import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  captureV3G0ReadinessEvidenceFromRawOptions,
  computeV3G0DispositionDigest,
  parseV3G0ReadinessArguments,
  parseV3G0PinnedCanonicalJsonBytes,
  runV3G0ReadinessCheck,
  unsafeEvaluateV3G0PreauthorizationReadinessForTesting as evaluateV3G0PreauthorizationReadiness,
  unsafeEvaluateV3G0ReadinessFromAssembledInputsForTesting as evaluateV3G0Readiness,
  unsafeLoadV3G0ReadinessInputsForTesting as loadV3G0ReadinessInputs,
  unsafeRecomputeV3G0ReadinessFromAssembledInputsForTesting as recomputeV3G0Readiness,
  unsafeTryVerifyV3G0PinnedAuthorizationInputsForTesting as tryVerifyV3G0PinnedAuthorizationInputs,
  verifyV3G0GroundworkBaselineSnapshot,
} from '../../scripts/verify-v3-g0-readiness.mjs';
import { encodeV3PreimageKatFrame } from '../../scripts/lib/v3-preimage-kat.mjs';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_G0_APPROVAL_CLAIMS_FORMAT,
  V3_G0_AUTHORITY_POLICY_FORMAT,
  V3_G0_AUTHORITY_POLICY_PROFILE,
  createV3G0ApprovalEnvelope,
  v3G0AuthorityKeyRecord,
} from '../../scripts/lib/v3-g0-approval.mjs';
import {
  V3_G0_SUCCESSOR_PHASE,
  V3_M1_DELTA_POLICY_DIGEST,
} from '../../scripts/lib/v3-g0-transition.mjs';
import {
  V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT,
  V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
  V3_G0_ACCEPTANCE_SNAPSHOT_STATE,
  V3_G0_M1_IMPLEMENTATION_ROOTS,
} from '../../scripts/lib/v3-g0-acceptance-snapshot.mjs';
import {
  digestV3G0PreauthorizationReadinessReport,
} from '../../scripts/lib/v3-g0-readiness-core.mjs';
import { buildV3GroundworkBaselineRecord } from '../../scripts/lib/v3-groundwork-baseline.mjs';
import { buildV3PrivateReviewBundle } from '../../scripts/build-v3-private-review-bundle.mjs';
import { createV3PrivateReviewPacket } from '../../scripts/lib/v3-private-review-packet.mjs';

function clone(value) {
  return structuredClone(value);
}

test('v3 hash-frame v1 rejects the unregistered recursive NESTED_FRAME type', () => {
  assert.throws(
    () => encodeV3PreimageKatFrame({
      purpose: 'test-only/v1',
      fields: [{
        encodedValueHex: Buffer.from('QVHF\x00\x01', 'binary').toString('hex'),
        id: 1,
        type: 'NESTED_FRAME',
      }],
    }),
    /type is unknown/,
  );
});

const FIXTURE_OWNER = 'principal:automation-g0-a-owner';
const FIXTURE_REVIEWER = 'principal:automation-g0-b-independent-reviewer';
const FIXTURE_OWNER_KEYS = generateKeyPairSync('ml-dsa-87');
const FIXTURE_REVIEWER_KEYS = generateKeyPairSync('ml-dsa-87');
const FIXTURE_OWNER_KEY = v3G0AuthorityKeyRecord({ publicKey: FIXTURE_OWNER_KEYS.publicKey });
const FIXTURE_REVIEWER_KEY = v3G0AuthorityKeyRecord({ publicKey: FIXTURE_REVIEWER_KEYS.publicKey });

function canonicalDigest(value) {
  return createHash('sha3-512').update(canonicalizeJsonToBytes(value)).digest('hex');
}

function fixtureAuthorityPolicy() {
  return {
    format: V3_G0_AUTHORITY_POLICY_FORMAT,
    gate: 'G0',
    policySequence: 0,
    principals: [
      { id: FIXTURE_OWNER, keys: [FIXTURE_OWNER_KEY], roles: ['decision-owner'] },
      { id: FIXTURE_REVIEWER, keys: [FIXTURE_REVIEWER_KEY], roles: ['independent-reviewer'] },
    ],
    profile: V3_G0_AUTHORITY_POLICY_PROFILE,
    quorum: { decisionOwners: 1, independentReviewers: 1 },
    status: 'active',
  };
}

function installFixtureVerifiedInputs(inputs) {
  const baseline = fixtureBaselineRecord();
  inputs.groundworkBaselineVerification = {
    inputFileSha3_512: 'a'.repeat(128),
    record: baseline,
    recordDigestValue: baseline.digestValue,
    status: 'verified-exact-current-protected-tree',
  };
  const subject = {
    groundworkBaselineRef: {
      digestAlgorithm: 'SHA3-512',
      digestValue: baseline.digestValue,
      preimageProfile: baseline.preimageProfile,
    },
    implementationRoots: V3_G0_M1_IMPLEMENTATION_ROOTS.map((path) => ({ path, state: 'absent' })),
    repository: {
      gitCommit: baseline.subject.source.gitCommit,
      gitTree: baseline.subject.source.gitTree,
    },
    state: V3_G0_ACCEPTANCE_SNAPSHOT_STATE,
  };
  inputs.acceptanceSnapshotVerification = {
    snapshot: {
      digestAlgorithm: 'SHA3-512',
      digestValue: canonicalDigest(subject),
      format: V3_G0_ACCEPTANCE_SNAPSHOT_FORMAT,
      preimageProfile: V3_G0_ACCEPTANCE_SNAPSHOT_PROFILE,
      subject,
    },
    status: 'verified-live-acceptance-snapshot',
  };
  const packetDigestValue = 'd'.repeat(128);
  inputs.reviewInputVerification = {
    packetDigestValue,
    status: 'verified-whole-packet-runtime-closure',
  };
  inputs.computedReviewBundle.packetIdentity = {
    digestAlgorithm: 'SHA3-512',
    digestValue: packetDigestValue,
    preimageProfile: 'QV-PRIVATE-REVIEW-PACKET-BYTES-v1',
  };
  inputs.reviewPhaseVerification = {
    liveFileSha3_512: 'e'.repeat(128),
    packetFileSha3_512: 'e'.repeat(128),
    phaseRecord: { phase: 'g0-review' },
    status: 'verified-packet-live-g0-review',
  };
}

function installFixtureApprovals(inputs) {
  const signoff = inputs.reviewDispositions.gateSignoffs.find((entry) => entry.gate === 'G0');
  if (signoff?.decisionOwner !== FIXTURE_OWNER
    || JSON.stringify(signoff.independentReviewers) !== JSON.stringify([FIXTURE_REVIEWER])) return;
  installFixtureVerifiedInputs(inputs);
  const policy = fixtureAuthorityPolicy();
  const authorityPolicySha3_512 = canonicalDigest(policy);
  const preauthorization = evaluateV3G0PreauthorizationReadiness(inputs);
  const transitionContext = {
    acceptanceSnapshotDigest: inputs.acceptanceSnapshotVerification.snapshot.digestValue,
    groundworkBaselineDigest: inputs.groundworkBaselineVerification.recordDigestValue,
    m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST,
    preauthorizationReadinessDigest: digestV3G0PreauthorizationReadinessReport(preauthorization),
    privateReviewPacketDigest: inputs.reviewInputVerification.packetDigestValue,
    successorPhase: V3_G0_SUCCESSOR_PHASE,
  };
  const claimsFor = (principal, role) => ({
    authorityPolicySha3_512,
    decision: 'accept-g0-disabled',
    dispositionDigest: signoff.dispositionDigest,
    format: V3_G0_APPROVAL_CLAIMS_FORMAT,
    gate: 'G0',
    policySequence: 0,
    principal,
    purpose: 'Quantum Vault v3 G0 technical authorization',
    role,
    subjectReviewRevisionDigest: signoff.subjectReviewRevisionDigest,
    transitionContext,
  });
  const envelopes = [
    createV3G0ApprovalEnvelope({
      claims: claimsFor(FIXTURE_OWNER, 'decision-owner'),
      keyId: FIXTURE_OWNER_KEY.keyId,
      privateKey: FIXTURE_OWNER_KEYS.privateKey,
    }),
    createV3G0ApprovalEnvelope({
      claims: claimsFor(FIXTURE_REVIEWER, 'independent-reviewer'),
      keyId: FIXTURE_REVIEWER_KEY.keyId,
      privateKey: FIXTURE_REVIEWER_KEYS.privateKey,
    }),
  ];
  const envelopeDigests = envelopes.map(canonicalDigest);
  signoff.approvalEvidence = [
    {
      decision: 'accept-g0-disabled',
      dispositionDigest: signoff.dispositionDigest,
      principal: FIXTURE_OWNER,
      role: 'decision-owner',
      signatureEnvelopePath: 'docs/internal/rework-v3/approval-evidence/owner.json',
      signatureEnvelopeSha3_512: envelopeDigests[0],
      subjectReviewRevisionDigest: signoff.subjectReviewRevisionDigest,
    },
    {
      decision: 'accept-g0-disabled',
      dispositionDigest: signoff.dispositionDigest,
      principal: FIXTURE_REVIEWER,
      role: 'independent-reviewer',
      signatureEnvelopePath: 'docs/internal/rework-v3/approval-evidence/reviewer.json',
      signatureEnvelopeSha3_512: envelopeDigests[1],
      subjectReviewRevisionDigest: signoff.subjectReviewRevisionDigest,
    },
  ];
  inputs.approvalVerification = {
    authorityInputSha3_512: authorityPolicySha3_512,
    envelopeInputPaths: [
      'docs/internal/rework-v3/approval-evidence/owner.json',
      'docs/internal/rework-v3/approval-evidence/reviewer.json',
    ],
    envelopeInputSha3_512: envelopeDigests,
    envelopes,
    policy,
    status: 'loaded-pinned-local-inputs',
  };
}

function implementedBlockerCodes(report, { includeCoreRegistryFailure = false } = {}) {
  const intentionallyUnavailableMechanisms = new Set([
    // makeReady deliberately fabricates non-authoritative preimage source/KAT
    // semantics. Transition pins must reject that fixture while these tests
    // isolate the other G0 blocker classes.
    'G0_CORE_REGISTRIES_INVALID',
    // The real provider registry deliberately retains exact non-clearable
    // ADR 008/009 semantic-limit blockers. makeReady must not fabricate caps.
    'G0_PROVIDER_CONTRACT_INVALID',
    'G0_PRIVATE_BUNDLE_CONTAINMENT_UNAVAILABLE',
    'G0_PRIVATE_REVIEW_LANE_UNAVAILABLE',
    'G0_PROTECTED_BASELINE_MANIFEST_UNAVAILABLE',
    'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE',
    'G0_RELEASE_EVIDENCE_INSTANCE_VERIFIER_UNAVAILABLE',
    'G0_PREIMAGE_EXTRACTION_VERIFIER_UNAVAILABLE',
    'G0_PREAUTHORIZATION_BINDING_UNAVAILABLE',
  ]);
  if (includeCoreRegistryFailure) {
    intentionallyUnavailableMechanisms.delete('G0_CORE_REGISTRIES_INVALID');
  }
  return report.blockers
    .map((blocker) => blocker.code)
    .filter((code) => !intentionallyUnavailableMechanisms.has(code));
}

function refreshSignoffBinding(inputs) {
  const signoff = inputs.reviewDispositions.gateSignoffs.find((entry) => entry.gate === 'G0');
  signoff.subjectReviewRevisionDigest = inputs.computedReviewRevision.digestValue;
  signoff.dispositionDigest = computeV3G0DispositionDigest(inputs.reviewDispositions);
  installFixtureApprovals(inputs);
}

function fixtureTransitionContext(inputs) {
  const preauthorization = evaluateV3G0PreauthorizationReadiness(inputs);
  return {
    acceptanceSnapshotDigest: preauthorization.evidenceRefs.acceptanceSnapshot.digestValue,
    groundworkBaselineDigest: preauthorization.evidenceRefs.groundworkBaseline.digestValue,
    m1DeltaPolicyDigest: V3_M1_DELTA_POLICY_DIGEST,
    preauthorizationReadinessDigest: digestV3G0PreauthorizationReadinessReport(preauthorization),
    privateReviewPacketDigest: preauthorization.evidenceRefs.privateReviewPacket.digestValue,
    successorPhase: V3_G0_SUCCESSOR_PHASE,
  };
}

function replaceUnsafeGenericReferences(node) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.$ref === 'string' && /\/[$]defs\/(?:nullableTypedReference|typedReference|typedReferenceArray)$/.test(node.$ref)) {
    node.$ref = 'common.schema.json#/$defs/buildArtifactReference';
  }
  for (const value of Object.values(node)) replaceUnsafeGenericReferences(value);
}

function makeReady(inputs) {
  const ready = clone(inputs);
  ready.adrCompleteness.status = 'g0-accepted';
  ready.dependencies.status = 'accepted';
  ready.internalDependencyManifest.status = 'accepted';
  ready.reviewFindings.status = 'accepted-review-input';
  ready.reviewInvariants.status = 'accepted-review-input';
  for (const registry of [
    ready.algorithms,
    ready.objectTypes,
    ready.preimages,
    ready.errorCodes,
    ready.signaturePurposes,
  ]) registry.status = 'accepted-disabled';
  for (const entry of [
    ...ready.algorithms.algorithms,
    ...ready.algorithms.profiles,
    ...ready.objectTypes.objectTypes,
    ...ready.preimages.entries,
    ...ready.signaturePurposes.purposes,
  ]) {
    if (entry.eligibility === 'proposed-disabled') entry.eligibility = 'accepted-disabled';
  }
  ready.constructionGates.status = 'accepted-disabled';
  ready.providerOperations.status = 'accepted-disabled';
  for (const operation of ready.providerOperations.operations) {
    if (operation.status === 'proposed-disabled') operation.status = 'accepted-disabled';
  }
  ready.providerCandidates.status = 'accepted-candidate-set-no-qualified-providers';
  ready.providerProbes.status = 'accepted-qualification-plan-no-production-qualification';
  ready.providerAuditScopes.status = 'accepted-blocker-ledger';
  ready.releaseEvidenceRegistry.status = 'accepted-disabled';
  for (const record of ready.adrCompleteness.records) {
    record.sourceStatus = 'accepted';
    record.ownerStates = {
      decisionOwner: 'named',
      implementationPrincipal: 'named',
      independentReviewers: 'named',
    };
    record.missingHeaders = [];
    record.missingAreas = [];
    record.semanticCompleteness = 'independently-reviewed';
    record.acceptanceEligible = true;
  }
  for (const record of ready.internalAdrRecords) {
    record.sourceStatus = 'accepted';
    record.ownerStates = {
      decisionOwner: 'named',
      implementationPrincipal: 'named',
      independentReviewers: 'named',
    };
    record.missingHeaders = [];
    record.missingAreas = [];
    record.sourceHeaders.decisionOwner = `principal:fixture-owner-${record.adr}`;
    record.sourceHeaders.implementationPrincipal = `principal:fixture-implementer-${record.adr}`;
    record.sourceHeaders.independentReviewers = `principal:fixture-reviewer-${record.adr}`;
  }
  for (const disposition of ready.reviewDispositions.decisionDispositions) {
    disposition.status = 'accepted';
    disposition.accountableOwner = `principal:fixture-owner-${disposition.adr}`;
    disposition.implementationPrincipal = `principal:fixture-implementer-${disposition.adr}`;
    disposition.independentReviewers = [`principal:fixture-reviewer-${disposition.adr}`];
    disposition.g0DecisionFindingsDispositioned = true;
  }
  ready.reviewDispositions.status = 'g0-accepted-later-gates-blocked';
  ready.reviewDispositions.reviewRevision = clone(ready.computedReviewRevision);
  for (const finding of ready.reviewDispositions.findings) {
    if (!finding.gates.includes('G0')) continue;
    finding.status = 'verified-fixed';
    finding.assignedOwner = `principal:fixture-finding-${finding.id.toLowerCase()}`;
    finding.ownerAssignmentStatus = 'assigned';
  }
  const syntheticEvidence = {
    byteLength: 1,
    path: 'docs/internal/rework-v3/review-evidence/fixture.json',
    sha3_512: '1'.repeat(128),
  };
  ready.computedReviewBundle.manifest.files.push(syntheticEvidence);
  for (const finding of ready.reviewDispositions.findings) {
    if (!finding.gates.includes('G0')) continue;
    finding.dispositionEvidence = finding.requiredDispositionEvidence.map((requirement) => ({
      evidenceBundlePath: syntheticEvidence.path,
      evidenceSha3_512: syntheticEvidence.sha3_512,
      requirement,
      verificationOutcome: 'verified-satisfied',
    }));
  }
  const signoff = ready.reviewDispositions.gateSignoffs.find((entry) => entry.gate === 'G0');
  signoff.status = 'accepted';
  signoff.decisionOwner = FIXTURE_OWNER;
  signoff.independentReviewers = [FIXTURE_REVIEWER];
  signoff.findingsClosed = true;
  for (const entry of ready.preimages.entries) {
    if (['continuityId', 'sourceEvidenceId'].includes(entry.id)) continue;
    entry.eligibility = 'accepted-disabled';
    // This helper intentionally replaces every real source contract/vector
    // with a synthetic direct-schema fixture so tests can isolate unrelated
    // readiness predicates. Packet-path tests exercise the authoritative KATs.
    delete entry.sourceContract;
    if (!Array.isArray(entry.fields) || entry.fields.length === 0) {
      entry.fields = [{ id: 1, type: 'OCTETS', semantic: `fixture exact ${entry.id} bytes` }];
    }
    const sourceSchemaPath = `docs/schema/v3/preimage-sources/${entry.id}.schema.json`;
    const sourceSchemaBytes = Buffer.from(canonicalizeJsonToBytes({
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      additionalProperties: false,
      properties: {
        fixtureBytes: { maxLength: 2048, minLength: 0, pattern: '^(?:[0-9a-f]{2})*$', type: 'string' },
        fixtureMember: { maxLength: 128, minLength: 1, pattern: '^[A-Za-z0-9][A-Za-z0-9._/-]*$', type: 'string' },
      },
      required: ['fixtureBytes', 'fixtureMember'],
      type: 'object',
    }));
    const sourceSchemaSha3_512 = createHash('sha3-512').update(sourceSchemaBytes).digest('hex');
    ready.computedReviewBundle.manifest.files.push({
      byteLength: sourceSchemaBytes.byteLength,
      path: sourceSchemaPath,
      sha3_512: sourceSchemaSha3_512,
    });
    ready.computedReviewBundle.fileBytesByPath[sourceSchemaPath] = sourceSchemaBytes;
    for (const field of entry.fields) {
      if (field.type === 'ASCII_ID') {
        field.encoding = 'ASCII';
        field.source = { kind: 'object-member', member: 'fixtureMember', schemaBundlePath: sourceSchemaPath };
      } else if (field.type === 'CANONICAL_JCS') {
        field.encoding = 'RFC8785';
        field.source = { excludedMembers: [], kind: 'closed-schema-object', schemaBundlePath: sourceSchemaPath };
      } else if (field.type === 'OCTETS') {
        field.encoding = 'RAW-OCTETS';
        field.source = { decoding: 'lowercase-base16', kind: 'object-member-bytes', maximumBytes: 1024, member: 'fixtureBytes', minimumBytes: 0, schemaBundlePath: sourceSchemaPath };
      } else if (field.type === 'UINT64') {
        field.encoding = 'UINT64-BE';
        field.source = { kind: 'bounded-unsigned-integer', maximum: '255', minimum: '1', semanticSource: 'fixture leaf count' };
      }
    }
    const vectorFields = entry.fields.map((field) => ({
      encodedValueHex: field.type === 'ASCII_ID'
        ? Buffer.from(`fixture-${entry.id}-${field.id}`, 'ascii').toString('hex')
        : field.type === 'CANONICAL_JCS'
          ? Buffer.from(canonicalizeJsonToBytes({ fixture: `${entry.id}-${field.id}` })).toString('hex')
          : field.type === 'UINT64'
            ? '0000000000000001'
            : '00',
      id: field.id,
      type: field.type,
    }));
    const frame = encodeV3PreimageKatFrame({ fields: vectorFields, purpose: entry.purpose });
    const expectedDigestValue = createHash('sha3-512').update(frame).digest('hex');
    const vector = {
      expectedDigestAlgorithm: 'SHA3-512',
      expectedDigestValue,
      expectedFrameHex: frame.toString('hex'),
      fields: vectorFields,
      format: 'quantum-vault-v3-preimage-kat/v1',
      preimageId: entry.id,
      preimageProfile: 'qv-hash-frame-v1',
      purpose: entry.purpose,
    };
    const vectorBytes = Buffer.from(canonicalizeJsonToBytes(vector));
    const bundlePath = `docs/schema/corpus/v3/preimages/${entry.id}.json`;
    const bundleSha3_512 = createHash('sha3-512').update(vectorBytes).digest('hex');
    entry.conformanceVector = {
      bundlePath,
      bundleSha3_512,
      expectedDigestValue,
      vectorProfile: 'QV-PREIMAGE-KAT-v1',
    };
    ready.computedReviewBundle.manifest.files.push({
      byteLength: vectorBytes.byteLength,
      path: bundlePath,
      sha3_512: bundleSha3_512,
    });
    ready.computedReviewBundle.fileBytesByPath[bundlePath] = vectorBytes;
  }
  ready.computedReviewBundle.manifest.files.sort((left, right) => (left.path < right.path ? -1 : 1));
  for (const entry of ready.objectTypes.objectTypes) {
    if ([
      'audit-scope', 'implementation-manifest', 'offline-input-archive', 'provenance',
      'release-evidence-snapshot', 'release-preservation-inventory', 'reproduction',
      'sbom-envelope', 'test-evidence', 'vulnerability-snapshot',
    ].includes(entry.id)) entry.eligibility = 'accepted-disabled';
  }
  const releaseProfiles = new Map(ready.releaseEvidenceRegistry.profiles.map((entry) => [entry.objectType, entry]));
  for (const profile of ready.releaseEvidenceRegistry.profiles) profile.eligibility = 'accepted-disabled';
  const profileFieldByObjectType = new Map([
    ['offline-input-archive', ['QV-OFFLINE-INPUT-ARCHIVE-CANDIDATE-v1', 'offline-input-archive.schema.json']],
    ['release-preservation-inventory', ['QV-RELEASE-PRESERVATION-INVENTORY-CANDIDATE-v1', 'release-preservation-inventory.schema.json']],
    ['test-evidence', ['QV-TEST-EVIDENCE-CANDIDATE-v1', 'test-evidence.schema.json']],
    ['vulnerability-snapshot', ['QV-VULNERABILITY-SNAPSHOT-CANDIDATE-v1', 'vulnerability-snapshot.schema.json']],
  ]);
  for (const objectType of [
    'audit-scope', 'implementation-manifest', 'offline-input-archive', 'provenance',
    'release-evidence-snapshot', 'release-preservation-inventory', 'reproduction',
    'sbom-envelope', 'test-evidence', 'vulnerability-snapshot',
  ]) {
    if (releaseProfiles.has(objectType)) continue;
    const [id, schema] = profileFieldByObjectType.get(objectType);
    ready.releaseEvidenceRegistry.profiles.push({
      id,
      objectType,
      eligibility: 'accepted-disabled',
      schema,
    });
  }
  ready.releaseEvidenceRegistry.profiles.sort((left, right) => (left.id < right.id ? -1 : 1));
  ready.releaseEvidenceRegistry.referenceDag.completeness = 'complete';
  ready.releaseEvidenceRegistry.referenceDag.omittedObjectTypes = [];
  ready.releaseEvidenceRegistry.referenceDag.nodes = [
    'audit-scope', 'implementation-manifest', 'offline-input-archive', 'provenance',
    'release-evidence-snapshot', 'release-preservation-inventory', 'reproduction',
    'sbom-envelope', 'test-evidence', 'vulnerability-snapshot',
  ];
  ready.releaseEvidenceRegistry.referenceDag.edges.push(
    { from: 'implementation-manifest', to: 'offline-input-archive', field: 'offlineInputArchiveRef' },
    { from: 'release-evidence-snapshot', to: 'release-preservation-inventory', field: 'preservationInventoryRef' },
    { from: 'release-evidence-snapshot', to: 'test-evidence', field: 'testEvidenceRefs' },
    { from: 'release-evidence-snapshot', to: 'vulnerability-snapshot', field: 'vulnerabilitySnapshotRefs' },
    { from: 'release-preservation-inventory', to: 'audit-scope', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'implementation-manifest', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'offline-input-archive', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'provenance', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'reproduction', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'sbom-envelope', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'test-evidence', field: 'inventoryEntries' },
    { from: 'release-preservation-inventory', to: 'vulnerability-snapshot', field: 'inventoryEntries' },
    { from: 'test-evidence', to: 'implementation-manifest', field: 'implementationManifestRef' },
    { from: 'vulnerability-snapshot', to: 'implementation-manifest', field: 'implementationManifestRef' },
  );
  ready.releaseEvidenceRegistry.referenceDag.edges.sort((left, right) => (
    `${left.from}\u0000${left.to}\u0000${left.field}` < `${right.from}\u0000${right.to}\u0000${right.field}` ? -1 : 1
  ));
  for (const [name, schema] of Object.entries(ready.releaseEvidenceSchemas)) {
    if (name !== 'common.schema.json') replaceUnsafeGenericReferences(schema);
  }
  refreshSignoffBinding(ready);
  return ready;
}

test('live G0 readiness result is consistent with the declared review phase', async () => {
  const { phase } = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.json', 'utf8'));
  const report = await runV3G0ReadinessCheck();
  assert.equal(report.gate, 'G0');
  if (phase === 'm1-implementation') {
    assert.equal(report.result, 'verified-ready');
    assert.deepEqual(report.blockers, []);
    return;
  }
  if (phase === 'g0-review') {
    assert.equal(report.result === 'verified-ready', report.blockers.length === 0);
    return;
  }
  assert.equal(report.result, 'blocked');
  const codes = new Set(report.blockers.map((blocker) => blocker.code));
  for (const code of [
    'ADR_STATUS_NOT_ACCEPTED',
    'G0_REGISTRY_STATE_INCONSISTENT',
    'ADR_ACCOUNTABILITY_INCOMPLETE',
    'ADR_INDEPENDENT_REVIEW_INCOMPLETE',
    'REVIEW_REVISION_UNBOUND',
    'G0_FINDINGS_NOT_DISPOSITIONED',
    'G0_PREIMAGES_INCOMPLETE',
    'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE',
    'G0_REVIEW_PHASE_NOT_BOUND',
    'G0_ACCEPTANCE_SNAPSHOT_UNAVAILABLE',
  ]) {
    assert(codes.has(code), `missing expected blocker ${code}`);
  }
  assert(report.blockers.find((blocker) => blocker.code === 'G0_PREIMAGES_INCOMPLETE').subjects.includes('packageSnapshotId'));
});

test('G0 remains fail-closed after structural completion until every unavailable gate mechanism exists', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(report.blockers.map((blocker) => blocker.code), [
    'G0_CORE_REGISTRIES_INVALID',
    'G0_PREIMAGE_EXTRACTION_VERIFIER_UNAVAILABLE',
    'G0_PROVIDER_CONTRACT_INVALID',
    'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE',
    'G0_RELEASE_EVIDENCE_INSTANCE_VERIFIER_UNAVAILABLE',
  ]);
  assert.equal(report.result, 'blocked');
});

test('G0 provider acceptance remains blocked by exact unresolved operation-semantics subjects', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  const report = evaluateV3G0Readiness(inputs);
  const blocker = report.blockers.find((entry) => entry.code === 'G0_PROVIDER_CONTRACT_INVALID');
  assert(blocker);
  assert.match(blocker.subjects.join('\n'), /accepted-disabled operations retain incomplete semantic contracts/);
  assert.match(blocker.subjects.join('\n'), /kmac256-l64:ADR-008-accepted-exact-kmac-control-input-byte-ceiling/);
  assert.match(blocker.subjects.join('\n'), /ml-kem-1024-keygen:ADR-005-accepted-portable-private-key-encoding-and-key-pair-validation-profile/);
  assert.match(blocker.subjects.join('\n'), /ml-kem-1024-keygen:FIPS-203-2025-11-17-potential-update-reviewed-disposition/);
  assert.match(blocker.subjects.join('\n'), /sha3-512-stream:ADR-008-accepted-exact-sha3-stream-total-input-byte-ceiling-and-cancellation-interval/);
});

test('approval receipts cannot substitute for successful recomputable preauthorization', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.reviewDispositions.decisionDispositions[0].implementationPrincipal = null;
  const recomputed = recomputeV3G0Readiness(inputs);
  assert.equal(recomputed.preauthorizationReport.result, 'blocked');
  assert.equal(recomputed.authorizationReport, null);
  assert.equal(recomputed.transitionContext, null);
  assert.equal(recomputed.finalReport.result, 'blocked');
  assert(recomputed.preauthorizationReport.blockers.some(
    (entry) => entry.code === 'ADR_ACCOUNTABILITY_INCOMPLETE',
  ));
  assert(recomputed.preauthorizationReport.blockers.some(
    (entry) => entry.code === 'ADR_PRINCIPAL_BINDING_MISMATCH',
  ));
});

test('G0 readiness rejects a closed finding whose required evidence is not in the reviewed bundle', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.reviewDispositions.findings.find((entry) => entry.id === 'F-M0-002')
    .dispositionEvidence[0].evidenceSha3_512 = '4'.repeat(128);
  refreshSignoffBinding(inputs);
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'G0_FINDING_EVIDENCE_INCOMPLETE',
  ]);
});

test('G0 authorization verification rejects names without pinned cryptographic inputs', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.approvalVerification = {
    authorityInputSha3_512: null,
    envelopeInputPaths: [],
    envelopeInputSha3_512: [],
    envelopes: [],
    policy: null,
    status: 'not-supplied',
  };
  assert.equal(tryVerifyV3G0PinnedAuthorizationInputs({
    expectedTransitionContext: fixtureTransitionContext(inputs),
    gateSignoff: inputs.reviewDispositions.gateSignoffs[0],
    verification: inputs.approvalVerification,
  }), null);
});

test('G0 approval verification rejects envelope replay across roles', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  assert(tryVerifyV3G0PinnedAuthorizationInputs({
    expectedTransitionContext: fixtureTransitionContext(inputs),
    gateSignoff: inputs.reviewDispositions.gateSignoffs[0],
    verification: inputs.approvalVerification,
  }));
  inputs.approvalVerification.envelopes[1] = clone(inputs.approvalVerification.envelopes[0]);
  inputs.approvalVerification.envelopeInputSha3_512[1]
    = inputs.approvalVerification.envelopeInputSha3_512[0];
  assert.equal(tryVerifyV3G0PinnedAuthorizationInputs({
    expectedTransitionContext: fixtureTransitionContext(inputs),
    gateSignoff: inputs.reviewDispositions.gateSignoffs[0],
    verification: inputs.approvalVerification,
  }), null);
});

test('G0 approval verification rejects shape extension and envelope path substitution', async () => {
  const extended = makeReady(await loadV3G0ReadinessInputs());
  extended.reviewDispositions.gateSignoffs[0].approvalEvidence[0].unreviewedClaim = true;
  assert.equal(tryVerifyV3G0PinnedAuthorizationInputs({
    expectedTransitionContext: fixtureTransitionContext(extended),
    gateSignoff: extended.reviewDispositions.gateSignoffs[0],
    verification: extended.approvalVerification,
  }), null);

  const substituted = makeReady(await loadV3G0ReadinessInputs());
  substituted.approvalVerification.envelopeInputPaths[0]
    = 'docs/internal/rework-v3/approval-evidence/substituted.json';
  assert.equal(tryVerifyV3G0PinnedAuthorizationInputs({
    expectedTransitionContext: fixtureTransitionContext(substituted),
    gateSignoff: substituted.reviewDispositions.gateSignoffs[0],
    verification: substituted.approvalVerification,
  }), null);
});

test('G0 readiness requires an exact closed SHA3-512 private review revision binding', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.reviewDispositions.reviewRevision.digestValue = 'AB'.repeat(64);
  inputs.reviewDispositions.reviewRevision.mutableBranch = 'reworkV3';
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(
    implementedBlockerCodes(report),
    ['G0_DISPOSITION_SNAPSHOT_INVALID', 'REVIEW_REVISION_UNBOUND'],
  );
});

test('G0 readiness aggregates independent failures instead of stopping at the first one', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.adrCompleteness.records[0].sourceStatus = 'proposed';
  inputs.internalAdrRecords[0].sourceStatus = 'proposed';
  inputs.reviewDispositions.decisionDispositions[1].accountableOwner = null;
  inputs.reviewDispositions.findings.find((finding) => finding.gates.includes('G0')).status = 'open';
  inputs.preimages.entries.find((entry) => entry.id === 'stateId').fields = null;
  refreshSignoffBinding(inputs);
  const report = evaluateV3G0Readiness(inputs);
  assert.equal(report.result, 'blocked');
  assert.deepEqual(implementedBlockerCodes(report, { includeCoreRegistryFailure: true }), [
    'ADR_ACCOUNTABILITY_INCOMPLETE',
    'ADR_PRINCIPAL_BINDING_MISMATCH',
    'ADR_STATUS_NOT_ACCEPTED',
    'G0_CORE_REGISTRIES_INVALID',
    'G0_FINDINGS_NOT_DISPOSITIONED',
    'G0_PREIMAGES_INCOMPLETE',
    'G0_PREIMAGE_SOURCES_UNRESOLVED',
    'G0_PREIMAGE_VECTORS_INCOMPLETE',
  ]);
});

test('G0 readiness composes exact browser and resource groundwork contracts', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.browserPlan.claimLimits[0] = 'this plan qualifies every browser tuple';
  inputs.resourcePlan.claimLimits[0] = 'fixture sizes are accepted release maxima';
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'G0_BROWSER_EXECUTION_CONTRACT_INVALID',
    'G0_RESOURCE_MEASUREMENT_CONTRACT_INVALID',
  ]);
});

test('G0 readiness rejects unresolved preimage sources and tampered KAT bytes', async () => {
  const unresolved = makeReady(await loadV3G0ReadinessInputs());
  unresolved.preimages.entries.find((entry) => entry.id === 'stateId').fields[0]
    .source.schemaBundlePath = 'docs/schema/v3/preimage-sources/not-present.schema.json';
  let report = evaluateV3G0Readiness(unresolved);
  assert.deepEqual(implementedBlockerCodes(report), ['G0_PREIMAGE_SOURCES_UNRESOLVED']);

  const tampered = makeReady(await loadV3G0ReadinessInputs());
  const entry = tampered.preimages.entries.find((candidate) => candidate.id === 'stateId');
  tampered.computedReviewBundle.fileBytesByPath[entry.conformanceVector.bundlePath][0] ^= 1;
  report = evaluateV3G0Readiness(tampered);
  assert.deepEqual(implementedBlockerCodes(report), ['G0_PREIMAGE_VECTORS_INCOMPLETE']);
});

test('G0 readiness fails closed on duplicate decision and active-preimage records', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.reviewDispositions.decisionDispositions.push(clone(inputs.reviewDispositions.decisionDispositions[0]));
  inputs.preimages.entries.push(clone(inputs.preimages.entries.find((entry) => entry.id === 'stateId')));
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report, { includeCoreRegistryFailure: true }), [
    'ADR_RECORD_SET_MISMATCH',
    'G0_CORE_REGISTRIES_INVALID',
    'G0_DISPOSITION_SNAPSHOT_INVALID',
    'G0_PREIMAGE_SET_MISMATCH',
  ]);
});

test('G0 readiness cannot be bypassed by deleting an ADR, finding, or incomplete preimage', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  delete inputs.dependencies.records['015'];
  inputs.reviewDispositions.findings = inputs.reviewDispositions.findings.filter((finding) => finding.id !== 'F-M0-003');
  inputs.preimages.entries = inputs.preimages.entries.filter((entry) => entry.id !== 'packageSnapshotId');
  refreshSignoffBinding(inputs);
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report, { includeCoreRegistryFailure: true }), [
    'ADR_DEPENDENCY_SET_MISMATCH',
    'G0_CORE_REGISTRIES_INVALID',
    'G0_DEPENDENCY_MODEL_INVALID',
    'G0_FINDING_SET_MISMATCH',
    'G0_PREIMAGE_SET_MISMATCH',
    'REVIEW_FINDING_DEFINITION_MISMATCH',
    'REVIEW_FINDING_SET_MISMATCH',
  ]);
});

test('G0 readiness cannot be bypassed by deleting or weakening a release-evidence identity role', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.objectTypes.objectTypes.find(
    (entry) => entry.id === 'implementation-manifest',
  ).identityFamily = 'build-artifact';
  inputs.objectTypes.objectTypes = inputs.objectTypes.objectTypes.filter(
    (entry) => entry.id !== 'vulnerability-snapshot',
  );
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report, { includeCoreRegistryFailure: true }), [
    'G0_CORE_REGISTRIES_INVALID',
    'G0_RELEASE_EVIDENCE_IDENTITIES_INCOMPLETE',
  ]);
  assert.deepEqual(
    report.blockers.find((blocker) => blocker.code === 'G0_RELEASE_EVIDENCE_IDENTITIES_INCOMPLETE').subjects,
    ['implementation-manifest', 'vulnerability-snapshot'],
  );
});

test('G0 readiness rejects a complete-looking evidence graph with hidden local reference semantics', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  const schema = inputs.releaseEvidenceSchemas['test-evidence.schema.json'];
  schema.$defs = {
    nonnegativeCount: { type: 'integer', minimum: 0, maximum: 4294967295 },
  };
  schema.properties.suites.items.properties.failed = { $ref: '#/$defs/nonnegativeCount' };
  const report = evaluateV3G0Readiness(inputs);
  assert(report.blockers.some((blocker) => blocker.code === 'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE'
    && blocker.subjects.some((subject) => subject.includes('authoritative JCS SHA3-512 digest mismatch'))));
});

test('G0 readiness rejects risk acceptance where a finding forbids it', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  const finding = inputs.reviewDispositions.findings.find((entry) => entry.gates.includes('G0'));
  finding.status = 'risk-accepted-with-narrowed-claim';
  finding.riskAcceptanceAllowed = false;
  refreshSignoffBinding(inputs);
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), ['G0_FINDINGS_NOT_DISPOSITIONED']);
});

test('G0 readiness rejects a disposition that weakens its immutable finding definition', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.reviewDispositions.findings.find((entry) => entry.id === 'F-M0-003').severity = 'advisory';
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'REVIEW_FINDING_DEFINITION_MISMATCH',
  ]);
});

test('G0 readiness rejects review by the decision owner or implementation principal and contradictory flags', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  const disposition = inputs.reviewDispositions.decisionDispositions[0];
  disposition.independentReviewers = [disposition.implementationPrincipal];
  disposition.g0DecisionFindingsDispositioned = false;
  const signoff = inputs.reviewDispositions.gateSignoffs.find((entry) => entry.gate === 'G0');
  signoff.independentReviewers = [signoff.decisionOwner];
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'ADR_G0_DISPOSITION_FLAGS_INCOMPLETE',
    'ADR_INDEPENDENT_REVIEW_INCOMPLETE',
    'ADR_PRINCIPAL_BINDING_MISMATCH',
    'G0_DISPOSITION_SNAPSHOT_INVALID',
  ]);
});

test('G0 readiness conditionally rejects implementation-principal source/disposition mismatch', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.internalAdrRecords[0].sourceHeaders.implementationPrincipal = 'principal:substituted-implementer';
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'ADR_PRINCIPAL_BINDING_MISMATCH',
  ]);
});

test('G0 readiness rejects accepted ledger facts that do not match the private ADR sources', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.internalAdrRecords[0].sourceStatus = 'proposed';
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'ADR_SOURCE_LEDGER_MISMATCH',
  ]);
});

test('G0 readiness rejects proposed top-level registries despite accepted-looking records', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.adrCompleteness.status = 'proposed-incomplete';
  inputs.releaseEvidenceRegistry.status = 'proposed-disabled';
  const report = evaluateV3G0Readiness(inputs);
  assert.deepEqual(implementedBlockerCodes(report), [
    'G0_REGISTRY_STATE_INCONSISTENT',
  ]);
  assert(report.blockers.some((blocker) => blocker.code === 'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE'));
});

test('preauthorization binds every non-authorization later-gate semantic', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  const before = evaluateV3G0PreauthorizationReadiness(inputs);
  inputs.reviewDispositions.gateSignoffs = inputs.reviewDispositions.gateSignoffs
    .filter((entry) => entry.gate !== 'G2');
  inputs.reviewDispositions.gateSignoffs.find((entry) => entry.gate === 'G3').status = 'accepted';
  const after = evaluateV3G0PreauthorizationReadiness(inputs);
  assert.notDeepEqual(after, before);
  assert.notEqual(
    after.evidenceRefs.dispositionSnapshot.digestValue,
    before.evidenceRefs.dispositionSnapshot.digestValue,
  );
});

test('preauthorization rejects review-phase byte divergence and non-review substitution', async () => {
  const divergent = makeReady(await loadV3G0ReadinessInputs());
  const acceptedDigest = digestV3G0PreauthorizationReadinessReport(
    evaluateV3G0PreauthorizationReadiness(divergent),
  );
  divergent.reviewPhaseVerification.status = 'packet-live-phase-divergence';
  let report = evaluateV3G0PreauthorizationReadiness(divergent);
  assert(report.blockers.some((entry) => entry.code === 'G0_REVIEW_PHASE_NOT_BOUND'));
  assert.notEqual(digestV3G0PreauthorizationReadinessReport(report), acceptedDigest);

  const substituted = makeReady(await loadV3G0ReadinessInputs());
  substituted.reviewPhaseVerification.phaseRecord.phase = 'g0-groundwork';
  report = evaluateV3G0PreauthorizationReadiness(substituted);
  assert(report.blockers.some((entry) => entry.code === 'G0_REVIEW_PHASE_NOT_BOUND'));
});

test('G0 CLI requires complete independently digest-pinned input groups', () => {
  assert.throws(
    () => parseV3G0ReadinessArguments(['--review-packet', 'review.qv3']),
    /requires both reviewPacketPath and reviewPacketSha3_512/,
  );
  assert.throws(
    () => parseV3G0ReadinessArguments(['--review-revision', '1'.repeat(128)]),
    /unknown G0 readiness argument/,
  );
  assert.throws(
    () => parseV3G0ReadinessArguments([
      '--approval-envelope', 'docs/internal/rework-v3/approval-evidence/owner.json',
      '--review-packet', 'review.qv3',
      '--review-packet-sha3-512', '1'.repeat(128),
    ]),
    /each --approval-envelope requires one --approval-envelope-sha3-512/,
  );
  assert.throws(
    () => parseV3G0ReadinessArguments([
      '--authority-policy', 'policy.json',
      '--authority-policy-sha3-512', '2'.repeat(128),
    ]),
    /requires a digest-pinned private review packet/,
  );
  assert.throws(
    () => parseV3G0ReadinessArguments(['--checkpoint-sequence', '0']),
    /unknown G0 readiness argument --checkpoint-sequence/,
  );
  const parsed = parseV3G0ReadinessArguments([
    '--review-packet', 'review.qv3',
    '--review-packet-sha3-512', '1'.repeat(128),
    '--groundwork-baseline', 'baseline.json',
    '--groundwork-baseline-sha3-512', '2'.repeat(128),
    '--authority-policy', 'policy.json',
    '--authority-policy-sha3-512', '3'.repeat(128),
    '--approval-envelope', 'docs/internal/rework-v3/approval-evidence/owner.json',
    '--approval-envelope-sha3-512', '4'.repeat(128),
  ]);
  assert(Object.isFrozen(parsed));
  assert(Object.isFrozen(parsed.approvalEnvelopes));
  assert(Object.isFrozen(parsed.approvalEnvelopes[0]));
});

test('authoritative readiness API accepts only snapshotted raw file/digest options', async () => {
  await assert.rejects(
    captureV3G0ReadinessEvidenceFromRawOptions({
      finalReport: { result: 'verified-ready' },
    }),
    /unknown member finalReport/,
  );
  await assert.rejects(
    captureV3G0ReadinessEvidenceFromRawOptions(new Proxy({}, {})),
    /structured-cloneable plain data/,
  );
});

function fixtureBaselineRecord({ digest = 'c'.repeat(128), paths = ['scripts'] } = {}) {
  return buildV3GroundworkBaselineRecord({
    manifest: {
      files: [{
        byteLength: 1,
        executable: false,
        path: 'scripts/a.mjs',
        sha3_512: digest,
      }],
      format: 'quantum-vault-v3-protected-tree-manifest/v2',
      paths,
      totalBytes: 1,
    },
    source: {
      captureMode: 'clean-git-protected-tree',
      gitCommit: '1'.repeat(40),
      gitStatusPorcelainSha3_512: createHash('sha3-512').update(new Uint8Array()).digest('hex'),
      gitTree: '2'.repeat(40),
      protectedPathsClean: true,
    },
  });
}

test('G0 baseline input rejects external digest substitution and current-tree mismatch', () => {
  const baseline = fixtureBaselineRecord();
  const baselineBytes = Buffer.from(canonicalizeJsonToBytes(baseline));
  const baselineFileDigest = createHash('sha3-512').update(baselineBytes).digest('hex');
  assert.equal(verifyV3G0GroundworkBaselineSnapshot({
    baselineBytes,
    currentRecord: clone(baseline),
    expectedBaselineFileSha3_512: baselineFileDigest,
  }).status, 'verified-exact-current-protected-tree');
  assert.throws(
    () => verifyV3G0GroundworkBaselineSnapshot({
      baselineBytes,
      currentRecord: clone(baseline),
      expectedBaselineFileSha3_512: '0'.repeat(128),
    }),
    /input file digest mismatch/,
  );
  assert.throws(
    () => verifyV3G0GroundworkBaselineSnapshot({
      baselineBytes,
      currentRecord: fixtureBaselineRecord({ digest: 'd'.repeat(128) }),
      expectedBaselineFileSha3_512: baselineFileDigest,
    }),
    /protected groundwork tree mismatch/,
  );
  assert.throws(
    () => verifyV3G0GroundworkBaselineSnapshot({
      baselineBytes,
      currentRecord: fixtureBaselineRecord({ paths: ['scripts', 'src'] }),
      expectedBaselineFileSha3_512: baselineFileDigest,
    }),
    /protected path set differs/,
  );
});

test('G0 pinned control inputs enforce artifact-specific byte ceilings before parsing', () => {
  assert.throws(
    () => verifyV3G0GroundworkBaselineSnapshot({
      baselineBytes: Buffer.alloc(128 * 1024 * 1024 + 1),
      currentRecord: null,
      expectedBaselineFileSha3_512: '0'.repeat(128),
    }),
    /groundwork baseline input exceeds 134217728 bytes/,
  );
  assert.throws(
    () => parseV3G0PinnedCanonicalJsonBytes({
      bytes: Buffer.alloc(16 * 1024 * 1024 + 1),
      expectedSha3_512: '0'.repeat(128),
      inputKind: 'authority-policy',
    }),
    /authority-policy input exceeds 16777216 bytes/,
  );
  assert.throws(
    () => parseV3G0PinnedCanonicalJsonBytes({
      bytes: Buffer.alloc(1024 * 1024 + 1),
      expectedSha3_512: '0'.repeat(128),
      inputKind: 'approval-envelope',
    }),
    /approval-envelope input exceeds 1048576 bytes/,
  );
});

async function writePrivateReviewPacketFixture() {
  const directory = await mkdtemp(join(tmpdir(), 'qv-g0-review-packet-'));
  const bundle = await buildV3PrivateReviewBundle({ includeFileBytes: true });
  const packet = createV3PrivateReviewPacket(bundle);
  const path = join(directory, 'review.qv3');
  await writeFile(path, packet.bytes, { mode: 0o600 });
  return { directory, packet, path };
}

test('digest-pinned private packet clears only implemented offline mechanism blockers', async () => {
  const { packet, path } = await writePrivateReviewPacketFixture();
  const inputs = await loadV3G0ReadinessInputs({
    reviewPacketPath: path,
    reviewPacketSha3_512: packet.packetIdentity.digestValue,
  });
  assert.equal(inputs.reviewInputVerification.status, 'verified-whole-packet-runtime-closure');
  assert.equal(inputs.preimageSourceVerification.status, 'verified-bundled-source-contract');
  assert.equal(inputs.preimageSourceVerification.residualPreimages, 9);
  assert.equal(inputs.releaseEvidenceVerifierVerification.status, 'verified-bundled-negative-only-schema-relationship-contract');
  const codes = new Set(evaluateV3G0Readiness(inputs).blockers.map((entry) => entry.code));
  for (const implemented of [
    'G0_PRIVATE_REVIEW_LANE_UNAVAILABLE',
    'G0_PRIVATE_BUNDLE_CONTAINMENT_UNAVAILABLE',
    'G0_PREIMAGE_EXTRACTION_VERIFIER_UNAVAILABLE',
  ]) assert(!codes.has(implemented), `${implemented} was not cleared`);
  for (const unresolved of [
    'G0_ACCEPTANCE_SNAPSHOT_UNAVAILABLE',
    'G0_PROTECTED_BASELINE_MANIFEST_UNAVAILABLE',
    'G0_PREIMAGES_INCOMPLETE',
    'G0_RELEASE_EVIDENCE_GRAPH_INCOMPLETE',
    'G0_RELEASE_EVIDENCE_INSTANCE_VERIFIER_UNAVAILABLE',
    'G0_REVIEW_PHASE_NOT_BOUND',
  ]) assert(codes.has(unresolved), `${unresolved} was incorrectly cleared`);
});

test('private packet lane rejects digest substitution and payload tampering', async () => {
  const { directory, packet, path } = await writePrivateReviewPacketFixture();
  await assert.rejects(
    loadV3G0ReadinessInputs({
      reviewPacketPath: path,
      reviewPacketSha3_512: '0'.repeat(128),
    }),
    /whole-packet digest mismatch/,
  );
  const tampered = Buffer.from(packet.bytes);
  tampered[tampered.length - 1] ^= 1;
  const tamperedPath = join(directory, 'tampered.qv3');
  await writeFile(tamperedPath, tampered, { mode: 0o600 });
  await assert.rejects(
    loadV3G0ReadinessInputs({
      reviewPacketPath: tamperedPath,
      reviewPacketSha3_512: createHash('sha3-512').update(tampered).digest('hex'),
    }),
    /payload digest mismatch/,
  );
});

test('private packet lane requires the exact phase-referenced baseline record', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-g0-review-packet-missing-baseline-'));
  const bundle = await buildV3PrivateReviewBundle({ includeFileBytes: true });
  const phasePath = 'docs/schema/v3/registry/review-phase.json';
  const phase = JSON.parse(Buffer.from(bundle.fileBytesByPath[phasePath]).toString('utf8'));
  const baselinePath = `docs/schema/v3/registry/groundwork-baselines/${phase.groundworkBaselineRef.digestValue}.json`;
  const baselineEntry = bundle.manifest.files.find((entry) => entry.path === baselinePath);
  assert(baselineEntry, 'fixture must contain its phase-referenced baseline');
  bundle.manifest.files = bundle.manifest.files.filter((entry) => entry.path !== baselinePath);
  bundle.totalBytes -= baselineEntry.byteLength;
  delete bundle.fileBytesByPath[baselinePath];
  bundle.reviewRevision.digestValue = canonicalDigest(bundle.manifest);
  const packet = createV3PrivateReviewPacket(bundle);
  const path = join(directory, 'missing-baseline.qv3');
  await writeFile(path, packet.bytes, { mode: 0o600 });
  await assert.rejects(
    loadV3G0ReadinessInputs({
      reviewPacketPath: path,
      reviewPacketSha3_512: packet.packetIdentity.digestValue,
    }),
    /private review bundle is missing docs\/schema\/v3\/registry\/groundwork-baselines\//,
  );
});

test('G0 approval lane rejects a cryptographically obsolete v1 policy shape', async () => {
  const inputs = makeReady(await loadV3G0ReadinessInputs());
  inputs.approvalVerification.policy.format = 'quantum-vault-v3-g0-authority-policy/v1';
  inputs.approvalVerification.policy.profile = 'QV-G0-LOCAL-AUTHORITY-POLICY-v1';
  inputs.approvalVerification.authorityInputSha3_512
    = canonicalDigest(inputs.approvalVerification.policy);
  assert.equal(tryVerifyV3G0PinnedAuthorizationInputs({
    expectedTransitionContext: fixtureTransitionContext(inputs),
    gateSignoff: inputs.reviewDispositions.gateSignoffs[0],
    verification: inputs.approvalVerification,
  }), null);
});
