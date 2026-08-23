import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  V3_RELEASE_EVIDENCE_RELATIONSHIPS,
  verifyV3ReleaseEvidenceGraph,
  v3ReleaseReferenceKey,
} from '../../scripts/lib/v3-release-evidence-graph.mjs';

const SCHEMA_NAMES = [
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
];

let schemasPromise;

function loadSchemas() {
  schemasPromise ||= Promise.all(SCHEMA_NAMES.map(async (name) => [
    name,
    JSON.parse(await readFile(`docs/schema/v3/release-evidence/${name}`, 'utf8')),
  ])).then((entries) => Object.fromEntries(entries));
  return schemasPromise;
}

function reference(objectType, number) {
  return {
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: number.toString(16).padStart(128, '0'),
    objectType,
  };
}

function canonicalBytes(document) {
  return Buffer.from(canonicalizeJsonToBytes(document));
}

function integrity(bytes) {
  return createHash('sha512').update(bytes).digest('hex');
}

function buildFixture(schemas) {
  const refs = {
    lockfile: reference('build-artifact', 1),
    source: reference('build-artifact', 2),
    toolchain: reference('build-artifact', 3),
    corpus: reference('build-artifact', 4),
    runner: reference('build-artifact', 5),
    scanner: reference('build-artifact', 6),
    advisory: reference('build-artifact', 7),
    environment: reference('build-artifact', 8),
    invocation: reference('build-artifact', 9),
    output: reference('build-artifact', 10),
    transcript: reference('build-artifact', 11),
    sbomDocument: reference('build-artifact', 12),
    findingLedger: reference('build-artifact', 13),
    offline: reference('offline-input-archive', 101),
    manifest: reference('implementation-manifest', 102),
    reproduction: reference('reproduction', 103),
    sbom: reference('sbom-envelope', 104),
    provenance: reference('provenance', 105),
    audit: reference('audit-scope', 106),
    test: reference('test-evidence', 107),
    vulnerability: reference('vulnerability-snapshot', 108),
    preservation: reference('release-preservation-inventory', 109),
    snapshot: reference('release-evidence-snapshot', 110),
  };
  const resourceTexts = {
    lockfile: 'lockfile bytes\n',
    source: 'source tree bytes\n',
    toolchain: 'toolchain bytes\n',
    corpus: 'test corpus index bytes\n',
    runner: 'test runner bytes\n',
    scanner: 'vulnerability scanner bytes\n',
    advisory: 'advisory database bytes\n',
    environment: 'environment descriptor bytes\n',
    invocation: 'build invocation bytes\n',
    output: 'distribution output bytes\n',
    transcript: 'test and build transcript bytes\n',
    sbomDocument: 'CycloneDX document bytes\n',
    findingLedger: 'audit finding ledger bytes\n',
  };
  const resourceRecords = Object.entries(resourceTexts).map(([name, text]) => ({
    bytes: Buffer.from(text),
    reference: refs[name],
  }));
  const resourceByName = Object.fromEntries(resourceRecords.map((record) => [
    Object.entries(refs).find(([, candidate]) => candidate === record.reference)[0],
    record.bytes,
  ]));
  const archiveEntry = (name, inputClass, path) => ({
    artifactRef: refs[name],
    byteLength: resourceByName[name].byteLength,
    inputClass,
    path,
    sourceIntegrity: { algorithm: 'SHA-512', value: integrity(resourceByName[name]) },
  });
  const requiredInputClasses = [
    'advisory', 'lockfile', 'scanner', 'source', 'test-corpus', 'test-runner', 'toolchain',
  ];
  const documents = new Map();
  const put = (name, document) => documents.set(v3ReleaseReferenceKey(refs[name]), {
    document,
    reference: refs[name],
  });

  put('offline', {
    archiveEntries: [
      archiveEntry('advisory', 'advisory', 'inputs/advisory.db'),
      archiveEntry('lockfile', 'lockfile', 'inputs/package-lock.json'),
      archiveEntry('scanner', 'scanner', 'inputs/scanner.bin'),
      archiveEntry('source', 'source', 'inputs/source.tar'),
      archiveEntry('corpus', 'test-corpus', 'inputs/test-corpus.json'),
      archiveEntry('runner', 'test-runner', 'inputs/test-runner.bin'),
      archiveEntry('toolchain', 'toolchain', 'inputs/node.tar'),
    ],
    closureResult: 'complete',
    generation: 3,
    inputClassCoverage: requiredInputClasses.map((inputClass) => ({ inputClass, result: 'complete' })),
    lockfileRef: refs.lockfile,
    networkRequiredForRestore: false,
    objectType: 'offline-input-archive',
    offlineInputArchiveProfile: 'QV-OFFLINE-INPUT-ARCHIVE-CANDIDATE-v1',
    restoreVerificationResult: 'succeeded',
  });
  put('manifest', {
    buildInvocation: {
      arguments: [],
      buildMode: 'release',
      configurationRefs: [],
      entryPoint: 'scripts/build.mjs',
      features: [],
      target: 'portable',
      workingTreeProfile: 'clean',
    },
    cryptoProviders: [],
    dependencyGraphs: [],
    environmentProfile: {
      concurrency: 1,
      deterministicEpoch: '2026-08-23T00:00:00Z',
      encoding: 'UTF-8',
      locale: 'C',
      pathMappingProfile: 'portable',
      timezone: 'UTC',
      umask: '0022',
      variables: [],
    },
    generation: 3,
    manifestProfile: 'QV-IMPLEMENTATION-MANIFEST-CANDIDATE-v1',
    normativeInputs: [],
    objectType: 'implementation-manifest',
    offlineInputArchiveRef: refs.offline,
    outputs: [{
      artifactRef: refs.output,
      byteLength: resourceByName.output.byteLength,
      mediaType: 'application/octet-stream',
      path: 'dist/quantum-vault.js',
      reproductionSubject: true,
      role: 'application',
    }],
    runtimeToolchains: [{
      distributionRef: refs.toolchain,
      kind: 'node',
      name: 'node',
      target: 'portable',
      version: '24.7.0',
    }],
    source: {
      byteLength: resourceByName.source.byteLength,
      generatedSourceRefs: [],
      patchRefs: [],
      sourceTreeRef: refs.source,
      vcsRevision: '0123456789abcdef',
    },
  });
  put('reproduction', {
    builderRuns: [
      { environmentRef: refs.environment, mutableCacheShared: false, networking: 'denied', outputRefs: [refs.output], result: 'succeeded', runId: 'build-a' },
      { environmentRef: refs.environment, mutableCacheShared: false, networking: 'denied', outputRefs: [refs.output], result: 'succeeded', runId: 'build-b' },
    ],
    candidateSubjectRefs: [refs.output],
    comparisons: [{ candidateRef: refs.output, firstBuildRef: refs.output, result: 'identical', secondBuildRef: refs.output, subjectPath: 'dist/quantum-vault.js' }],
    exclusions: [],
    finalResult: 'reproduced',
    generation: 3,
    implementationManifestRef: refs.manifest,
    objectType: 'reproduction',
    reproductionProfile: 'QV-REPRODUCTION-TWICE-CANDIDATE-v1',
  });
  put('sbom', {
    closureComparisonResult: 'succeeded',
    componentCount: 1,
    dependencyEdgeCount: 0,
    generation: 3,
    implementationManifestRef: refs.manifest,
    objectType: 'sbom-envelope',
    sbomDocumentProfile: 'cyclonedx-json-1.7',
    sbomDocumentRef: refs.sbomDocument,
    sbomEnvelopeProfile: 'QV-SBOM-ENVELOPE-CANDIDATE-v1',
    subjectRefs: [refs.output],
  });
  put('provenance', {
    attestationRef: null,
    builder: { authorityResult: 'unanchored', builderId: 'local-builder' },
    buildRecipeType: 'qv-local-build',
    byproductRefs: [refs.transcript],
    completionResult: 'succeeded',
    environmentProfileRef: refs.environment,
    generation: 3,
    implementationManifestRef: refs.manifest,
    invocationRef: refs.invocation,
    materialRefs: [refs.source, refs.toolchain],
    objectType: 'provenance',
    provenanceProfile: 'QV-PROVENANCE-LOCAL-CANDIDATE-v1',
    providerReportRefs: [],
    subjectRefs: [refs.output],
  });
  put('audit', {
    auditScopeProfile: 'QV-AUDIT-SCOPE-CANDIDATE-v1',
    dependencyRefs: [],
    excludedPaths: ['docs'],
    findingLedgerRef: refs.findingLedger,
    findings: [],
    generation: 3,
    implementationManifestRef: refs.manifest,
    includedPaths: ['src'],
    invariantIds: ['INV-CRYPTO-001'],
    normativeInputRefs: [],
    objectType: 'audit-scope',
    reproductionReportRef: refs.reproduction,
    result: 'covered',
    reviewerClaims: [],
    runtimeProviderRefs: [],
    sourceRef: refs.source,
  });
  put('test', {
    corpusIndexRef: refs.corpus,
    generation: 3,
    implementationManifestRef: refs.manifest,
    objectType: 'test-evidence',
    result: 'succeeded',
    runnerRefs: [refs.runner],
    suites: [{ failed: 0, passed: 12, skipped: 0, suiteId: 'core', transcriptRef: refs.transcript }],
    testEvidenceProfile: 'QV-TEST-EVIDENCE-CANDIDATE-v1',
  });
  put('vulnerability', {
    advisoryDataCutoff: '2026-08-23T00:00:00Z',
    advisoryDatabaseRefs: [refs.advisory],
    assessmentResult: 'no-known-applicable-vulnerabilities',
    findings: [],
    generation: 3,
    implementationManifestRef: refs.manifest,
    objectType: 'vulnerability-snapshot',
    scannerExecutionNetworking: 'denied',
    scannerRefs: [refs.scanner],
    subjectRefs: [refs.output],
    vulnerabilitySnapshotProfile: 'QV-VULNERABILITY-SNAPSHOT-CANDIDATE-v1',
  });
  put('preservation', {
    carrierExcluded: true,
    generation: 3,
    inventoryEntries: [
      ['audit', 'evidence/audit.json'],
      ['manifest', 'evidence/manifest.json'],
      ['offline', 'evidence/offline-inputs.json'],
      ['provenance', 'evidence/provenance.json'],
      ['reproduction', 'evidence/reproduction.json'],
      ['sbom', 'evidence/sbom.json'],
      ['test', 'evidence/tests.json'],
      ['vulnerability', 'evidence/vulnerabilities.json'],
    ].map(([name, path]) => ({ byteLength: 1, mediaType: 'application/json', objectRef: refs[name], path })),
    objectType: 'release-preservation-inventory',
    preservationInventoryProfile: 'QV-RELEASE-PRESERVATION-INVENTORY-CANDIDATE-v1',
    snapshotExcluded: true,
    verificationResult: 'succeeded',
  });
  put('snapshot', {
    auditScopeRefs: [refs.audit],
    generation: 3,
    implementationManifestRef: refs.manifest,
    objectType: 'release-evidence-snapshot',
    preservationInventoryRef: refs.preservation,
    provenanceRefs: [refs.provenance],
    reproductionReportRefs: [refs.reproduction],
    sbomRefs: [refs.sbom],
    snapshotProfile: 'QV-RELEASE-EVIDENCE-SNAPSHOT-CANDIDATE-v1',
    testEvidenceRefs: [refs.test],
    vulnerabilitySnapshotRefs: [refs.vulnerability],
  });

  return { documents, refs, requiredInputClasses, resourceRecords, schemas };
}

function objectDocument(fixture, name) {
  return fixture.documents.get(v3ReleaseReferenceKey(fixture.refs[name])).document;
}

function materialize(fixture) {
  const preservation = objectDocument(fixture, 'preservation');
  for (const entry of preservation.inventoryEntries) {
    entry.byteLength = canonicalBytes(fixture.documents.get(v3ReleaseReferenceKey(entry.objectRef)).document).byteLength;
  }
  return {
    minimumAdvisoryDataCutoff: '2026-08-23T00:00:00Z',
    objectRecords: [...fixture.documents.values()].map(({ document, reference: objectReference }) => ({
      bytes: canonicalBytes(document),
      reference: objectReference,
    })),
    requiredInputClasses: fixture.requiredInputClasses,
    resourceRecords: fixture.resourceRecords,
    rootReference: fixture.refs.snapshot,
    schemas: fixture.schemas,
  };
}

function swapArchiveInputClasses(fixture, leftName, rightName) {
  const entries = objectDocument(fixture, 'offline').archiveEntries;
  const left = entries.find(({ artifactRef }) => artifactRef === fixture.refs[leftName]);
  const right = entries.find(({ artifactRef }) => artifactRef === fixture.refs[rightName]);
  [left.inputClass, right.inputClass] = [right.inputClass, left.inputClass];
}

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.equal(error?.code, code, error?.stack || error);
    return true;
  });
}

test('release evidence graph accepts the exact offline closure but preserves identity and semantic blockers', async () => {
  const fixture = buildFixture(await loadSchemas());
  const report = verifyV3ReleaseEvidenceGraph(materialize(fixture));
  assert.equal(report.relationshipsValid, true);
  assert.equal(report.ready, false);
  assert.equal(report.counts.objects, 10);
  assert.equal(report.counts.resources, 13);
  assert.ok(report.counts.objectBytes > 0);
  assert.ok(report.counts.references > 0);
  assert.ok(report.counts.resourceBytes > 0);
  assert.deepEqual(report.blockers.map(({ code }) => code), [
    'AUDIT_REVIEWER_CLAIMS_UNESTABLISHED',
    'BUILD_ARTIFACT_IDENTITY_DERIVATION_UNAVAILABLE',
    'OFFLINE_RESTORE_TRANSCRIPT_PROFILE_UNAVAILABLE',
    'PACKAGE_OBJECT_IDENTITY_DERIVATION_UNAVAILABLE',
    'SBOM_DOCUMENT_SEMANTICS_UNAVAILABLE',
    'TEST_TRANSCRIPT_SEMANTICS_UNAVAILABLE',
    'VULNERABILITY_ADVISORY_CUTOFF_BINDING_UNAVAILABLE',
    'VULNERABILITY_SCANNER_INVOCATION_BINDING_UNAVAILABLE',
  ]);
  assert.equal(V3_RELEASE_EVIDENCE_RELATIONSHIPS.length, 17);
});

test('release evidence graph exact-binds the authoritative schema inventory, URIs, and semantic digests', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(structuredClone(schemas));
    fixture.schemas['shadow.schema.json'] = structuredClone(fixture.schemas['audit-scope.schema.json']);
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'INVALID_RELEASE_SCHEMA_SET');
  }
  {
    const fixture = buildFixture(structuredClone(schemas));
    fixture.schemas['common.schema.json'].$id = fixture.schemas['audit-scope.schema.json'].$id;
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'DUPLICATE_RELEASE_SCHEMA_URI');
  }
  {
    const fixture = buildFixture(structuredClone(schemas));
    fixture.schemas['audit-scope.schema.json'].$id = 'https://quantum-vault.local/schema/v3/release-evidence/shadow-audit.schema.json';
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'RELEASE_SCHEMA_ID_MISMATCH');
  }
  {
    const fixture = buildFixture(structuredClone(schemas));
    fixture.schemas['audit-scope.schema.json'].additionalProperties = true;
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'RELEASE_SCHEMA_DIGEST_MISMATCH');
  }
});

test('release evidence graph enforces exact aggregate resource ceilings', async () => {
  const fixture = buildFixture(await loadSchemas());
  const input = materialize(fixture);
  const baseline = verifyV3ReleaseEvidenceGraph(input);
  assert.equal(verifyV3ReleaseEvidenceGraph({
    ...input,
    limits: {
      maxObjectRecords: baseline.counts.objects,
      maxResourceRecords: baseline.counts.resources,
      maxTotalObjectBytes: baseline.counts.objectBytes,
      maxTotalResourceBytes: baseline.counts.resourceBytes,
    },
  }).relationshipsValid, true);
  expectCode(() => verifyV3ReleaseEvidenceGraph({
    ...input,
    limits: { maxTotalResourceBytes: baseline.counts.resourceBytes - 1 },
  }), 'RELEASE_GRAPH_RESOURCE_LIMIT');
});

test('release evidence graph rejects duplicate, missing, and aliasing records', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    input.objectRecords.push(input.objectRecords[0]);
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'DUPLICATE_TYPED_REFERENCE');
  }
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    input.objectRecords = input.objectRecords.filter(({ reference: recordRef }) => recordRef !== fixture.refs.test);
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'MISSING_REFERENCED_BYTES');
  }
  {
    const fixture = buildFixture(schemas);
    const inventory = objectDocument(fixture, 'preservation');
    inventory.inventoryEntries[0].path = 'Evidence/audit.json';
    inventory.inventoryEntries[1].path = 'evidence/AUDIT.json';
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'PORTABLE_PATH_ALIAS');
  }
});

test('release evidence graph rejects cross-manifest evidence and preservation omissions', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    const alternateRef = reference('implementation-manifest', 202);
    const alternate = structuredClone(objectDocument(fixture, 'manifest'));
    alternate.source.vcsRevision = 'alternate-revision';
    fixture.documents.set(v3ReleaseReferenceKey(alternateRef), { document: alternate, reference: alternateRef });
    objectDocument(fixture, 'test').implementationManifestRef = alternateRef;
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'CROSS_MANIFEST_EVIDENCE');
  }
  {
    const fixture = buildFixture(schemas);
    const inventory = objectDocument(fixture, 'preservation');
    inventory.inventoryEntries = inventory.inventoryEntries.filter(({ objectRef }) => objectRef !== fixture.refs.test);
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'PRESERVATION_CLOSURE_MISMATCH');
  }
});

test('release evidence graph rejects stale, contradictory, and incomplete evidence joins', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    input.minimumAdvisoryDataCutoff = '2026-08-24T00:00:00Z';
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'STALE_VULNERABILITY_SNAPSHOT');
  }
  {
    const fixture = buildFixture(schemas);
    const divergentRef = reference('build-artifact', 30);
    fixture.resourceRecords.push({ bytes: Buffer.from('different build output\n'), reference: divergentRef });
    const reproduction = objectDocument(fixture, 'reproduction');
    reproduction.builderRuns[0].outputRefs = [divergentRef];
    reproduction.comparisons[0].firstBuildRef = divergentRef;
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'CONTRADICTORY_REPRODUCTION');
  }
  {
    const fixture = buildFixture(schemas);
    objectDocument(fixture, 'offline').inputClassCoverage.pop();
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'INPUT_CLASS_COVERAGE_MISMATCH');
  }
});

test('release evidence graph binds test and vulnerability inputs to the offline archive', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    const offline = objectDocument(fixture, 'offline');
    offline.archiveEntries = offline.archiveEntries.filter(({ artifactRef }) => artifactRef !== fixture.refs.corpus);
    offline.inputClassCoverage = offline.inputClassCoverage.filter(({ inputClass }) => inputClass !== 'test-corpus');
    fixture.requiredInputClasses = fixture.requiredInputClasses.filter((inputClass) => inputClass !== 'test-corpus');
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'TEST_INPUT_NOT_ARCHIVED');
  }
  {
    const fixture = buildFixture(schemas);
    const offline = objectDocument(fixture, 'offline');
    offline.archiveEntries = offline.archiveEntries.filter(({ artifactRef }) => artifactRef !== fixture.refs.scanner);
    offline.inputClassCoverage = offline.inputClassCoverage.filter(({ inputClass }) => inputClass !== 'scanner');
    fixture.requiredInputClasses = fixture.requiredInputClasses.filter((inputClass) => inputClass !== 'scanner');
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'VULNERABILITY_INPUT_NOT_ARCHIVED');
  }
});

test('release evidence graph binds archived artifacts to their semantic input classes', async () => {
  const schemas = await loadSchemas();
  for (const [left, right] of [
    ['lockfile', 'source'],
    ['source', 'toolchain'],
    ['corpus', 'runner'],
    ['advisory', 'scanner'],
  ]) {
    const fixture = buildFixture(schemas);
    swapArchiveInputClasses(fixture, left, right);
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'INPUT_CLASS_ROLE_MISMATCH');
  }
});

test('release evidence graph binds reproduction comparison paths to manifest subjects', async () => {
  const fixture = buildFixture(await loadSchemas());
  objectDocument(fixture, 'reproduction').comparisons[0].subjectPath = 'dist/different-output.js';
  expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'REPRODUCTION_SUBJECT_PATH_MISMATCH');
});

test('release evidence graph bounds and strictly validates the local advisory cutoff policy', async () => {
  const schemas = await loadSchemas();
  for (const minimumAdvisoryDataCutoff of [
    { value: '2026-08-23T00:00:00Z' },
    `2026-08-23T00:00:00.${'1'.repeat(100_000)}Z`,
    '2026-08-23T12:34:60Z',
  ]) {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    input.minimumAdvisoryDataCutoff = minimumAdvisoryDataCutoff;
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'INVALID_ADVISORY_CUTOFF');
  }
  const validLeapSecondFixture = buildFixture(schemas);
  const validLeapSecondInput = materialize(validLeapSecondFixture);
  validLeapSecondInput.minimumAdvisoryDataCutoff = '2016-12-31T23:59:60Z';
  assert.equal(verifyV3ReleaseEvidenceGraph(validLeapSecondInput).relationshipsValid, true);
});

test('release evidence graph reports open audit findings and unestablished reviewer claims as hard blockers', async () => {
  const fixture = buildFixture(await loadSchemas());
  const audit = objectDocument(fixture, 'audit');
  audit.findings.push({
    findingId: 'FINDING-001',
    residualClaim: null,
    severity: 'critical',
    status: 'open',
  });
  audit.reviewerClaims.push({
    authorityResult: 'unanchored',
    competenceResult: 'not-established',
    identityClaim: 'independent reviewer',
    independenceResult: 'unanchored',
    role: 'security-reviewer',
  });
  const report = verifyV3ReleaseEvidenceGraph(materialize(fixture));
  assert.equal(report.ready, false);
  assert.ok(report.blockers.every(({ hard }) => hard));
  assert.ok(report.blockers.some(({ code }) => code === 'AUDIT_FINDINGS_OPEN'));
  assert.ok(report.blockers.some(({ code }) => code === 'AUDIT_REVIEWER_CLAIMS_UNESTABLISHED'));
});

test('release evidence graph binds source, subject, archive, and preservation lengths to carried bytes', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    objectDocument(fixture, 'manifest').source.byteLength += 1;
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'SOURCE_LENGTH_MISMATCH');
  }
  {
    const fixture = buildFixture(schemas);
    objectDocument(fixture, 'manifest').outputs[0].byteLength += 1;
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'SUBJECT_LENGTH_MISMATCH');
  }
  {
    const fixture = buildFixture(schemas);
    objectDocument(fixture, 'offline').archiveEntries[0].sourceIntegrity.value = '0'.repeat(128);
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'ARCHIVE_SOURCE_INTEGRITY_MISMATCH');
  }
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    const preservationRecord = input.objectRecords.find(({ reference: recordRef }) => recordRef === fixture.refs.preservation);
    const preservation = JSON.parse(Buffer.from(preservationRecord.bytes).toString('utf8'));
    preservation.inventoryEntries[0].byteLength += 1;
    preservationRecord.bytes = canonicalBytes(preservation);
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'PRESERVATION_LENGTH_MISMATCH');
  }
});
