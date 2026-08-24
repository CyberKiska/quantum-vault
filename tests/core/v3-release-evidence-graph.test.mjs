import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import test from 'node:test';
import { canonicalizeJsonToBytes } from '../../src/core/crypto/manifest/jcs.js';
import {
  deriveV3ReleaseEvidenceReference,
  V3_RELEASE_EVIDENCE_RELATIONSHIPS,
  V3_RELEASE_EVIDENCE_ORDERING_RULES,
  V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID,
  verifyV3ReleaseEvidenceDocumentOrdering,
  verifyV3ReleaseEvidenceGraph,
  v3ReleaseReferenceKey,
} from '../../scripts/lib/v3-release-evidence-graph.mjs';
import { encodeV3PreimageKatFrame } from '../../scripts/lib/v3-preimage-kat.mjs';
import {
  extractV3PreimageSource,
  loadV3PreimageSourceContract,
} from '../../scripts/lib/v3-preimage-source-extractor.mjs';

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

const schemasByRoot = new Map();

export function loadSchemas({ rootDir = process.cwd() } = {}) {
  const resolvedRoot = resolve(rootDir);
  if (!schemasByRoot.has(resolvedRoot)) schemasByRoot.set(resolvedRoot, Promise.all(SCHEMA_NAMES.map(async (name) => [
    name,
    JSON.parse(await readFile(resolve(resolvedRoot, 'docs/schema/v3/release-evidence', name), 'utf8')),
  ])).then((entries) => Object.fromEntries(entries)));
  return schemasByRoot.get(resolvedRoot);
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

export function buildFixture(schemas) {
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
    providerReport: reference('build-artifact', 14),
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
    providerReport: 'provider qualification report bytes\n',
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
    upstreamIntegrity: [{
      algorithm: 'SHA-512',
      originProfile: 'test-fixture',
      value: integrity(resourceByName[name]),
    }],
  });
  const requiredInputClasses = [
    'advisory', 'lockfile', 'scanner', 'source', 'test-corpus', 'test-runner', 'toolchain',
  ];
  const documentsByName = {};
  const objectOrder = [];
  const put = (name, document) => {
    documentsByName[name] = document;
    objectOrder.push(name);
  };

  put('offline', {
    archiveEntries: [
      archiveEntry('advisory', 'advisory', 'inputs/advisory.db'),
      archiveEntry('toolchain', 'toolchain', 'inputs/node.tar'),
      archiveEntry('lockfile', 'lockfile', 'inputs/package-lock.json'),
      archiveEntry('scanner', 'scanner', 'inputs/scanner.bin'),
      archiveEntry('source', 'source', 'inputs/source.tar'),
      archiveEntry('corpus', 'test-corpus', 'inputs/test-corpus.json'),
      archiveEntry('runner', 'test-runner', 'inputs/test-runner.bin'),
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
    cryptoProviders: [{
      binaryRef: refs.toolchain,
      configurationRef: null,
      implementationVersion: '3.5.4',
      operationId: 'sha3-512-digest',
      providerId: 'openssl-cli',
      sourceRef: refs.source,
      target: 'portable',
    }],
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
    providerReportRefs: [refs.providerReport],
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
    runtimeProviderRefs: [refs.providerReport],
    sourceRef: refs.source,
  });
  put('test', {
    corpusIndexRef: refs.corpus,
    generation: 3,
    implementationManifestRef: refs.manifest,
    objectType: 'test-evidence',
    providerQualificationRefs: [refs.providerReport],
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

  return { documentsByName, objectOrder, refs, requiredInputClasses, resourceRecords, schemas };
}

function objectDocument(fixture, name) {
  return fixture.documentsByName[name];
}

export function materialize(fixture, { mutatePreservation } = {}) {
  for (const record of fixture.resourceRecords) {
    Object.assign(record.reference, deriveV3ReleaseEvidenceReference({
      bytes: record.bytes,
      objectType: record.reference.objectType,
    }));
  }

  for (const name of fixture.objectOrder) {
    if (name === 'preservation' || name === 'snapshot') continue;
    Object.assign(fixture.refs[name], deriveV3ReleaseEvidenceReference({
      bytes: canonicalBytes(objectDocument(fixture, name)),
      objectType: objectDocument(fixture, name).objectType,
    }));
  }

  const preservation = objectDocument(fixture, 'preservation');
  for (const entry of preservation.inventoryEntries) {
    const targetName = Object.entries(fixture.refs).find(([, candidate]) => candidate === entry.objectRef)?.[0];
    assert(targetName && objectDocument(fixture, targetName), `missing fixture object for ${entry.objectRef.objectType}`);
    entry.byteLength = canonicalBytes(objectDocument(fixture, targetName)).byteLength;
  }
  if (mutatePreservation) mutatePreservation(preservation);
  for (const name of ['preservation', 'snapshot']) {
    Object.assign(fixture.refs[name], deriveV3ReleaseEvidenceReference({
      bytes: canonicalBytes(objectDocument(fixture, name)),
      objectType: objectDocument(fixture, name).objectType,
    }));
  }

  return {
    minimumAdvisoryDataCutoff: '2026-08-23T00:00:00Z',
    objectRecords: fixture.objectOrder.map((name) => ({
      bytes: canonicalBytes(objectDocument(fixture, name)),
      reference: fixture.refs[name],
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

function addExcludedSigningEnvelope(fixture, { includeExclusion }) {
  const envelopeRecord = fixture.resourceRecords.find(({ reference: recordReference }) => (
    recordReference === fixture.refs.providerReport
  ));
  for (const name of ['output', 'providerReport']) {
    const record = fixture.resourceRecords.find(({ reference: recordReference }) => recordReference === fixture.refs[name]);
    Object.assign(record.reference, deriveV3ReleaseEvidenceReference({
      bytes: record.bytes,
      objectType: 'build-artifact',
    }));
  }
  objectDocument(fixture, 'manifest').outputs.push({
    artifactRef: fixture.refs.providerReport,
    byteLength: envelopeRecord.bytes.byteLength,
    mediaType: 'application/octet-stream',
    path: 'release/quantum-vault.sig',
    reproductionSubject: false,
    role: 'platform-signature',
  });
  for (const name of ['provenance', 'sbom', 'vulnerability']) {
    objectDocument(fixture, name).subjectRefs.push(fixture.refs.providerReport);
    objectDocument(fixture, name).subjectRefs.sort((left, right) => (
      v3ReleaseReferenceKey(left) < v3ReleaseReferenceKey(right) ? -1 : 1
    ));
  }
  if (includeExclusion) {
    objectDocument(fixture, 'reproduction').exclusions.push({
      envelopeRef: fixture.refs.providerReport,
      innerSubjectRef: fixture.refs.output,
      reason: 'platform signature is applied after the reproducible inner build',
      role: 'platform-signing-envelope',
    });
  }
}

function expectCode(callback, code) {
  assert.throws(callback, (error) => {
    assert.equal(error?.code, code, error?.stack || error);
    return true;
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
test('release evidence graph accepts the exact offline closure but preserves identity and semantic blockers', async () => {
  const fixture = buildFixture(await loadSchemas());
  const report = verifyV3ReleaseEvidenceGraph(materialize(fixture));
  assert.equal(report.relationshipsValid, true);
  assert.equal(report.ready, false);
  assert.equal(report.counts.objects, 10);
  assert.equal(report.counts.resources, 14);
  assert.ok(report.counts.objectBytes > 0);
  assert.ok(report.counts.references > 0);
  assert.ok(report.counts.resourceBytes > 0);
  assert.deepEqual(report.blockers.map(({ code }) => code), [
    'AUDIT_REVIEWER_CLAIMS_UNESTABLISHED',
    'BUILD_ARTIFACT_STREAMING_IDENTITY_UNAVAILABLE',
    'OFFLINE_RESTORE_TRANSCRIPT_PROFILE_UNAVAILABLE',
    'PACKAGE_OBJECT_IDENTITY_AUTHORITY_UNAVAILABLE',
    'PROVENANCE_DESCRIPTOR_BINDING_UNAVAILABLE',
    'PROVIDER_QUALIFICATION_REPORT_SEMANTICS_UNAVAILABLE',
    'RELEASE_RESOURCE_CARRIER_GRAMMAR_UNAVAILABLE',
    'REPRODUCTION_ENVELOPE_BINDING_UNAVAILABLE',
    'REPRODUCTION_RUN_ISOLATION_EVIDENCE_UNAVAILABLE',
    'SBOM_DOCUMENT_SEMANTICS_UNAVAILABLE',
    'TEST_TRANSCRIPT_SEMANTICS_UNAVAILABLE',
    'UPSTREAM_INTEGRITY_ORIGIN_AUTHORITY_UNAVAILABLE',
    'VULNERABILITY_ADVISORY_CUTOFF_BINDING_UNAVAILABLE',
    'VULNERABILITY_SCANNER_INVOCATION_BINDING_UNAVAILABLE',
  ]);
  assert.equal(report.identityDerivation, 'verified-qv-hash-frame-v1-sha3-512');
  assert.equal(V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID, 'QV-BUILD-ARTIFACT-BYTES-v1');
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

test('release evidence graph recomputes every package-object and build-artifact identity', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    fixture.refs.snapshot.digestValue = 'f'.repeat(128);
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'PACKAGE_OBJECT_IDENTITY_MISMATCH');
  }
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    input.resourceRecords[0].bytes = Buffer.concat([input.resourceRecords[0].bytes, Buffer.from([0])]);
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'BUILD_ARTIFACT_IDENTITY_MISMATCH');
  }
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture);
    const substituted = { ...input.resourceRecords[0].reference, objectType: 'opaque-resource' };
    input.resourceRecords[0] = { ...input.resourceRecords[0], reference: substituted };
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'UNSUPPORTED_RELEASE_RESOURCE_TYPE');
  }
});

test('release evidence direct identity hashing is byte-identical to the registered QVHF KAT framing', () => {
  const artifactBytes = Buffer.from('artifact identity bytes\n');
  const artifactFrame = encodeV3PreimageKatFrame({
    purpose: 'build-artifact-id/v1',
    fields: [
      { encodedValueHex: Buffer.from(V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID, 'ascii').toString('hex'), id: 1, type: 'ASCII_ID' },
      { encodedValueHex: artifactBytes.toString('hex'), id: 2, type: 'OCTETS' },
    ],
  });
  assert.equal(
    deriveV3ReleaseEvidenceReference({ bytes: artifactBytes, objectType: 'build-artifact' }).digestValue,
    createHash('sha3-512').update(artifactFrame).digest('hex'),
  );

  const packageBytes = canonicalBytes({ generation: 3, objectType: 'audit-scope' });
  const packageFrame = encodeV3PreimageKatFrame({
    purpose: 'package-object-id/v1',
    fields: [
      { encodedValueHex: Buffer.from('audit-scope', 'ascii').toString('hex'), id: 1, type: 'ASCII_ID' },
      { encodedValueHex: packageBytes.toString('hex'), id: 2, type: 'CANONICAL_JCS' },
    ],
  });
  assert.equal(
    deriveV3ReleaseEvidenceReference({ bytes: packageBytes, objectType: 'audit-scope' }).digestValue,
    createHash('sha3-512').update(packageFrame).digest('hex'),
  );
  expectCode(
    () => deriveV3ReleaseEvidenceReference({ bytes: Buffer.from('{ "objectType": "audit-scope" }'), objectType: 'audit-scope' }),
    'NONCANONICAL_RELEASE_OBJECT',
  );
});

test('release evidence identities are byte-identical to the authoritative preimage-source extractor', async () => {
  const contract = await loadV3PreimageSourceContract();
  const input = materialize(buildFixture(await loadSchemas()));
  const artifactRecord = input.resourceRecords[0];
  const extractedArtifact = extractV3PreimageSource({
    artifactBytes: artifactRecord.bytes,
    contract,
    preimageId: 'buildArtifactId',
    sourceBytes: canonicalBytes({ artifactProfileId: V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID }),
  });
  const derivedArtifact = deriveV3ReleaseEvidenceReference({
    bytes: artifactRecord.bytes,
    objectType: 'build-artifact',
  });
  assert.equal(derivedArtifact.digestAlgorithm, extractedArtifact.digestAlgorithm);
  assert.equal(derivedArtifact.digestValue, extractedArtifact.digestValue);

  assert.deepEqual(input.objectRecords.map(({ reference: recordReference }) => recordReference.objectType), [
    'offline-input-archive',
    'implementation-manifest',
    'reproduction',
    'sbom-envelope',
    'provenance',
    'audit-scope',
    'test-evidence',
    'vulnerability-snapshot',
    'release-preservation-inventory',
    'release-evidence-snapshot',
  ]);
  for (const record of input.objectRecords) {
    const extractedObject = extractV3PreimageSource({
      contract,
      preimageId: 'packageObjectId',
      sourceBytes: record.bytes,
    });
    const derivedObject = deriveV3ReleaseEvidenceReference({
      bytes: record.bytes,
      objectType: record.reference.objectType,
    });
    assert.equal(derivedObject.digestAlgorithm, extractedObject.digestAlgorithm, record.reference.objectType);
    assert.equal(derivedObject.digestValue, extractedObject.digestValue, record.reference.objectType);
  }
});

test('release identity derivation reproduces the pinned build and package-object KATs', async () => {
  const directory = 'docs/schema/corpus/v3/preimages';
  const [buildSource, buildKat, packageSource, packageKat] = await Promise.all([
    readFile(`${directory}/buildArtifactId.source.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/buildArtifactId.kat.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/packageObjectId.source.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/packageObjectId.kat.json`, 'utf8').then(JSON.parse),
  ]);
  assert.equal(buildSource.source.artifactProfileId, V3_RELEASE_BUILD_ARTIFACT_PROFILE_ID);
  assert.equal(
    deriveV3ReleaseEvidenceReference({
      bytes: Buffer.from(buildSource.artifactBytesHex, 'hex'),
      objectType: 'build-artifact',
    }).digestValue,
    buildKat.expectedDigestValue,
  );
  assert.equal(packageSource.source.objectType, 'test-evidence');
  assert.equal(
    deriveV3ReleaseEvidenceReference({
      bytes: canonicalBytes(packageSource.source),
      objectType: packageSource.source.objectType,
    }).digestValue,
    packageKat.expectedDigestValue,
  );
});

test('release evidence identity and graph inputs reject concurrently mutable shared bytes', async () => {
  const shared = new Uint8Array(new SharedArrayBuffer(32));
  expectCode(
    () => deriveV3ReleaseEvidenceReference({ bytes: shared, objectType: 'build-artifact' }),
    'SHARED_RELEASE_BYTES_FORBIDDEN',
  );
  const fixture = buildFixture(await loadSchemas());
  const input = materialize(fixture);
  const original = input.resourceRecords[0].bytes;
  const sharedRecordBytes = new Uint8Array(new SharedArrayBuffer(original.byteLength));
  sharedRecordBytes.set(original);
  input.resourceRecords[0] = { ...input.resourceRecords[0], bytes: sharedRecordBytes };
  expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'SHARED_RELEASE_BYTES_FORBIDDEN');
});

test('every declared release ordering rule rejects noncanonical order or duplicate semantic keys', async () => {
  const fixture = buildFixture(await loadSchemas());
  const highLowRefs = (objectType = 'build-artifact') => [reference(objectType, 902), reference(objectType, 901)];
  const highLowText = () => ['z-value', 'a-value'];
  const baseByPrefix = {
    'audit-scope': objectDocument(fixture, 'audit'),
    'implementation-manifest': objectDocument(fixture, 'manifest'),
    'local-capability-report': {
      objectType: 'local-capability-report',
      operationResults: [{ operationId: 'only', providerId: 'only' }],
    },
    'offline-input-archive': objectDocument(fixture, 'offline'),
    'offline-input-inventory': JSON.parse(await readFile('docs/schema/v3/release-evidence/offline-input-inventory.json', 'utf8')),
    provenance: objectDocument(fixture, 'provenance'),
    'release-evidence-snapshot': objectDocument(fixture, 'snapshot'),
    'release-preservation-inventory': objectDocument(fixture, 'preservation'),
    reproduction: objectDocument(fixture, 'reproduction'),
    'sbom-envelope': objectDocument(fixture, 'sbom'),
    'test-evidence': objectDocument(fixture, 'test'),
    'vulnerability-snapshot': objectDocument(fixture, 'vulnerability'),
  };
  const finding = (findingId) => ({ findingId, residualClaim: null, severity: 'low', status: 'resolved' });
  const reviewer = (role, identityClaim) => ({
    authorityResult: 'unanchored', competenceResult: 'unanchored', identityClaim,
    independenceResult: 'unanchored', role,
  });
  const vulnerabilityFinding = (advisoryId, affectedComponent) => ({
    advisoryId, affectedComponent, disposition: 'fixed', evidenceRef: fixture.refs.findingLedger,
    severity: 'low',
  });
  const mutations = new Map([
    ['audit-scope.dependencyRefs', (d) => { d.dependencyRefs = highLowRefs(); }],
    ['audit-scope.excludedPaths', (d) => { d.excludedPaths = highLowText(); }],
    ['audit-scope.findings', (d) => { d.findings = [finding('z-finding'), finding('a-finding')]; }],
    ['audit-scope.includedPaths', (d) => { d.includedPaths = highLowText(); }],
    ['audit-scope.invariantIds', (d) => { d.invariantIds = ['INV-Z-002', 'INV-A-001']; }],
    ['audit-scope.normativeInputRefs', (d) => { d.normativeInputRefs = highLowRefs(); }],
    ['audit-scope.reviewerClaims', (d) => { d.reviewerClaims = [reviewer('z-role', 'z'), reviewer('a-role', 'a')]; }],
    ['audit-scope.runtimeProviderRefs', (d) => { d.runtimeProviderRefs = highLowRefs(); }],
    ['implementation-manifest.buildInvocation.configurationRefs', (d) => { d.buildInvocation.configurationRefs = highLowRefs(); }],
    ['implementation-manifest.buildInvocation.features', (d) => { d.buildInvocation.features = highLowText(); }],
    ['implementation-manifest.cryptoProviders', (d) => {
      d.cryptoProviders = [
        { ...d.cryptoProviders[0], operationId: 'z-operation' },
        { ...d.cryptoProviders[0], operationId: 'a-operation' },
      ];
    }],
    ['implementation-manifest.dependencyGraphs', (d) => { d.dependencyGraphs = highLowRefs(); }],
    ['implementation-manifest.environmentProfile.variables', (d) => { d.environmentProfile.variables = [{ name: 'Z_VAR', value: '' }, { name: 'A_VAR', value: '' }]; }],
    ['implementation-manifest.normativeInputs', (d) => { d.normativeInputs = highLowRefs(); }],
    ['implementation-manifest.outputs', (d) => {
      d.outputs = [
        { ...d.outputs[0], artifactRef: reference('build-artifact', 902), path: 'z-output' },
        { ...d.outputs[0], artifactRef: reference('build-artifact', 901), path: 'a-output' },
      ];
    }],
    ['implementation-manifest.runtimeToolchains', (d) => {
      d.runtimeToolchains = [
        { ...d.runtimeToolchains[0], name: 'z-toolchain' },
        { ...d.runtimeToolchains[0], name: 'a-toolchain' },
      ];
    }],
    ['implementation-manifest.source.generatedSourceRefs', (d) => { d.source.generatedSourceRefs = highLowRefs(); }],
    ['implementation-manifest.source.patchRefs', (d) => { d.source.patchRefs = highLowRefs(); }],
    ['local-capability-report.operationResults', (d) => { d.operationResults = [{ operationId: 'z', providerId: 'z' }, { operationId: 'a', providerId: 'a' }]; }],
    ['offline-input-archive.archiveEntries', (d) => { d.archiveEntries.reverse(); }],
    ['offline-input-archive.archiveEntries[].upstreamIntegrity', (d) => {
      const value = d.archiveEntries[0].upstreamIntegrity[0].value;
      d.archiveEntries[0].upstreamIntegrity = [
        { algorithm: 'SHA-512', originProfile: 'z-origin', value },
        { algorithm: 'SHA-512', originProfile: 'a-origin', value },
      ];
    }],
    ['offline-input-archive.inputClassCoverage', (d) => { d.inputClassCoverage.reverse(); }],
    ['offline-input-inventory.requiredInputClasses', (d) => { d.requiredInputClasses.reverse(); }],
    ['provenance.byproductRefs', (d) => { d.byproductRefs = highLowRefs(); }],
    ['provenance.materialRefs', (d) => { d.materialRefs = highLowRefs(); }],
    ['provenance.providerReportRefs', (d) => { d.providerReportRefs = highLowRefs(); }],
    ['provenance.subjectRefs', (d) => { d.subjectRefs = highLowRefs(); }],
    ['release-evidence-snapshot.auditScopeRefs', (d) => { d.auditScopeRefs = highLowRefs('audit-scope'); }],
    ['release-evidence-snapshot.provenanceRefs', (d) => { d.provenanceRefs = highLowRefs('provenance'); }],
    ['release-evidence-snapshot.reproductionReportRefs', (d) => { d.reproductionReportRefs = highLowRefs('reproduction'); }],
    ['release-evidence-snapshot.sbomRefs', (d) => { d.sbomRefs = highLowRefs('sbom-envelope'); }],
    ['release-evidence-snapshot.testEvidenceRefs', (d) => { d.testEvidenceRefs = highLowRefs('test-evidence'); }],
    ['release-evidence-snapshot.vulnerabilitySnapshotRefs', (d) => { d.vulnerabilitySnapshotRefs = highLowRefs('vulnerability-snapshot'); }],
    ['release-preservation-inventory.inventoryEntries', (d) => { d.inventoryEntries.reverse(); }],
    ['reproduction.builderRuns', (d) => { d.builderRuns.reverse(); }],
    ['reproduction.builderRuns[].outputRefs', (d) => { d.builderRuns[0].outputRefs = highLowRefs(); }],
    ['reproduction.candidateSubjectRefs', (d) => { d.candidateSubjectRefs = highLowRefs(); }],
    ['reproduction.comparisons', (d) => {
      d.comparisons = [
        { ...d.comparisons[0], subjectPath: 'z-output' },
        { ...d.comparisons[0], subjectPath: 'a-output' },
      ];
    }],
    ['reproduction.exclusions', (d) => {
      d.exclusions = [
        { envelopeRef: reference('build-artifact', 902), innerSubjectRef: reference('build-artifact', 902), reason: 'z', role: 'platform-signing-envelope' },
        { envelopeRef: reference('build-artifact', 901), innerSubjectRef: reference('build-artifact', 901), reason: 'a', role: 'platform-notarization-envelope' },
      ];
    }],
    ['sbom-envelope.subjectRefs', (d) => { d.subjectRefs = highLowRefs(); }],
    ['test-evidence.providerQualificationRefs', (d) => { d.providerQualificationRefs = highLowRefs(); }],
    ['test-evidence.runnerRefs', (d) => { d.runnerRefs = highLowRefs(); }],
    ['test-evidence.suites', (d) => {
      d.suites = [
        { ...d.suites[0], suiteId: 'z-suite' },
        { ...d.suites[0], suiteId: 'a-suite' },
      ];
    }],
    ['vulnerability-snapshot.advisoryDatabaseRefs', (d) => { d.advisoryDatabaseRefs = highLowRefs(); }],
    ['vulnerability-snapshot.findings', (d) => { d.findings = [vulnerabilityFinding('z-advisory', 'z-component'), vulnerabilityFinding('a-advisory', 'a-component')]; }],
    ['vulnerability-snapshot.scannerRefs', (d) => { d.scannerRefs = highLowRefs(); }],
    ['vulnerability-snapshot.subjectRefs', (d) => { d.subjectRefs = highLowRefs(); }],
  ]);
  assert.deepEqual([...mutations.keys()], V3_RELEASE_EVIDENCE_ORDERING_RULES.map(({ path }) => path));
  for (const [path, mutate] of mutations) {
    const prefix = path.slice(0, path.indexOf('.'));
    const document = structuredClone(baseByPrefix[prefix]);
    mutate(document);
    expectCode(() => verifyV3ReleaseEvidenceDocumentOrdering(document), 'NONCANONICAL_SEMANTIC_ORDER');
  }
});

test('one operation and target cannot be assigned to two crypto providers', async () => {
  const fixture = buildFixture(await loadSchemas());
  const manifest = objectDocument(fixture, 'manifest');
  manifest.cryptoProviders = [
    { ...manifest.cryptoProviders[0], providerId: 'alternate-provider' },
    manifest.cryptoProviders[0],
  ];
  expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'DUPLICATE_PROVIDER_OPERATION_ASSIGNMENT');
});

test('release evidence graph rejects cross-manifest evidence and preservation omissions', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    const alternateRef = reference('implementation-manifest', 202);
    const alternate = structuredClone(objectDocument(fixture, 'manifest'));
    alternate.source.vcsRevision = 'alternate-revision';
    alternate.offlineInputArchiveRef = fixture.refs.offline;
    alternate.outputs[0].artifactRef = fixture.refs.output;
    alternate.cryptoProviders[0].binaryRef = fixture.refs.toolchain;
    alternate.cryptoProviders[0].sourceRef = fixture.refs.source;
    alternate.runtimeToolchains[0].distributionRef = fixture.refs.toolchain;
    alternate.source.sourceTreeRef = fixture.refs.source;
    fixture.refs.alternate = alternateRef;
    fixture.documentsByName.alternate = alternate;
    fixture.objectOrder.splice(fixture.objectOrder.indexOf('manifest') + 1, 0, 'alternate');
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

test('every non-reproduced manifest output requires one exact signing or notarization exclusion', async () => {
  const schemas = await loadSchemas();
  {
    const fixture = buildFixture(schemas);
    addExcludedSigningEnvelope(fixture, { includeExclusion: false });
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'REPRODUCTION_EXCLUSION_OMISSION');
  }
  {
    const fixture = buildFixture(schemas);
    addExcludedSigningEnvelope(fixture, { includeExclusion: true });
    const report = verifyV3ReleaseEvidenceGraph(materialize(fixture));
    assert.equal(report.relationshipsValid, true);
    assert(report.blockers.some(({ code }) => code === 'REPRODUCTION_ENVELOPE_BINDING_UNAVAILABLE'));
  }
  {
    const fixture = buildFixture(schemas);
    objectDocument(fixture, 'reproduction').exclusions.push({
      envelopeRef: fixture.refs.output,
      innerSubjectRef: fixture.refs.output,
      reason: 'invalid exclusion of an ordinary reproduction subject',
      role: 'platform-signing-envelope',
    });
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'REPRODUCTION_EXCLUSION_MISMATCH');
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
    objectDocument(fixture, 'offline').archiveEntries[0].upstreamIntegrity[0].value = '0'.repeat(128);
    expectCode(() => verifyV3ReleaseEvidenceGraph(materialize(fixture)), 'UPSTREAM_INTEGRITY_MISMATCH');
  }
  {
    const fixture = buildFixture(schemas);
    const input = materialize(fixture, {
      mutatePreservation: (preservation) => { preservation.inventoryEntries[0].byteLength += 1; },
    });
    expectCode(() => verifyV3ReleaseEvidenceGraph(input), 'PRESERVATION_LENGTH_MISMATCH');
  }
});

test('upstream checksum tokens are recomputed without replacing SHA3-512 artifact identity', async () => {
  const schemas = await loadSchemas();
  for (const [algorithm, nodeAlgorithm, encoding, prefix] of [
    ['SHA-256', 'sha256', 'hex', ''],
    ['SHA-512', 'sha512', 'hex', ''],
    ['SRI-SHA-256', 'sha256', 'base64', 'sha256-'],
    ['SRI-SHA-384', 'sha384', 'base64', 'sha384-'],
    ['SRI-SHA-512', 'sha512', 'base64', 'sha512-'],
  ]) {
    const fixture = buildFixture(schemas);
    const entry = objectDocument(fixture, 'offline').archiveEntries[0];
    const record = fixture.resourceRecords.find(({ reference: recordReference }) => recordReference === entry.artifactRef);
    entry.upstreamIntegrity = [{
      algorithm,
      originProfile: 'upstream-checksum',
      value: `${prefix}${createHash(nodeAlgorithm).update(record.bytes).digest(encoding)}`,
    }];
    assert.equal(verifyV3ReleaseEvidenceGraph(materialize(fixture)).relationshipsValid, true, algorithm);
  }
});
}
