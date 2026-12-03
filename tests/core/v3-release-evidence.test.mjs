import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  runV3ReleaseEvidenceCheck,
  verifyPortablePathCollection,
  verifyReproducedClaim,
  verifyV3ReleaseEvidenceDocuments,
  verifyV3ReleaseEvidenceG0AcceptedDisabledCandidate,
  verifyV3ReleaseEvidenceProgress,
  verifyV3ReleaseEvidenceSemanticGraph,
} from '../../scripts/verify-v3-release-evidence.mjs';
import { createSchemaRegistry } from '../../scripts/lib/json-schema-lite.mjs';

const schemaNames = [
  'audit-scope.schema.json',
  'carrier-manifest.schema.json',
  'common.schema.json',
  'implementation-manifest.schema.json',
  'local-capability-report.schema.json',
  'offline-input-archive.schema.json',
  'provenance.schema.json',
  'release-evidence-snapshot.schema.json',
  'release-preservation-inventory.schema.json',
  'reproduction.schema.json',
  'sbom-envelope.schema.json',
  'test-evidence.schema.json',
  'vulnerability-snapshot.schema.json',
];

async function loadInputs() {
  const directory = 'docs/schema/v3/release-evidence';
  const schemas = {};
  for (const name of schemaNames) schemas[name] = JSON.parse(await readFile(`${directory}/${name}`, 'utf8'));
  return {
    registry: JSON.parse(await readFile(`${directory}/registry.json`, 'utf8')),
    schemas,
    inventory: JSON.parse(await readFile(`${directory}/offline-input-inventory.json`, 'utf8')),
    plan: JSON.parse(await readFile(`${directory}/reproducibility-plan.json`, 'utf8')),
    lockfile: JSON.parse(await readFile('package-lock.json', 'utf8')),
    wireDocuments: {
      archiveState: JSON.parse(await readFile('docs/schema/v3/archive-state.schema.json', 'utf8')),
      custodyCohort: JSON.parse(await readFile('docs/schema/v3/custody-cohort.schema.json', 'utf8')),
      preimages: JSON.parse(await readFile('docs/schema/v3/registry/preimages.json', 'utf8')),
    },
  };
}

function downgradePartialReleaseEvidence(inputs) {
  const omitted = [
    'offline-input-archive', 'release-preservation-inventory', 'test-evidence',
    'vulnerability-snapshot',
  ];
  const omittedSet = new Set(omitted);
  inputs.registry.status = 'proposed-disabled';
  inputs.registry.profiles = inputs.registry.profiles.filter((profile) => !omittedSet.has(profile.objectType));
  for (const profile of inputs.registry.profiles) profile.eligibility = 'proposed-disabled';
  inputs.registry.referenceDag.completeness = 'partial-blocking';
  inputs.registry.referenceDag.omittedObjectTypes = omitted;
  inputs.registry.referenceDag.nodes = inputs.registry.referenceDag.nodes.filter((node) => !omittedSet.has(node));
  inputs.registry.referenceDag.edges = inputs.registry.referenceDag.edges.filter((edge) => (
    !omittedSet.has(edge.from) && !omittedSet.has(edge.to)
  ));
  return inputs;
}

function promoteReleaseEvidenceStatusOnly(inputs) {
  inputs.registry.status = 'accepted-disabled';
  for (const profile of inputs.registry.profiles) profile.eligibility = 'accepted-disabled';
  return inputs;
}

test('live v3 release-evidence state is valid for the declared review phase', async () => {
  const { phase } = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.json', 'utf8'));
  const report = await runV3ReleaseEvidenceCheck();
  if (phase === 'g0-groundwork' || phase === 'm1-exploratory') {
    assert.deepEqual(report, {
      nodes: 10,
      schemas: 13,
      profiles: 11,
      resultLanes: 14,
      lockfileEntries: 34,
      preservedArchives: 0,
      rebuildsPlanned: 2,
    });
    return;
  }
  assert.equal(report.phase, phase === 'm1-implementation' ? 'm1-accepted' : 'g0-review');
  assert.equal(report.schemas, 13);
  assert(report.profiles >= 7 && report.profiles <= 11);
  assert(report.nodes >= 6 && report.nodes <= 10);
});

test('release-evidence entry point rejects a legacy phase control before reading evidence', async () => {
  const root = await mkdtemp(join(tmpdir(), 'qv-v3-release-phase-'));
  const registry = join(root, 'docs', 'schema', 'v3', 'registry');
  await mkdir(registry, { recursive: true });
  const phase = JSON.parse(await readFile('docs/schema/v3/registry/review-phase.json', 'utf8'));
  phase.format = 'quantum-vault-v3-review-phase/v1';
  await writeFile(join(registry, 'review-phase.json'), `${JSON.stringify(phase)}\n`);
  await assert.rejects(
    () => runV3ReleaseEvidenceCheck({ rootDir: root }),
    /unsupported v3 review phase format/,
  );
});

test('release-evidence progress validation accepts an honest synthetic partial graph but not complete semantics', async () => {
  const inputs = downgradePartialReleaseEvidence(await loadInputs());
  assert.deepEqual(verifyV3ReleaseEvidenceProgress(inputs), {
    phase: 'g0-review',
    schemas: 13,
    profiles: 7,
    nodes: 6,
  });
  assert.throws(
    () => verifyV3ReleaseEvidenceProgress({ ...inputs, requireComplete: true }),
    /phase-aware G0 readiness and authorization gate|accepted-disabled release-evidence registry|complete role-graph mechanics|fixed invariant contract digest mismatch/,
  );
});

test('status-only release-evidence promotion cannot authorize an accepted-disabled transition', async () => {
  const inputs = promoteReleaseEvidenceStatusOnly(await loadInputs());
  assert.deepEqual(verifyV3ReleaseEvidenceSemanticGraph({ ...inputs, requireComplete: true }), {
    phase: 'candidate-complete-role-graph',
    schemas: 13,
    profiles: 11,
    nodes: 10,
  });
  assert.throws(
    () => verifyV3ReleaseEvidenceProgress({ ...inputs, requireComplete: true }),
    /restricted to proposed-disabled groundwork/,
  );
  assert.throws(
    () => verifyV3ReleaseEvidenceProgress(inputs),
    /restricted to proposed-disabled groundwork/,
  );
  assert.deepEqual(verifyV3ReleaseEvidenceG0AcceptedDisabledCandidate(inputs), {
    phase: 'candidate-complete-role-graph',
    schemas: 13,
    profiles: 11,
    nodes: 10,
  });
});

test('release-evidence progress pins the offline inventory and reproduction plan', async () => {
  const inventoryMutation = await loadInputs();
  inventoryMutation.inventory.claimLimits[0] = 'package archives are preserved';
  assert.throws(
    () => verifyV3ReleaseEvidenceProgress(inventoryMutation),
    /offline inventory differs from the authoritative G0 candidate contract/,
  );

  const planMutation = await loadInputs();
  planMutation.plan.targetTuple.npmCandidate = '11.19.1';
  assert.throws(
    () => verifyV3ReleaseEvidenceProgress(planMutation),
    /reproducibility plan differs from the authoritative G0 candidate contract/,
  );
});

test('every authoritative release-evidence schema is exact-bound in groundwork and progress modes', async () => {
  const mutations = [
    (schemas) => { schemas['common.schema.json'].$defs.typedReference.properties.digestAlgorithm.const = 'QV-DIGEST-SHA3-256-v1'; },
    (schemas) => { schemas['common.schema.json'].$defs.typedReference.properties.digestValue.minLength = 64; },
    (schemas) => { schemas['common.schema.json'].$defs.typedReference.properties.digestValue.maxLength = 256; },
    (schemas) => { schemas['common.schema.json'].$defs.typedReference.properties.digestValue.pattern = '^[0-9a-f]+$'; },
    (schemas) => { schemas['reproduction.schema.json'].properties.builderRuns.maxItems = 65535; },
  ];
  for (let index = 0; index < mutations.length; index += 1) {
    const groundwork = await loadInputs();
    mutations[index](groundwork.schemas);
    assert.throws(
      () => verifyV3ReleaseEvidenceDocuments(groundwork),
      /authoritative JCS SHA3-512 digest mismatch/,
    );

    const progress = await loadInputs();
    mutations[index](progress.schemas);
    assert.throws(
      () => verifyV3ReleaseEvidenceProgress(progress),
      /authoritative JCS SHA3-512 digest mismatch/,
    );
  }
});

test('synthetic generic-reference rewrites cannot satisfy the authoritative public transition gate', async () => {
  const inputs = promoteReleaseEvidenceStatusOnly(await loadInputs());
  inputs.schemas['provenance.schema.json'].properties.environmentProfileRef = {
    $ref: 'common.schema.json#/$defs/typedReference',
  };
  assert.throws(
    () => verifyV3ReleaseEvidenceProgress({ ...inputs, requireComplete: true }),
    /authoritative JCS SHA3-512 digest mismatch/,
  );
});

test('accepted release-evidence transition preserves every fixed registry security invariant', async () => {
  const mutations = [
    (registry) => { delete registry.resultLanes; },
    (registry) => { registry.orderingRules = []; },
    (registry) => { registry.developmentCaps.manifestBytes = Number.MAX_SAFE_INTEGER; },
    (registry) => { registry.claimLimits = []; },
    (registry) => { registry.claimLimits[0] = 'development caps are accepted release maxima'; },
    (registry) => { registry.identityContracts.buildArtifact.artifactProfileId = 'QV-BUILD-ARTIFACT-BYTES-v2'; },
    (registry) => { registry.identityContracts.packageObject.purpose = 'package-object-id/v2'; },
    (registry) => { registry.referenceDag.snapshotExcludedFromPreservationInventory = false; },
    (registry) => { registry.referenceDag.carrierExcludedFromPreservationInventory = false; },
  ];
  for (const mutate of mutations) {
    const inputs = promoteReleaseEvidenceStatusOnly(await loadInputs());
    mutate(inputs.registry);
    assert.throws(
      () => verifyV3ReleaseEvidenceProgress({ ...inputs, requireComplete: true }),
      /release-evidence (?:identity contracts differ|ordering rules differ|registry (?:has an invalid top-level member set|fixed invariant contract digest mismatch))/,
    );
  }
});

test('complete release-evidence validation rejects a two-field shell for an omitted role', async () => {
  const inputs = await loadInputs();
  inputs.schemas['test-evidence.schema.json'] = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    additionalProperties: false,
    properties: {
      objectType: { const: 'test-evidence' },
      testEvidenceProfile: { const: 'QV-TEST-EVIDENCE-CANDIDATE-v1' },
    },
    required: ['objectType', 'testEvidenceProfile'],
    type: 'object',
  };
  assert.throws(() => verifyV3ReleaseEvidenceSemanticGraph(inputs), /substantive required-member contract/);
});

test('release-evidence progress rejects an object node weakened into an annotation-only shell', async () => {
  const inputs = await loadInputs();
  const environmentProfile = inputs.schemas['implementation-manifest.schema.json'].properties.environmentProfile;
  delete environmentProfile.type;
  delete environmentProfile.required;
  delete environmentProfile.additionalProperties;
  assert.throws(
    () => verifyV3ReleaseEvidenceSemanticGraph(inputs),
    /object schema must explicitly declare type object/,
  );
});

test('release-evidence progress rejects weakened success, format, integrity, and path contracts', async () => {
  const mutations = [
    (schemas) => { delete schemas['test-evidence.schema.json'].oneOf; },
    (schemas) => { schemas['offline-input-archive.schema.json'].oneOf[0].properties.restoreVerificationResult.const = 'not-run'; },
    (schemas) => { delete schemas['offline-input-archive.schema.json'].properties.archiveEntries.items.properties.upstreamIntegrity.items.oneOf; },
    (schemas) => { schemas['vulnerability-snapshot.schema.json'].oneOf[0].properties.findings.items.properties.disposition.enum.push('affected'); },
    (schemas) => { delete schemas['vulnerability-snapshot.schema.json'].properties.advisoryDataCutoff.format; },
    (schemas) => { schemas['common.schema.json'].$defs.portablePath.pattern = '^.*$'; },
  ];
  for (const mutate of mutations) {
    const inputs = await loadInputs();
    mutate(inputs.schemas);
    assert.throws(
      () => verifyV3ReleaseEvidenceSemanticGraph(inputs),
      /must condition|must require successful restore|must bind every upstream integrity|retains an applicable|bounded RFC 3339|canonical grammar mismatch/,
    );
  }
});

test('release-evidence validation rejects dangling and hidden local references', async () => {
  const dangling = await loadInputs();
  dangling.schemas['test-evidence.schema.json'].properties.suites.items.properties.failed = {
    $ref: '#/$defs/does-not-exist',
  };
  assert.throws(() => verifyV3ReleaseEvidenceSemanticGraph(dangling), /dangling schema reference/);
});

test('complete release-evidence validation resolves common aliases before deriving DAG edges', async () => {
  const inputs = promoteReleaseEvidenceStatusOnly(await loadInputs());
  assert.equal(verifyV3ReleaseEvidenceSemanticGraph({ ...inputs, requireComplete: true }).phase, 'candidate-complete-role-graph');
  inputs.schemas['common.schema.json'].$defs.hiddenSnapshotReference = {
    allOf: [
      { properties: { objectType: { const: 'release-evidence-snapshot' } } },
      { $ref: '#/$defs/typedReference' },
    ],
  };
  inputs.schemas['provenance.schema.json'].properties.attestationRef = {
    $ref: 'common.schema.json#/$defs/hiddenSnapshotReference',
  };
  assert.throws(
    () => verifyV3ReleaseEvidenceSemanticGraph({ ...inputs, requireComplete: true }),
    /declared release-evidence DAG edges differ from schema-constrained reference roles/,
  );
});

test('local schema uniqueItems validation remains bounded at the accepted evidence ceiling', () => {
  const uri = 'https://quantum-vault.local/test/large-unique-array.schema.json';
  const registry = createSchemaRegistry([{
    uri,
    schema: {
      $id: uri,
      type: 'array',
      maxItems: 65535,
      uniqueItems: true,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id'],
        properties: { id: { type: 'integer', minimum: 0, maximum: 65534 } },
      },
    },
  }]);
  const atCeiling = Array.from({ length: 65535 }, (_, id) => ({ id }));
  registry.validate(uri, atCeiling);
  atCeiling[65534] = { id: 0 };
  assert.throws(() => registry.validate(uri, atCeiling), /duplicate array items at indexes 0 and 65534/);
});

test('portable paths reject lexical and case-fold aliases', async () => {
  const inputs = await loadInputs();
  const uri = 'https://quantum-vault.local/test/portable-path.schema.json';
  const registry = createSchemaRegistry([
    { uri: inputs.schemas['common.schema.json'].$id, schema: inputs.schemas['common.schema.json'] },
    {
      uri,
      schema: {
        $id: uri,
        $ref: `${inputs.schemas['common.schema.json'].$id}#/$defs/portablePath`,
      },
    },
  ]);
  registry.validate(uri, 'pkg/archive-1.0.0.tgz');
  for (const path of ['.', '..', 'a/', 'pkg/./a', 'pkg/../a', 'pkg//a', 'pkg/name.', 'AUX.txt']) {
    assert.throws(() => registry.validate(uri, path), /string does not match pattern/);
  }
  assert.throws(
    () => verifyPortablePathCollection(['pkg/Readme.md', 'pkg/README.md']),
    /case-fold alias paths/,
  );
});

test('local schema date-time format validation is an RFC 3339 assertion', () => {
  const uri = 'https://quantum-vault.local/test/date-time.schema.json';
  const registry = createSchemaRegistry([{ uri, schema: { $id: uri, type: 'string', format: 'date-time' } }]);
  registry.validate(uri, '2024-02-29T23:59:59.123Z');
  registry.validate(uri, '2026-08-23T12:34:56+02:00');
  registry.validate(uri, '2026-06-30T23:59:60Z');
  registry.validate(uri, '2026-07-01T00:59:60+01:00');
  for (const value of ['not-a-date', '2023-02-29T00:00:00Z', '2026-13-01T00:00:00Z', '2026-01-01T24:00:00Z', '2026-01-01T00:00:00+24:00', '2026-01-01T00:00:60Z']) {
    assert.throws(() => registry.validate(uri, value), /does not match RFC 3339 date-time/);
  }
  const unsupportedUri = 'https://quantum-vault.local/test/unsupported-format.schema.json';
  const unsupported = createSchemaRegistry([{
    uri: unsupportedUri,
    schema: { $id: unsupportedUri, type: 'string', format: 'future-unimplemented-format' },
  }]);
  assert.throws(() => unsupported.validate(unsupportedUri, 'anything'), /Unsupported JSON Schema format/);
});

test('release-evidence verification rejects an unknown manifest field', async () => {
  const inputs = await loadInputs();
  const schema = inputs.schemas['implementation-manifest.schema.json'];
  schema.properties.latest = { type: 'boolean' };
  assert.throws(
    () => verifyV3ReleaseEvidenceSemanticGraph(inputs),
    /unexpected top-level member|must require every declared property exactly once/,
  );
});

test('release-evidence verification rejects premature SBOM profile promotion', async () => {
  const inputs = await loadInputs();
  inputs.registry.sbomDocumentProfiles[0].eligibility = 'accepted';
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /release-evidence registry fixed invariant contract digest mismatch/,
  );
});

test('release-evidence verification rejects a content-address reference cycle', async () => {
  const inputs = await loadInputs();
  inputs.registry.referenceDag.edges[0] = {
    from: 'implementation-manifest',
    to: 'release-evidence-snapshot',
    field: 'forbiddenSnapshotRef',
  };
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /release-evidence dependency cycle/,
  );
});

test('release-evidence verification rejects a generic manifest reference', async () => {
  const inputs = promoteReleaseEvidenceStatusOnly(await loadInputs());
  inputs.schemas['common.schema.json'].$defs.implementationManifestReference
    .allOf[1].properties.objectType.const = 'arbitrary-object';
  assert.throws(
    () => verifyV3ReleaseEvidenceSemanticGraph({ ...inputs, requireComplete: true }),
    /declared release-evidence DAG edges differ from schema-constrained reference roles/,
  );
});

test('release-evidence verification rejects a claimed package archive without preserved bytes', async () => {
  const inputs = await loadInputs();
  inputs.inventory.lockfileClosure.preservedArchiveCount = 36;
  inputs.inventory.lockfileClosure.preservationStatus = 'preserved';
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /must not claim uncommitted package archives/,
  );
});

test('release-evidence verification requires two isolated network-denied rebuilds', async () => {
  const inputs = await loadInputs();
  inputs.plan.builderRuns[1].sharedMutableCache = true;
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /must not share a mutable cache/,
  );
});

test('release-evidence terms cannot enter candidate archive wire schemas', async () => {
  const inputs = await loadInputs();
  inputs.wireDocuments.archiveState.properties.cryptoProviders = { type: 'array' };
  assert.throws(
    () => verifyV3ReleaseEvidenceDocuments(inputs),
    /contains release-evidence term cryptoProviders/,
  );
});

test('release-evidence schemas reject contradictory success claims', async () => {
  const inputs = await loadInputs();
  const registry = createSchemaRegistry(Object.values(inputs.schemas).map((schema) => ({
    uri: schema.$id,
    schema,
  })));
  const digestValue = '00'.repeat(64);
  const ref = (objectType, suffix = '') => ({
    digestAlgorithm: 'QV-DIGEST-SHA3-512-v1',
    digestValue: `${digestValue.slice(0, 126)}${suffix.padStart(2, '0')}`,
    objectType,
  });
  const candidateRef = ref('build-artifact', '01');
  const reproduction = {
    builderRuns: [
      {
        environmentRef: ref('build-artifact', '02'),
        mutableCacheShared: false,
        networking: 'denied',
        outputRefs: [candidateRef],
        result: 'succeeded',
        runId: 'builder-a',
      },
      {
        environmentRef: ref('build-artifact', '04'),
        mutableCacheShared: false,
        networking: 'denied',
        outputRefs: [candidateRef],
        result: 'succeeded',
        runId: 'builder-b',
      },
    ],
    candidateSubjectRefs: [candidateRef],
    comparisons: [{
      candidateRef,
      firstBuildRef: candidateRef,
      result: 'identical',
      secondBuildRef: candidateRef,
      subjectPath: 'dist/qv.js',
    }],
    exclusions: [],
    finalResult: 'reproduced',
    generation: 3,
    implementationManifestRef: ref('implementation-manifest', '06'),
    objectType: 'reproduction',
    reproductionProfile: 'QV-REPRODUCTION-TWICE-CANDIDATE-v1',
  };
  const reproductionUri = inputs.schemas['reproduction.schema.json'].$id;
  registry.validate(reproductionUri, reproduction);
  verifyReproducedClaim(reproduction);
  assert.throws(
    () => registry.validate(reproductionUri, {
      ...reproduction,
      builderRuns: [{ ...reproduction.builderRuns[0], result: 'failed' }, reproduction.builderRuns[1]],
    }),
    /expected exactly one matching branch/,
  );
  assert.throws(
    () => registry.validate(reproductionUri, {
      ...reproduction,
      implementationManifestRef: ref('arbitrary-object', '06'),
    }),
    /expected const "implementation-manifest"/,
  );
  assert.throws(
    () => verifyReproducedClaim({
      ...reproduction,
      builderRuns: reproduction.builderRuns.map((run) => ({ ...run, outputRefs: [] })),
      candidateSubjectRefs: [candidateRef, ref('build-artifact', '07')],
      comparisons: [{
        candidateRef: ref('build-artifact', '08'),
        firstBuildRef: ref('build-artifact', '09'),
        result: 'identical',
        secondBuildRef: ref('build-artifact', '10'),
        subjectPath: 'dist/unrelated.js',
      }],
    }),
    /requires outputs|exactly one comparison per candidate/,
  );
  const extraOutputRef = ref('build-artifact', '07');
  assert.throws(
    () => verifyReproducedClaim({
      ...reproduction,
      builderRuns: reproduction.builderRuns.map((run) => ({
        ...run,
        outputRefs: [candidateRef, extraOutputRef],
      })),
    }),
    /outputs include artifacts outside the reproduced candidate closure/,
  );
  assert.throws(
    () => verifyReproducedClaim({
      ...reproduction,
      builderRuns: [
        { ...reproduction.builderRuns[0], outputRefs: [extraOutputRef] },
        { ...reproduction.builderRuns[1], outputRefs: [extraOutputRef] },
      ],
      comparisons: [{
        ...reproduction.comparisons[0],
        firstBuildRef: extraOutputRef,
        secondBuildRef: extraOutputRef,
      }],
    }),
    /does not reproduce the exact candidate identity/,
  );

  const capability = {
    generatedAt: '2026-08-23T00:00:00Z',
    localCapabilityProfile: 'QV-LOCAL-CAPABILITY-REPORT-CANDIDATE-v1',
    objectType: 'local-capability-report',
    operationResults: [{
      operationId: 'aes-256-gcm-encrypt',
      providerId: 'node-webcrypto',
      result: 'supported',
      selfTestResult: 'passed',
    }],
    persistencePolicy: {
      contentAddressed: false,
      exportedByDefault: false,
      persistedByDefault: false,
    },
    runtime: { kind: 'node', name: 'node', version: '26.14.0' },
    status: 'complete',
  };
  const capabilityUri = inputs.schemas['local-capability-report.schema.json'].$id;
  registry.validate(capabilityUri, capability);
  assert.throws(
    () => registry.validate(capabilityUri, {
      ...capability,
      operationResults: [{ ...capability.operationResults[0], selfTestResult: 'failed' }],
    }),
    /expected exactly one matching branch/,
  );

  const testEvidence = {
    corpusIndexRef: ref('build-artifact', '11'),
    generation: 3,
    implementationManifestRef: ref('implementation-manifest', '12'),
    objectType: 'test-evidence',
    providerQualificationRefs: [ref('build-artifact', '15')],
    result: 'succeeded',
    runnerRefs: [ref('build-artifact', '13')],
    suites: [{
      failed: 0,
      passed: 1,
      skipped: 0,
      suiteId: 'core',
      transcriptRef: ref('build-artifact', '14'),
    }],
    testEvidenceProfile: 'QV-TEST-EVIDENCE-CANDIDATE-v1',
  };
  const testEvidenceUri = inputs.schemas['test-evidence.schema.json'].$id;
  registry.validate(testEvidenceUri, testEvidence);
  for (const suites of [
    [{ ...testEvidence.suites[0], failed: 1 }],
    [{ ...testEvidence.suites[0], passed: 0 }],
  ]) {
    assert.throws(
      () => registry.validate(testEvidenceUri, { ...testEvidence, suites }),
      /expected exactly one matching branch/,
    );
  }

  const offlineArchive = {
    archiveEntries: [{
      artifactRef: ref('build-artifact', '15'),
      byteLength: 128,
      inputClass: 'npm-package',
      path: 'inputs/package.tgz',
      upstreamIntegrity: [{ algorithm: 'SHA-512', originProfile: 'test-fixture', value: 'a'.repeat(128) }],
    }],
    closureResult: 'complete',
    generation: 3,
    inputClassCoverage: [{ inputClass: 'npm-package', result: 'complete' }],
    lockfileRef: ref('build-artifact', '16'),
    networkRequiredForRestore: false,
    objectType: 'offline-input-archive',
    offlineInputArchiveProfile: 'QV-OFFLINE-INPUT-ARCHIVE-CANDIDATE-v1',
    restoreVerificationResult: 'succeeded',
  };
  const offlineArchiveUri = inputs.schemas['offline-input-archive.schema.json'].$id;
  registry.validate(offlineArchiveUri, offlineArchive);
  assert.throws(
    () => registry.validate(offlineArchiveUri, { ...offlineArchive, restoreVerificationResult: 'not-run' }),
    /expected exactly one matching branch/,
  );
  assert.throws(
    () => registry.validate(offlineArchiveUri, {
      ...offlineArchive,
      inputClassCoverage: [{ inputClass: 'npm-package', result: 'incomplete' }],
    }),
    /expected exactly one matching branch/,
  );
  assert.throws(
    () => registry.validate(offlineArchiveUri, {
      ...offlineArchive,
      archiveEntries: [{
        ...offlineArchive.archiveEntries[0],
        upstreamIntegrity: [{ algorithm: 'SRI-SHA-512', originProfile: 'test-fixture', value: 'a'.repeat(128) }],
      }],
    }),
    /expected exactly one matching branch/,
  );

  const vulnerabilitySnapshot = {
    advisoryDataCutoff: '2026-08-23T00:00:00Z',
    advisoryDatabaseRefs: [ref('build-artifact', '17')],
    assessmentResult: 'no-known-applicable-vulnerabilities',
    findings: [],
    generation: 3,
    implementationManifestRef: ref('implementation-manifest', '18'),
    objectType: 'vulnerability-snapshot',
    scannerExecutionNetworking: 'denied',
    scannerRefs: [ref('build-artifact', '19')],
    subjectRefs: [ref('build-artifact', '20')],
    vulnerabilitySnapshotProfile: 'QV-VULNERABILITY-SNAPSHOT-CANDIDATE-v1',
  };
  const vulnerabilitySnapshotUri = inputs.schemas['vulnerability-snapshot.schema.json'].$id;
  registry.validate(vulnerabilitySnapshotUri, vulnerabilitySnapshot);
  assert.throws(
    () => registry.validate(vulnerabilitySnapshotUri, { ...vulnerabilitySnapshot, advisoryDataCutoff: 'not-a-date-but-long-enough' }),
    /does not match RFC 3339 date-time/,
  );
  assert.throws(
    () => registry.validate(vulnerabilitySnapshotUri, {
      ...vulnerabilitySnapshot,
      findings: [{
        advisoryId: 'CVE-2099-0001',
        affectedComponent: 'example@1.0.0',
        disposition: 'affected',
        evidenceRef: ref('build-artifact', '21'),
        severity: 'critical',
      }],
    }),
    /expected exactly one matching branch/,
  );
});
