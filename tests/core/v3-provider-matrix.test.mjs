import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  evaluateDisabledCandidateProviderPlan,
  runV3ProviderMatrixCheck,
  verifyV3ProviderMatrix,
} from '../../scripts/verify-v3-provider-matrix.mjs';

async function loadRegistries() {
  const directory = 'docs/schema/v3/registry';
  const [operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry] = await Promise.all([
    readFile(`${directory}/provider-operations.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/provider-candidates.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/provider-probes.json`, 'utf8').then(JSON.parse),
    readFile(`${directory}/provider-audit-scopes.json`, 'utf8').then(JSON.parse),
  ]);
  return { operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry };
}

function promoteAcceptedDisabled(registries) {
  registries.operationsRegistry.status = 'accepted-disabled';
  for (const operation of registries.operationsRegistry.operations) {
    if (operation.status === 'proposed-disabled') operation.status = 'accepted-disabled';
  }
  registries.candidatesRegistry.status = 'accepted-candidate-set-no-qualified-providers';
  registries.probesRegistry.status = 'accepted-qualification-plan-no-production-qualification';
  registries.auditRegistry.status = 'accepted-blocker-ledger';
  return registries;
}

test('v3 provider matrix is closed and leaves every production operation disabled', async () => {
  const report = await runV3ProviderMatrixCheck();
  assert.equal(report.operations, 16);
  assert.equal(report.providers, 8);
  assert.equal(report.probes, 19);
  assert.equal(report.auditRecords, 8);
  assert.deepEqual(report.blockedBrowserOperations, [
    'kmac256-l256',
    'kmac256-l64',
    'ml-dsa-sign',
    'ml-dsa-verify',
    'ml-kem-1024-decapsulate',
    'ml-kem-1024-encapsulate',
    'ml-kem-1024-keygen',
    'sha3-512-one-shot',
    'sha3-512-stream',
    'slh-dsa-sign',
    'slh-dsa-verify',
  ]);
});

test('accepted-disabled provider mode composes the candidate, probe, and audit ledgers without qualification', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  const report = verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' });
  assert.equal(report.providers, 8);
  assert.equal(registries.candidatesRegistry.providers.every((entry) => entry.releaseDisposition === 'unsupported-for-release'), true);
});

test('progress provider mode permits only partial phase-state promotion over exact registry semantics', async () => {
  const registries = await loadRegistries();
  registries.operationsRegistry.status = 'accepted-disabled';
  registries.operationsRegistry.operations.find((entry) => entry.status === 'proposed-disabled').status = 'accepted-disabled';
  registries.probesRegistry.status = 'accepted-qualification-plan-no-production-qualification';
  const report = verifyV3ProviderMatrix(registries, { validationMode: 'progress' });
  assert.equal(report.providers, 8);
});

test('accepted-disabled provider mode cannot retain a proposed operation behind the normalized pin', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  registries.operationsRegistry.operations.find(
    (entry) => entry.id === 'aes-256-gcm-decrypt',
  ).status = 'proposed-disabled';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
    /is not disabled with a phase-consistent decision status/,
  );
});

test('accepted-disabled provider mode rejects replacement of a closed KMAC domain string', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  const operation = registries.operationsRegistry.operations.find((entry) => entry.id === 'kmac256-l256');
  operation.registeredCustomizations[0] = 'QV-v3 payload encryption keys';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
    /kmac256-l256 customization set mismatch/,
  );
});

test('accepted-disabled provider mode rejects reversed or widened AES-KW geometry', async () => {
  for (const mutate of [
    (operation) => { operation.inputBytes = 40; operation.outputBytes = 32; },
    (operation) => { operation.outputBytes = 48; },
  ]) {
    const registries = promoteAcceptedDisabled(await loadRegistries());
    const operation = registries.operationsRegistry.operations.find((entry) => entry.id === 'aes-256-kw-wrap-32');
    mutate(operation);
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
      /aes-256-kw-wrap-32 must bind exact 32-to-40-byte geometry/,
    );
  }
});

test('accepted-disabled provider mode rejects weakened random-byte boundaries or authority', async () => {
  const mutations = [
    [(operation) => { operation.requestUnit = 'bits'; }, /request unit must be octets/],
    [(operation) => { operation.minimumRequestBytes = 0; }, /must reject an empty request/],
    [(operation) => { operation.maximumRequestBytes = 65537; }, /65,536-byte per-call ceiling/],
    [(operation) => { operation.providerInvocation = 'chunk-until-complete'; }, /must not hide QV-side chunking/],
    [(operation) => { operation.oversizePolicy = 'truncate'; }, /reject an oversized request before provider invocation/],
    [(operation) => { operation.outputPolicy = 'partial-output-permitted'; }, /exact fresh result or no output/],
    [(operation) => { operation.errorBufferPolicy = 'return-partial'; }, /must not release a partial error buffer/],
    [(operation) => { operation.requestAuthority = 'artifact-field'; }, /length must not be controlled by artifact input/],
    [(operation) => { operation.deterministicHookPolicy = 'runtime-option'; }, /exclude deterministic hooks from production/],
    [(operation) => { operation.fallbackPolicy = 'library-prng'; }, /fail closed without a fallback/],
    [(operation) => { operation.productionOutputFilter = 'consecutive-output-health-test'; }, /must not claim an application output test validates the platform RBG/],
    [(operation) => { operation.standardsContract = 'latest-webcrypto'; }, /bind the dated W3C Recommendation contract/],
  ];
  for (const [mutate, expected] of mutations) {
    const registries = promoteAcceptedDisabled(await loadRegistries());
    mutate(registries.operationsRegistry.operations.find((entry) => entry.id === 'random-bytes'));
    assert.throws(
      () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
      expected,
    );
  }
});

test('accepted-disabled provider mode rejects a changed audit outcome that remains superficially blocked', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  registries.auditRegistry.records[0].independentAuditStatus = 'fail-no-independent-audit';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
    /audit transition-invariant provider registry contract digest mismatch/,
  );
});

test('accepted-disabled registry cannot claim qualification while the hard audit predicate is open', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  const provider = registries.candidatesRegistry.providers.find((entry) => entry.id === 'browser-noble-hashes-kmac-2.3.0');
  provider.qualification = 'qualified';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
    /must not claim qualification in groundwork|must fail qualification while its audit predicate is open/,
  );
});

test('accepted-disabled provider status cannot be relabeled as operational acceptance', async () => {
  const registries = promoteAcceptedDisabled(await loadRegistries());
  registries.operationsRegistry.operations.find(
    (entry) => entry.id === 'sha3-512-one-shot',
  ).status = 'accepted';
  assert.throws(
    () => verifyV3ProviderMatrix(registries, { validationMode: 'accepted-disabled' }),
    /is not disabled with a phase-consistent decision status/,
  );
});

test('disabled-candidate evaluation cannot risk-accept a failed bundled-browser audit', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-noble-hashes-kmac-2.3.0');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['kmac256-l256'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /fails its audit\/release-disposition predicate/);
});

test('disabled-candidate evaluation rejects the forged bundled-browser reserved-operation bypass', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-noble-pq-0.7.0');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  const audit = auditRecords.find((entry) => entry.providerId === provider.id);
  audit.hardPredicateApplies = false;
  audit.findingDispositionStatus = 'complete';
  audit.releaseDisposition = 'supported-for-release';

  const reserved = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['ml-dsa-sign'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(reserved.candidateViable, false);
  assert.deepEqual(reserved.candidateAssignments, []);
  assert.match(reserved.issues.join('\n'), /not an eligible proposed\/accepted-disabled candidate operation/);

  const forgedAuditApplicability = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['ml-kem-1024-keygen'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(forgedAuditApplicability.candidateViable, false);
  assert.deepEqual(forgedAuditApplicability.candidateAssignments, []);
  assert.match(forgedAuditApplicability.issues.join('\n'), /hard-predicate applicability conflicts with provider kind\/runtime/);
});

test('disabled-candidate evaluation cannot ignore an unsupported platform-provider disposition', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /fails its audit\/release-disposition predicate/);
});

test('disabled-candidate evaluation rejects an empty operation set and duplicate audit records', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const empty = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: [],
    operations: operationsRegistry.operations,
    providers: candidatesRegistry.providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(empty.candidateViable, false);
  assert.match(empty.issues.join('\n'), /at least one operation/);

  const duplicateAudit = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt'],
    operations: operationsRegistry.operations,
    providers: candidatesRegistry.providers,
    auditRecords: [...auditRegistry.records, structuredClone(auditRegistry.records[3])],
  });
  assert.equal(duplicateAudit.candidateViable, false);
  assert.match(duplicateAudit.issues.join('\n'), /more than one audit\/disposition record/);
});

test('disabled-candidate evaluation returns no partial assignments when one operation is unqualified', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt', 'kmac256-l256'],
    operations: operationsRegistry.operations,
    providers: candidatesRegistry.providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /not qualified/);
});

test('disabled-candidate evaluation can identify one immutable prequalified platform candidate set', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  const audit = auditRecords.find((entry) => entry.providerId === provider.id);
  audit.findingDispositionStatus = 'complete';
  audit.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt', 'random-bytes'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(evaluation.candidateViable, true);
  assert.deepEqual(evaluation.candidateAssignments, [
    { operationId: 'aes-256-gcm-encrypt', providerId: 'browser-webcrypto' },
    { operationId: 'random-bytes', providerId: 'browser-webcrypto' },
  ]);
  assert.equal(Object.isFrozen(evaluation.candidateAssignments), true);
  assert.equal(Object.isFrozen(evaluation), true);
  assert.equal(Object.isFrozen(evaluation.issues), true);
});

test('disabled-candidate evaluation rejects an operation absent from the closed operation registry', async () => {
  const { operationsRegistry, candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.operationIds.push('invented-operation');
  provider.operationIds.sort();
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  const audit = auditRecords.find((entry) => entry.providerId === provider.id);
  audit.findingDispositionStatus = 'complete';
  audit.releaseDisposition = 'supported-for-release';
  const evaluation = evaluateDisabledCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['invented-operation'],
    operations: operationsRegistry.operations,
    providers,
    auditRecords,
  });
  assert.equal(evaluation.candidateViable, false);
  assert.deepEqual(evaluation.candidateAssignments, []);
  assert.match(evaluation.issues.join('\n'), /not registered as a provider operation/);
});
