import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  resolveCandidateProviderPlan,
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

test('groundwork registry cannot claim qualification while the hard audit predicate is open', async () => {
  const registries = await loadRegistries();
  const provider = registries.candidatesRegistry.providers.find((entry) => entry.id === 'browser-noble-hashes-kmac-2.3.0');
  provider.qualification = 'qualified';
  assert.throws(
    () => verifyV3ProviderMatrix(registries),
    /must not claim qualification in groundwork|must fail qualification while its audit predicate is open/,
  );
});

test('plan selection cannot risk-accept a failed bundled-browser audit', async () => {
  const { candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-noble-hashes-kmac-2.3.0');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const plan = resolveCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['kmac256-l256'],
    providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(plan.supported, false);
  assert.deepEqual(plan.assignments, []);
  assert.match(plan.issues.join('\n'), /fails the hard audit-scope predicate/);
});

test('provider plan selection returns no partial assignments when one operation is unqualified', async () => {
  const { candidatesRegistry, auditRegistry } = await loadRegistries();
  const plan = resolveCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt', 'kmac256-l256'],
    providers: candidatesRegistry.providers,
    auditRecords: auditRegistry.records,
  });
  assert.equal(plan.supported, false);
  assert.deepEqual(plan.assignments, []);
  assert.match(plan.issues.join('\n'), /not qualified/);
});

test('provider plan selection can resolve one immutable prequalified platform assignment set', async () => {
  const { candidatesRegistry, auditRegistry } = await loadRegistries();
  const providers = structuredClone(candidatesRegistry.providers);
  const provider = providers.find((entry) => entry.id === 'browser-webcrypto');
  provider.qualification = 'qualified';
  provider.releaseDisposition = 'supported-for-release';
  const auditRecords = structuredClone(auditRegistry.records);
  auditRecords.find((entry) => entry.providerId === provider.id).releaseDisposition = 'supported-for-release';
  const plan = resolveCandidateProviderPlan({
    runtimeKind: 'browser',
    operationIds: ['aes-256-gcm-encrypt', 'csprng'],
    providers,
    auditRecords,
  });
  assert.equal(plan.supported, true);
  assert.deepEqual(plan.assignments, [
    { operationId: 'aes-256-gcm-encrypt', providerId: 'browser-webcrypto' },
    { operationId: 'csprng', providerId: 'browser-webcrypto' },
  ]);
  assert.equal(Object.isFrozen(plan.assignments), true);
});
