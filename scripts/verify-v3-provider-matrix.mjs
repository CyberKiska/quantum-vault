import { access, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ID = /^[a-z0-9][a-z0-9.-]*$/;
const DISABLED_OPERATION_STATUSES = new Set(['proposed-disabled', 'reserved-disabled']);
const BASE_EXECUTABLE_PROBES = [
  'boundary-lengths',
  'cancellation-cleanup',
  'error-normalization',
  'failure-no-fallback',
  'offline-production-bundle',
  'resource-concurrency',
];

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

function assertSortedUnique(values, label) {
  assert(Array.isArray(values), `${label} must be an array`);
  assert(values.every((value) => typeof value === 'string'), `${label} must contain strings`);
  assert(new Set(values).size === values.length, `${label} contains duplicates`);
  assert(sameJson(values, [...values].sort(compareText)), `${label} must be sorted`);
}

function assertSortedUniqueRecords(records, label) {
  assert(Array.isArray(records) && records.length > 0, `${label} must be a non-empty array`);
  const ids = records.map((record) => record.id);
  assert(ids.every((id) => ID.test(id)), `${label} contains an invalid ID`);
  assertSortedUnique(ids, `${label} IDs`);
}

function auditPredicatePasses(record) {
  if (!record) return false;
  if (!record?.hardPredicateApplies) return true;
  const exactAudit = record.independentAuditStatus === 'pass-exact-scope';
  const reviewedDelta = record.independentAuditStatus === 'base-revision-covered'
    && record.deltaReviewStatus === 'independent-review-accepted';
  return (exactAudit || reviewedDelta)
    && record.findingDispositionStatus === 'complete'
    && record.releaseDisposition === 'supported-for-release';
}

export function resolveCandidateProviderPlan({
  runtimeKind,
  operationIds,
  providers,
  auditRecords,
}) {
  const issues = [];
  const assignments = [];
  const auditByProvider = new Map(auditRecords.map((record) => [record.providerId, record]));

  if (new Set(operationIds).size !== operationIds.length) {
    return { supported: false, assignments: [], issues: ['provider plan contains duplicate operation IDs'] };
  }

  for (const operationId of operationIds) {
    const candidates = providers.filter((provider) => provider.runtimeKind === runtimeKind
      && provider.role === 'production-primary-candidate'
      && provider.operationIds.includes(operationId));
    if (candidates.length !== 1) {
      issues.push(`${runtimeKind}/${operationId} must resolve to exactly one primary candidate; found ${candidates.length}`);
      continue;
    }
    const provider = candidates[0];
    const audit = auditByProvider.get(provider.id);
    if (provider.qualification !== 'qualified') {
      issues.push(`${provider.id} is not qualified`);
      continue;
    }
    if (provider.releaseDisposition !== 'supported-for-release') {
      issues.push(`${provider.id} is not supported for release`);
      continue;
    }
    if (!auditPredicatePasses(audit)) {
      issues.push(`${provider.id} fails the hard audit-scope predicate`);
      continue;
    }
    assignments.push(Object.freeze({ operationId, providerId: provider.id }));
  }

  if (issues.length > 0) {
    return { supported: false, assignments: [], issues };
  }
  return { supported: true, assignments: Object.freeze(assignments), issues: [] };
}

export function verifyV3ProviderMatrix({ operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry }) {
  assert(operationsRegistry.format === 'quantum-vault-v3-provider-operation-registry/v1', 'provider operation registry format mismatch');
  assert(operationsRegistry.status === 'proposed-disabled', 'provider operation registry must remain disabled');
  assertSortedUniqueRecords(operationsRegistry.operations, 'provider operations');

  assert(probesRegistry.format === 'quantum-vault-v3-provider-probe-registry/v1', 'provider probe registry format mismatch');
  assert(probesRegistry.status === 'planned-no-production-qualification', 'provider probes must remain planned');
  assertSortedUniqueRecords(probesRegistry.probes, 'provider probes');
  const probeIds = new Set(probesRegistry.probes.map((probe) => probe.id));
  const executableProbeIds = new Set(probesRegistry.probes
    .filter((probe) => probe.evidenceKind === 'executable')
    .map((probe) => probe.id));
  assert(probesRegistry.probes.find((probe) => probe.id === 'api-version-hint')?.evidenceKind === 'hint-only', 'API/version evidence must remain hint-only');
  assert(probesRegistry.probes.find((probe) => probe.id === 'audit-scope-hard-predicate')?.evidenceKind === 'release-gate', 'audit scope must remain a release gate');
  const profileIds = Object.keys(probesRegistry.profiles);
  assertSortedUnique(profileIds, 'probe profile IDs');
  for (const profileId of profileIds) {
    const profileProbeIds = probesRegistry.profiles[profileId];
    assertSortedUnique(profileProbeIds, `probe profile ${profileId}`);
    for (const probeId of profileProbeIds) assert(probeIds.has(probeId), `${profileId} references unknown probe ${probeId}`);
    for (const required of BASE_EXECUTABLE_PROBES) {
      assert(profileProbeIds.includes(required), `${profileId} lacks baseline executable probe ${required}`);
    }
    assert(profileProbeIds.some((probeId) => executableProbeIds.has(probeId)), `${profileId} cannot rely only on hints`);
  }
  assert(probesRegistry.bundledBrowserAdditionalProbe === 'audit-scope-hard-predicate', 'bundled browser providers must require the hard audit predicate');

  const operationIds = new Set(operationsRegistry.operations.map((operation) => operation.id));
  for (const operation of operationsRegistry.operations) {
    assert(DISABLED_OPERATION_STATUSES.has(operation.status), `${operation.id} is not disabled`);
    assert(/^\d{3}$/.test(operation.ownerAdr), `${operation.id} has an invalid owner ADR`);
    assert(typeof operation.secretBearing === 'boolean', `${operation.id} lacks secret-bearing classification`);
    assert(typeof operation.randomized === 'boolean', `${operation.id} lacks randomness classification`);
    assert(probesRegistry.profiles[operation.probeProfile], `${operation.id} references unknown probe profile`);
  }
  const kmac64 = operationsRegistry.operations.find((operation) => operation.id === 'kmac256-l64');
  const kmac256 = operationsRegistry.operations.find((operation) => operation.id === 'kmac256-l256');
  assert(kmac64?.outputBytes === 8, 'kmac256-l64 must have an exact 8-byte result');
  assert(kmac256?.outputBytes === 32, 'kmac256-l256 must have an exact 32-byte result');
  assert(sameJson(kmac64.registeredCustomizations, ['QV-v3 payload nonce prefix']), 'kmac256-l64 customization set mismatch');
  assert(kmac256.registeredCustomizations.length === 5, 'kmac256-l256 must have five closed customizations');

  assert(candidatesRegistry.format === 'quantum-vault-v3-provider-candidate-registry/v1', 'provider candidate registry format mismatch');
  assert(candidatesRegistry.status === 'proposed-disabled', 'provider candidates must remain disabled');
  assertSortedUniqueRecords(candidatesRegistry.providers, 'provider candidates');
  const providerIds = new Set(candidatesRegistry.providers.map((provider) => provider.id));
  for (const provider of candidatesRegistry.providers) {
    assertSortedUnique(provider.operationIds, `${provider.id}.operationIds`);
    for (const operationId of provider.operationIds) assert(operationIds.has(operationId), `${provider.id} references unknown operation ${operationId}`);
    assert(provider.qualification !== 'qualified', `${provider.id} must not claim qualification in groundwork`);
    assert(provider.releaseDisposition === 'unsupported-for-release', `${provider.id} must remain unsupported for release`);
    if (provider.exactRuntime) assert(provider.exactRuntime === 'v24.19.0', `${provider.id} uses an unexpected Node qualification runtime`);
    if (provider.importedSubpaths) assertSortedUnique(provider.importedSubpaths, `${provider.id}.importedSubpaths`);
  }
  for (const runtimeKind of ['browser', 'node']) {
    for (const operationId of operationIds) {
      const candidates = candidatesRegistry.providers.filter((provider) => provider.runtimeKind === runtimeKind
        && provider.role === 'production-primary-candidate'
        && provider.operationIds.includes(operationId));
      assert(candidates.length === 1, `${runtimeKind}/${operationId} must have exactly one primary candidate; found ${candidates.length}`);
    }
  }

  assert(auditRegistry.format === 'quantum-vault-v3-provider-audit-scope-registry/v1', 'provider audit registry format mismatch');
  assert(auditRegistry.status === 'proposed-blocker-ledger', 'provider audit records must remain a blocker ledger');
  assertSortedUniqueRecords(auditRegistry.records, 'provider audit records');
  const auditProviderIds = auditRegistry.records.map((record) => record.providerId).sort(compareText);
  assert(sameJson(auditProviderIds, [...providerIds].sort(compareText)), 'every provider candidate must have exactly one audit-scope record');
  const auditById = new Map(auditRegistry.records.map((record) => [record.id, record]));
  for (const provider of candidatesRegistry.providers) {
    const audit = auditById.get(provider.auditScopeId);
    assert(audit?.providerId === provider.id, `${provider.id} auditScopeId mismatch`);
    assertSortedUnique(audit.coveredSubpaths, `${audit.id}.coveredSubpaths`);
    assertSortedUnique(audit.excludedSubpaths, `${audit.id}.excludedSubpaths`);
    if (provider.providerKind === 'bundled-library' && provider.runtimeKind === 'browser') {
      assert(audit.hardPredicateApplies === true, `${provider.id} must be subject to the hard audit predicate`);
      assert(auditPredicatePasses(audit) === false, `${provider.id} must remain blocked by current audit evidence`);
      assert(provider.qualification === 'fail', `${provider.id} must fail qualification while its audit predicate is open`);
      assert(provider.releaseDisposition === 'unsupported-for-release', `${provider.id} must remain unsupported while its audit predicate is open`);
      const allAuditPaths = new Set([...audit.coveredSubpaths, ...audit.excludedSubpaths]);
      for (const subpath of provider.importedSubpaths) assert(allAuditPaths.has(subpath), `${provider.id} imported path ${subpath} is absent from its audit ledger`);
    } else {
      assert(audit.hardPredicateApplies === false, `${provider.id} has an unexpected bundled-browser audit predicate`);
    }
  }

  const blockedBrowserOperations = [...new Set(candidatesRegistry.providers
    .filter((provider) => provider.runtimeKind === 'browser' && provider.providerKind === 'bundled-library')
    .flatMap((provider) => provider.operationIds))].sort(compareText);
  return {
    operations: operationIds.size,
    providers: providerIds.size,
    probes: probeIds.size,
    auditRecords: auditRegistry.records.length,
    blockedBrowserOperations,
  };
}

export async function runV3ProviderMatrixCheck({ registryDir, rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRootDir = rootDir || resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(resolvedRootDir, 'docs/schema/v3/registry');
  const [operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry, lockfile] = await Promise.all([
    readFile(resolve(resolvedRegistryDir, 'provider-operations.json'), 'utf8').then(JSON.parse),
    readFile(resolve(resolvedRegistryDir, 'provider-candidates.json'), 'utf8').then(JSON.parse),
    readFile(resolve(resolvedRegistryDir, 'provider-probes.json'), 'utf8').then(JSON.parse),
    readFile(resolve(resolvedRegistryDir, 'provider-audit-scopes.json'), 'utf8').then(JSON.parse),
    readFile(resolve(resolvedRootDir, 'package-lock.json'), 'utf8').then(JSON.parse),
  ]);
  const report = verifyV3ProviderMatrix({ operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry });

  const expectedPackages = new Map([
    ['@noble/hashes', '2.3.0'],
    ['@noble/post-quantum', '0.7.0'],
  ]);
  for (const [packageName, version] of expectedPackages) {
    const lockEntry = lockfile.packages?.[`node_modules/${packageName}`];
    assert(lockEntry?.version === version, `${packageName} lockfile version differs from the provider ledger`);
  }
  const bundledProviders = candidatesRegistry.providers.filter((provider) => provider.providerKind === 'bundled-library');
  for (const provider of bundledProviders) {
    for (const subpath of provider.importedSubpaths) {
      await access(resolve(resolvedRootDir, 'node_modules', subpath));
    }
  }
  return report;
}

async function main() {
  const report = await runV3ProviderMatrixCheck();
  console.log(`V3 provider matrix: PASS (${report.operations} disabled operations, ${report.providers} unqualified candidates, ${report.probes} probes, ${report.auditRecords} audit records; ${report.blockedBrowserOperations.length} bundled-browser operations blocked)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 provider matrix: FAIL: ${error.message}`);
    process.exit(1);
  });
}
