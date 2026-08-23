import { createHash } from 'node:crypto';
import { access } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';
import { readV3ReviewPhase, validationModeForV3Phase } from './lib/v3-phase.mjs';

const ID = /^[a-z0-9][a-z0-9.-]*$/;
const DISABLED_CANDIDATE_OPERATION_STATUSES = new Set(['accepted-disabled', 'proposed-disabled']);
const BASE_EXECUTABLE_PROBES = [
  'boundary-lengths',
  'cancellation-cleanup',
  'error-normalization',
  'failure-no-fallback',
  'offline-production-bundle',
  'resource-concurrency',
];
const KMAC256_L256_CUSTOMIZATIONS = Object.freeze([
  'QV-v3 payload encryption key',
  'QV-v3 payload IV key',
  'QV-v3 slot KEK',
  'QV-v3 slot-set tag',
  'QV-v3 slot-set tag key',
]);
const AUTHORITATIVE_PROVIDER_REGISTRY_TRANSITION_SHA3_512 = Object.freeze({
  audit: '0e4243312195e24647fde7702eacbdea9a739784113ee8dfd5995e137596d307ddc251ed6b292bf24e7fa1e823cbdba4dddc2e183ac1ccc17ba47cdef8fb548a',
  candidates: '9f12d0d482dc05912c36b34890edbb9976c28f209d64dc7e7c198088832a2068d584c96e08de78e030167c217a13bcf418c4798fc2d938173ae7c023944d752f',
  operations: 'e266d93a8bdd3568b3b0dd9ba76593ce8a52b53729452bdeb0ca7f2f2ba826a10f6f73a725cdce365fcfe31d8ec77e2dd42cb9e2c79360070c2c37ef3bbb8353',
  probes: '73f38fa8b4b64285d9f157f8e14b6ead007c0956cab88b8735da80f4be67030502c8ab592607ddc383ac9ea220c0381fb9a33e5ca037652f331d4fa25a332109',
});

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

function providerRegistryTransitionProjection(registryName, document) {
  const projection = structuredClone(document);
  // Only the registry decision state, and the proposed -> accepted decision
  // state of non-reserved operations, may change at G0. Candidate
  // qualifications, audit outcomes, probe semantics, and every other field are
  // deliberately preserved in the authoritative projection.
  projection.status = 'phase-transition-status';
  if (registryName === 'operations') {
    for (const operation of projection.operations) {
      if (operation.status === 'proposed-disabled' || operation.status === 'accepted-disabled') {
        operation.status = 'candidate-disabled';
      }
    }
  }
  return projection;
}

function assertAuthoritativeProviderRegistryTransitionContracts(registries) {
  for (const [registryName, expectedDigest] of Object.entries(AUTHORITATIVE_PROVIDER_REGISTRY_TRANSITION_SHA3_512)) {
    const actualDigest = createHash('sha3-512')
      .update(canonicalizeJsonToBytes(providerRegistryTransitionProjection(registryName, registries[registryName])))
      .digest('hex');
    assert(actualDigest === expectedDigest, `${registryName} transition-invariant provider registry contract digest mismatch`);
  }
}

function auditPredicatePasses(record) {
  if (!record) return false;
  if (record.findingDispositionStatus !== 'complete'
    || record.releaseDisposition !== 'supported-for-release') {
    return false;
  }
  if (!record.hardPredicateApplies) return true;
  const exactAudit = record.independentAuditStatus === 'pass-exact-scope';
  const reviewedDelta = record.independentAuditStatus === 'base-revision-covered'
    && record.deltaReviewStatus === 'independent-review-accepted';
  return exactAudit || reviewedDelta;
}

function nonviableCandidateEvaluation(issues) {
  return Object.freeze({
    candidateViable: false,
    candidateAssignments: Object.freeze([]),
    issues: Object.freeze([...issues]),
  });
}

// This evaluates disabled groundwork candidates only. It is deliberately not a
// production provider-plan resolver and grants no operation or release use.
export function evaluateDisabledCandidateProviderPlan({
  runtimeKind,
  operationIds,
  operations,
  providers,
  auditRecords,
}) {
  const issues = [];
  const assignments = [];
  const operationById = new Map();
  for (const operation of operations || []) {
    if (operationById.has(operation.id)) {
      issues.push(`${operation.id} has more than one operation-registry record`);
      continue;
    }
    operationById.set(operation.id, operation);
  }
  const auditByProvider = new Map();
  for (const record of auditRecords) {
    if (auditByProvider.has(record.providerId)) {
      issues.push(`${record.providerId} has more than one audit/disposition record`);
      continue;
    }
    auditByProvider.set(record.providerId, record);
  }

  if (operationIds.length === 0) {
    issues.push('disabled-candidate evaluation must contain at least one operation ID');
  }
  if (new Set(operationIds).size !== operationIds.length) {
    issues.push('disabled-candidate evaluation contains duplicate operation IDs');
  }

  for (const operationId of operationIds) {
    const operation = operationById.get(operationId);
    if (!operation) {
      issues.push(`${operationId} is not registered as a provider operation`);
      continue;
    }
    if (!DISABLED_CANDIDATE_OPERATION_STATUSES.has(operation.status)) {
      issues.push(`${operationId} is not an eligible proposed/accepted-disabled candidate operation`);
      continue;
    }
    const candidates = providers.filter((provider) => provider.runtimeKind === runtimeKind
      && provider.role === 'production-primary-candidate'
      && provider.operationIds.includes(operationId));
    if (candidates.length !== 1) {
      issues.push(`${runtimeKind}/${operationId} must resolve to exactly one primary candidate; found ${candidates.length}`);
      continue;
    }
    const provider = candidates[0];
    const audit = auditByProvider.get(provider.id);
    const hardPredicateRequired = provider.runtimeKind === 'browser'
      && provider.providerKind === 'bundled-library';
    if (audit?.hardPredicateApplies !== hardPredicateRequired) {
      issues.push(`${provider.id} audit hard-predicate applicability conflicts with provider kind/runtime`);
      continue;
    }
    if (provider.qualification !== 'qualified') {
      issues.push(`${provider.id} is not qualified`);
      continue;
    }
    if (provider.releaseDisposition !== 'supported-for-release') {
      issues.push(`${provider.id} is not supported for release`);
      continue;
    }
    if (!auditPredicatePasses(audit)) {
      issues.push(`${provider.id} fails its audit/release-disposition predicate`);
      continue;
    }
    assignments.push(Object.freeze({ operationId, providerId: provider.id }));
  }

  if (issues.length > 0) {
    return nonviableCandidateEvaluation(issues);
  }
  return Object.freeze({
    candidateViable: true,
    candidateAssignments: Object.freeze(assignments),
    issues: Object.freeze([]),
  });
}

export function verifyV3ProviderMatrix(
  { operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry },
  { validationMode = 'groundwork' } = {},
) {
  assert(operationsRegistry.format === 'quantum-vault-v3-provider-operation-registry/v1', 'provider operation registry format mismatch');
  const statusProfiles = {
    groundwork: {
      audit: ['proposed-blocker-ledger'],
      candidates: ['proposed-disabled'],
      operations: ['proposed-disabled'],
      probes: ['planned-no-production-qualification'],
    },
    progress: {
      audit: ['accepted-blocker-ledger', 'proposed-blocker-ledger'],
      candidates: ['accepted-candidate-set-no-qualified-providers', 'proposed-disabled'],
      operations: ['accepted-disabled', 'proposed-disabled'],
      probes: ['accepted-qualification-plan-no-production-qualification', 'planned-no-production-qualification'],
    },
    'accepted-disabled': {
      audit: ['accepted-blocker-ledger'],
      candidates: ['accepted-candidate-set-no-qualified-providers'],
      operations: ['accepted-disabled'],
      probes: ['accepted-qualification-plan-no-production-qualification'],
    },
  };
  const allowedStatuses = statusProfiles[validationMode];
  assert(allowedStatuses, `unknown provider validation mode ${validationMode}`);
  assert(allowedStatuses.operations.includes(operationsRegistry.status), `provider operation registry status is invalid for ${validationMode}`);
  assertSortedUniqueRecords(operationsRegistry.operations, 'provider operations');

  assert(probesRegistry.format === 'quantum-vault-v3-provider-probe-registry/v1', 'provider probe registry format mismatch');
  assert(allowedStatuses.probes.includes(probesRegistry.status), `provider probe registry status is invalid for ${validationMode}`);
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
    const allowedOperationStatuses = validationMode === 'groundwork'
      ? ['proposed-disabled', 'reserved-disabled']
      : validationMode === 'progress'
        ? ['accepted-disabled', 'proposed-disabled', 'reserved-disabled']
        : ['accepted-disabled', 'reserved-disabled'];
    assert(allowedOperationStatuses.includes(operation.status), `${operation.id} is not disabled with a phase-consistent decision status`);
    assert(/^\d{3}$/.test(operation.ownerAdr), `${operation.id} has an invalid owner ADR`);
    assert(typeof operation.secretBearing === 'boolean', `${operation.id} lacks secret-bearing classification`);
    assert(typeof operation.deterministicForCompleteInputs === 'boolean', `${operation.id} lacks complete-input determinism classification`);
    assert(['none', 'provider-required-production-randomness'].includes(operation.randomnessOwnership), `${operation.id} has an invalid randomness ownership`);
    assert(
      operation.deterministicForCompleteInputs === (operation.randomnessOwnership === 'none'),
      `${operation.id} determinism and randomness ownership conflict`,
    );
    assert(probesRegistry.profiles[operation.probeProfile], `${operation.id} references unknown probe profile`);
  }
  const kmac64 = operationsRegistry.operations.find((operation) => operation.id === 'kmac256-l64');
  const kmac256 = operationsRegistry.operations.find((operation) => operation.id === 'kmac256-l256');
  for (const [operation, outputBits, outputBytes] of [[kmac64, 64, 8], [kmac256, 256, 32]]) {
    assert(operation?.keyBytes === 32, `${operation?.id || 'KMAC operation'} must use an exact 32-byte key`);
    assert(operation?.outputBits === outputBits, `${operation?.id || 'KMAC operation'} SP 800-185 L mismatch`);
    assert(operation?.outputBytes === outputBytes, `${operation?.id || 'KMAC operation'} output length mismatch`);
    assert(operation?.customizationEncoding === 'exact-ascii-octets', `${operation?.id || 'KMAC operation'} customization encoding mismatch`);
    assert(operation?.inputLimitProfile === 'ADR-008-accepted-kmac-control-input', `${operation?.id || 'KMAC operation'} input-limit profile mismatch`);
    assert(operation?.xof === false, `${operation?.id || 'KMAC operation'} must prohibit XOF mode`);
  }
  assert(kmac64?.outputBytes === 8, 'kmac256-l64 must have an exact 8-byte result');
  assert(kmac256?.outputBytes === 32, 'kmac256-l256 must have an exact 32-byte result');
  assert(sameJson(kmac64.registeredCustomizations, ['QV-v3 payload nonce prefix']), 'kmac256-l64 customization set mismatch');
  assert(sameJson(kmac256.registeredCustomizations, KMAC256_L256_CUSTOMIZATIONS), 'kmac256-l256 customization set mismatch');
  const aesKwWrap = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-kw-wrap-32');
  const aesKwUnwrap = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-kw-unwrap-32');
  assert(aesKwWrap?.inputBytes === 32 && aesKwWrap?.outputBytes === 40, 'aes-256-kw-wrap-32 must bind exact 32-to-40-byte geometry');
  assert(aesKwUnwrap?.inputBytes === 40 && aesKwUnwrap?.outputBytes === 32, 'aes-256-kw-unwrap-32 must bind exact 40-to-32-byte geometry');
  const aesGcmEncrypt = operationsRegistry.operations.find((operation) => operation.id === 'aes-256-gcm-encrypt');
  assert(aesGcmEncrypt?.deterministicForCompleteInputs === true, 'AES-GCM encryption must be deterministic for complete key/nonce/AAD/plaintext inputs');
  assert(aesGcmEncrypt?.randomnessOwnership === 'none', 'AES-GCM provider operation must not own nonce generation');
  const randomBytes = operationsRegistry.operations.find((operation) => operation.id === 'random-bytes');
  assert(randomBytes?.requestUnit === 'octets', 'random-bytes request unit must be octets');
  assert(randomBytes?.minimumRequestBytes === 1, 'random-bytes must reject an empty request');
  assert(randomBytes?.maximumRequestBytes === 65536, 'random-bytes must retain the W3C 65,536-byte per-call ceiling');
  assert(randomBytes?.providerInvocation === 'single-logical-call-no-qv-chunking', 'random-bytes must not hide QV-side chunking behind one request');
  assert(randomBytes?.oversizePolicy === 'reject-before-provider-call', 'random-bytes must reject an oversized request before provider invocation');
  assert(randomBytes?.outputPolicy === 'fresh-octet-string-exact-request-length-or-no-output', 'random-bytes must return an exact fresh result or no output');
  assert(randomBytes?.errorBufferPolicy === 'discard-and-best-effort-wipe-before-error', 'random-bytes must not release a partial error buffer');
  assert(randomBytes?.requestAuthority === 'trusted-suite-call-site-only-no-artifact-controlled-length', 'random-bytes length must not be controlled by artifact input');
  assert(randomBytes?.deterministicHookPolicy === 'absent-from-production-build-and-public-api', 'random-bytes must exclude deterministic hooks from production');
  assert(randomBytes?.fallbackPolicy === 'prohibited', 'random-bytes must fail closed without a fallback');
  assert(randomBytes?.productionOutputFilter === 'no-application-statistical-or-value-health-test', 'random-bytes must not claim an application output test validates the platform RBG');
  assert(randomBytes?.standardsContract === 'W3C-WebCrypto-REC-20170126-section-10.2.1-adapted-octet-return', 'random-bytes must bind the dated W3C Recommendation contract');

  assert(candidatesRegistry.format === 'quantum-vault-v3-provider-candidate-registry/v1', 'provider candidate registry format mismatch');
  assert(allowedStatuses.candidates.includes(candidatesRegistry.status), `provider candidate registry status is invalid for ${validationMode}`);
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
  assert(allowedStatuses.audit.includes(auditRegistry.status), `provider audit registry status is invalid for ${validationMode}`);
  assertAuthoritativeProviderRegistryTransitionContracts({
    audit: auditRegistry,
    candidates: candidatesRegistry,
    operations: operationsRegistry,
    probes: probesRegistry,
  });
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

export async function runV3ProviderMatrixCheck({ registryDir, rootDir, phase } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRootDir = rootDir || resolve(scriptDir, '..');
  const resolvedRegistryDir = registryDir || resolve(resolvedRootDir, 'docs/schema/v3/registry');
  const resolvedPhase = await readV3ReviewPhase({ rootDir: resolvedRootDir, phase });
  const validationMode = validationModeForV3Phase(resolvedPhase);
  const [operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry, lockfile] = await Promise.all([
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-operations.json')),
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-candidates.json')),
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-probes.json')),
    readJsonStrict(resolve(resolvedRegistryDir, 'provider-audit-scopes.json')),
    readJsonStrict(resolve(resolvedRootDir, 'package-lock.json')),
  ]);
  const report = verifyV3ProviderMatrix(
    { operationsRegistry, candidatesRegistry, probesRegistry, auditRegistry },
    { validationMode },
  );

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
  console.log(`V3 provider matrix: VALID BLOCKED SNAPSHOT (${report.operations} disabled operations, ${report.providers} unqualified candidates, ${report.probes} probes, ${report.auditRecords} audit records; ${report.blockedBrowserOperations.length} bundled-browser operations blocked)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 provider matrix: FAIL: ${error.message}`);
    process.exit(1);
  });
}
