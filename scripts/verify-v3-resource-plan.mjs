import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';
import { readJsonStrict } from './lib/strict-json.mjs';

const REQUIRED_RUNTIME_KINDS = ['browser', 'node'];
const REQUIRED_MEASUREMENTS = [
  'allocation-decision-before-allocation',
  'cancellation-latency',
  'cleanup-live-bytes',
  'input-output-bytes',
  'memory-observation-availability',
  'padding-bytes-and-overhead',
  'peak-tracked-live-bytes',
  'raw-duration-repetitions',
  'runtime-identity',
];
const MAX_BENCHMARK_BYTES = 64 * 1024 * 1024;
const AUTHORITATIVE_RESOURCE_PLAN_SHA3_512 = 'ac2a5b528db5d4a9a2e0e03fa7b8d73023989fbba94ad440aacc25df8570cb53a9b451ba7773530bb127e35efd1b341aa60901d5e31513ed0309d880f6406ce4';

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

function assertSafeInteger(value, label, { minimum = 0 } = {}) {
  assert(Number.isSafeInteger(value) && value >= minimum, `${label} must be a safe integer >= ${minimum}`);
}

function assertExactKeys(value, expectedKeys, label) {
  assert(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  const actual = Object.keys(value).sort(compareText);
  const expected = [...expectedKeys].sort(compareText);
  assert(sameJson(actual, expected), `${label} keys must be exactly ${expected.join(', ')}`);
}

function verifyUniqueSortedIds(entries, label) {
  assert(Array.isArray(entries) && entries.length > 0, `${label} must be a non-empty array`);
  const ids = entries.map((entry) => entry.id);
  assert(ids.every((id) => typeof id === 'string' && /^[a-z0-9-]+$/.test(id)), `${label} contains an invalid ID`);
  assert(new Set(ids).size === ids.length, `${label} contains duplicate IDs`);
  assert(sameJson(ids, [...ids].sort(compareText)), `${label} must be sorted by ID`);
}

export function verifyV3ResourceMeasurementPlan(plan) {
  assertExactKeys(plan, [
    'allocationFixtures',
    'cancellationFixtures',
    'claimLimits',
    'format',
    'measuredRuns',
    'paddingExperiments',
    'payloadFixtures',
    'requiredMeasurements',
    'requiredRuntimeKinds',
    'seed',
    'status',
    'warmupRuns',
  ], 'resource plan');
  assert(plan.format === 'quantum-vault-v3-resource-measurement-plan/v1', 'resource plan format mismatch');
  assert(plan.status === 'prototype-measurement-only', 'resource plan must remain prototype-only');
  assertSafeInteger(plan.seed, 'seed');
  assertSafeInteger(plan.warmupRuns, 'warmupRuns', { minimum: 1 });
  assertSafeInteger(plan.measuredRuns, 'measuredRuns', { minimum: 3 });
  assert(plan.measuredRuns <= 20, 'measuredRuns exceeds the bounded fixture limit');

  verifyUniqueSortedIds(plan.payloadFixtures, 'payloadFixtures');
  for (const fixture of plan.payloadFixtures) {
    assertExactKeys(fixture, ['bytes', 'chunkBytes', 'id'], fixture.id);
    assertSafeInteger(fixture.bytes, `${fixture.id}.bytes`);
    assert(fixture.bytes <= MAX_BENCHMARK_BYTES, `${fixture.id}.bytes exceeds the benchmark harness cap`);
    assertSafeInteger(fixture.chunkBytes, `${fixture.id}.chunkBytes`, { minimum: 1 });
    assert(fixture.chunkBytes <= 1048576, `${fixture.id}.chunkBytes exceeds the benchmark harness cap`);
  }
  assert(plan.payloadFixtures.some((fixture) => fixture.bytes === 0), 'payload fixtures must include zero bytes');
  assert(plan.payloadFixtures.some((fixture) => fixture.bytes >= 1048576), 'payload fixtures must include a large measurement point');

  verifyUniqueSortedIds(plan.allocationFixtures, 'allocationFixtures');
  for (const fixture of plan.allocationFixtures) {
    assertExactKeys(fixture, ['declaredBytes', 'expectedDecision', 'id', 'operationalCapBytes'], fixture.id);
    assert(/^\d+$/.test(String(fixture.declaredBytes)), `${fixture.id}.declaredBytes must be an unsigned decimal integer`);
    assertSafeInteger(fixture.operationalCapBytes, `${fixture.id}.operationalCapBytes`, { minimum: 1 });
    assert(fixture.operationalCapBytes <= MAX_BENCHMARK_BYTES, `${fixture.id}.operationalCapBytes exceeds the benchmark harness cap`);
    assert(['within-cap', 'reject-before-allocation'].includes(fixture.expectedDecision), `${fixture.id} has an invalid expectedDecision`);
    const expected = BigInt(fixture.declaredBytes) <= BigInt(fixture.operationalCapBytes)
      ? 'within-cap'
      : 'reject-before-allocation';
    assert(expected === fixture.expectedDecision, `${fixture.id} expectedDecision does not match checked arithmetic`);
  }
  assert(plan.allocationFixtures.some((fixture) => fixture.expectedDecision === 'reject-before-allocation'), 'allocation fixtures must include pre-allocation rejection');

  verifyUniqueSortedIds(plan.paddingExperiments, 'paddingExperiments');
  for (const experiment of plan.paddingExperiments) {
    assertExactKeys(experiment, ['buckets', 'id', 'inputBytes', 'wireEligible'], experiment.id);
    assert(experiment.wireEligible === false, `${experiment.id} must remain ineligible for wire use`);
    assert(Array.isArray(experiment.buckets) && experiment.buckets.length > 0, `${experiment.id}.buckets must be non-empty`);
    assert(experiment.buckets.every((value) => Number.isSafeInteger(value) && value > 0), `${experiment.id}.buckets contains an invalid value`);
    assert(experiment.buckets.every((value) => value <= MAX_BENCHMARK_BYTES), `${experiment.id}.buckets exceeds the benchmark harness cap`);
    assert(sameJson(experiment.buckets, [...experiment.buckets].sort((left, right) => left - right)), `${experiment.id}.buckets must be sorted`);
    assert(new Set(experiment.buckets).size === experiment.buckets.length, `${experiment.id}.buckets contains duplicates`);
    assert(Array.isArray(experiment.inputBytes) && experiment.inputBytes.length > 0, `${experiment.id}.inputBytes must be non-empty`);
    assert(experiment.inputBytes.every((value) => Number.isSafeInteger(value) && value >= 0), `${experiment.id}.inputBytes contains an invalid value`);
    assert(experiment.inputBytes.every((value) => value <= MAX_BENCHMARK_BYTES), `${experiment.id}.inputBytes exceeds the benchmark harness cap`);
  }

  verifyUniqueSortedIds(plan.cancellationFixtures, 'cancellationFixtures');
  for (const fixture of plan.cancellationFixtures) {
    assertExactKeys(fixture, ['bytes', 'chunkBytes', 'id', 'requestAfterChunks', 'yieldEveryChunks'], fixture.id);
    assertSafeInteger(fixture.bytes, `${fixture.id}.bytes`, { minimum: 1 });
    assert(fixture.bytes <= MAX_BENCHMARK_BYTES, `${fixture.id}.bytes exceeds the benchmark harness cap`);
    assertSafeInteger(fixture.chunkBytes, `${fixture.id}.chunkBytes`, { minimum: 1 });
    assert(fixture.chunkBytes <= 1048576, `${fixture.id}.chunkBytes exceeds the benchmark harness cap`);
    assertSafeInteger(fixture.requestAfterChunks, `${fixture.id}.requestAfterChunks`, { minimum: 1 });
    assertSafeInteger(fixture.yieldEveryChunks, `${fixture.id}.yieldEveryChunks`, { minimum: 1 });
    assert(BigInt(fixture.requestAfterChunks) * BigInt(fixture.chunkBytes) < BigInt(fixture.bytes), `${fixture.id} must request cancellation before completion`);
  }

  assert(sameJson(plan.requiredRuntimeKinds, REQUIRED_RUNTIME_KINDS), 'requiredRuntimeKinds must name browser and node');
  assert(sameJson(plan.requiredMeasurements, REQUIRED_MEASUREMENTS), 'requiredMeasurements does not match the closed measurement set');
  assert(Array.isArray(plan.claimLimits) && plan.claimLimits.length >= 6, 'claimLimits must preserve all measurement caveats');
  assert(plan.claimLimits.every((entry) => typeof entry === 'string' && entry.length > 0), 'claimLimits contains an invalid entry');

  const digest = createHash('sha3-512').update(canonicalizeJsonToBytes(plan)).digest('hex');
  assert(digest === AUTHORITATIVE_RESOURCE_PLAN_SHA3_512, 'resource plan differs from the authoritative G0 candidate contract');

  return {
    payloadFixtures: plan.payloadFixtures.length,
    allocationFixtures: plan.allocationFixtures.length,
    paddingExperiments: plan.paddingExperiments.length,
    cancellationFixtures: plan.cancellationFixtures.length,
  };
}

export async function runV3ResourcePlanCheck({ planPath } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const rootDir = resolve(scriptDir, '..');
  const resolvedPlanPath = planPath || resolve(rootDir, 'docs/schema/v3/resource-measurements/plan.json');
  const plan = await readJsonStrict(resolvedPlanPath);
  return verifyV3ResourceMeasurementPlan(plan);
}

async function main() {
  const report = await runV3ResourcePlanCheck();
  console.log(`V3 resource plan: VALID BLOCKED SNAPSHOT (${report.payloadFixtures} payload, ${report.allocationFixtures} allocation, ${report.paddingExperiments} padding, ${report.cancellationFixtures} cancellation fixtures)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 resource plan: FAIL: ${error.message}`);
    process.exit(1);
  });
}
