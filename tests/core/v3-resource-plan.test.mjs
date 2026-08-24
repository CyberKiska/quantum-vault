import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { runPortableResourceMeasurements } from '../../scripts/lib/v3-resource-measurement-core.mjs';
import {
  runV3ResourcePlanCheck,
  verifyV3ResourceLimitProfile,
  verifyV3ResourceMeasurementPlan,
} from '../../scripts/verify-v3-resource-plan.mjs';

async function loadPlan() {
  return JSON.parse(await readFile('docs/schema/v3/resource-measurements/plan.json', 'utf8'));
}

async function loadLimits() {
  return JSON.parse(await readFile('docs/schema/v3/resource-measurements/limits.json', 'utf8'));
}

test('v3 resource plan covers reproducible Node/browser measurement dimensions', async () => {
  const report = await runV3ResourcePlanCheck();
  assert.deepEqual(report, {
    payloadFixtures: 4,
    allocationFixtures: 3,
    paddingExperiments: 1,
    cancellationFixtures: 1,
    limits: {
      gcmRecordBytes: 1048576,
      gcmRecordsPerKey: 16384,
      payloadBytes: 17179869184,
      sha3StreamBytes: 68719476736,
    },
  });
});

test('v3 resource limits close GCM aggregate arithmetic and streaming cancellation bounds', async () => {
  const limits = await loadLimits();
  const report = verifyV3ResourceLimitProfile(limits);
  assert.equal(BigInt(report.gcmRecordBytes) * BigInt(report.gcmRecordsPerKey), BigInt(report.payloadBytes));
  assert.equal(limits.streaming.streamChunkMaximumBytes, limits.streaming.cancellationCheckMaximumBytes);
  assert.equal(limits.memory.wholePayloadAllocationAllowed, false);
  assert.match(limits.memory.largePayloadOpenPolicy, /^two-pass-/);
  assert.match(limits.memory.plaintextTemporaryStoragePolicy, /^forbidden-/);
  assert.equal(limits.status, 'proposed-disabled');
});

test('v3 resource limits reject aggregate, cancellation, allocation, and status weakening', async () => {
  const mutations = [
    (limits) => { limits.status = 'accepted'; },
    (limits) => { limits.aesGcm.plaintextMaximumBytesPerKey += 1; },
    (limits) => { limits.streaming.cancellationCheckMaximumBytes *= 2; },
    (limits) => { limits.memory.wholePayloadAllocationAllowed = true; },
    (limits) => { limits.memory.plaintextTemporaryStoragePolicy = 'disk-backed-staging'; },
    (limits) => { limits.failurePolicy.declaredLengthOverflow = 'allocate-then-check'; },
    (limits) => { limits.releaseEvidence.carrierEntryMaximumCount -= 1; },
  ];
  for (const mutate of mutations) {
    const limits = await loadLimits();
    mutate(limits);
    assert.throws(() => verifyV3ResourceLimitProfile(limits));
  }
});

test('v3 resource plan rejects promotion of experimental padding to wire use', async () => {
  const plan = await loadPlan();
  plan.paddingExperiments[0].wireEligible = true;
  assert.throws(
    () => verifyV3ResourceMeasurementPlan(plan),
    /must remain ineligible for wire use/,
  );
});

test('v3 resource plan rejects undeclared acceptance thresholds', async () => {
  const plan = await loadPlan();
  plan.acceptedMaximumPayloadBytes = 16777216;
  assert.throws(
    () => verifyV3ResourceMeasurementPlan(plan),
    /resource plan keys must be exactly/,
  );
});

test('v3 resource plan rejects mutation of a claim limit', async () => {
  const plan = await loadPlan();
  plan.claimLimits[0] = 'fixture sizes are accepted release maxima';
  assert.throws(
    () => verifyV3ResourceMeasurementPlan(plan),
    /authoritative G0 candidate contract/,
  );
});

test('v3 resource plan rejects an allocation expectation that could allocate before its cap check', async () => {
  const plan = await loadPlan();
  const fixture = plan.allocationFixtures.find((entry) => entry.id === 'allocation-one-over-control-cap');
  fixture.expectedDecision = 'within-cap';
  assert.throws(
    () => verifyV3ResourceMeasurementPlan(plan),
    /expectedDecision does not match checked arithmetic/,
  );
});

test('portable resource harness records raw runs, cancellation, and complete cleanup', async () => {
  const source = await loadPlan();
  const plan = {
    ...source,
    warmupRuns: 1,
    measuredRuns: 3,
    payloadFixtures: [{ id: 'payload-test', bytes: 8193, chunkBytes: 4096 }],
    cancellationFixtures: [{
      id: 'cancel-test',
      bytes: 16384,
      chunkBytes: 4096,
      requestAfterChunks: 1,
      yieldEveryChunks: 1,
    }],
  };
  const report = await runPortableResourceMeasurements(plan, { kind: 'test' });
  assert.equal(report.payloads[0].runs.length, 3);
  assert(report.payloads[0].runs.every((run) => run.inputBytes === run.outputBytes));
  assert(report.payloads[0].runs.every((run) => run.allocation.liveBytes === 0));
  assert.equal(report.allocations.find((entry) => entry.fixtureId === 'allocation-one-over-control-cap').allocationAttempted, false);
  assert.equal(report.cancellations[0].requested, true);
  assert.equal(report.cancellations[0].cleanupLiveBytes, 0);
  assert(report.cancellations[0].processedBytes < plan.cancellationFixtures[0].bytes);
});
