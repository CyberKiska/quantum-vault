import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { before, test } from 'node:test';
import { V3_PAYLOAD_MAXIMUM_BYTES } from '../../src/core/crypto/constants.js';
import {
  V3_DIGEST_BENCHMARK_BOUNDARY_BYTES,
  V3_DIGEST_BENCHMARK_BROWSER_NETWORK_POLICY,
  V3_DIGEST_BENCHMARK_FORMAT,
  V3_DIGEST_BENCHMARK_STATUS,
  createV3DigestBenchmarkConfiguration,
  defineV3DigestBenchmarkConfiguration,
  runV3DigestProfileBenchmark,
} from '../../src/core/crypto/v3/digest-benchmark.js';
import { createBrowserBundledExploratoryDigestProvider } from '../../src/core/crypto/v3/providers/browser-bundled.js';
import { buildBrowserV3ExploratoryPlan } from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { V3_SHA3_512_UPDATE_MAXIMUM_BYTES } from '../../src/core/crypto/v3/providers/digest-operation.js';

let provider;

before(async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  provider = createBrowserBundledExploratoryDigestProvider({ resolved });
});

function testConfiguration(overrides = {}) {
  return defineV3DigestBenchmarkConfiguration({
    boundaryIterations: 3,
    cancellationBytes: 8 * 1024 * 1024,
    chunkBytes: 1024 * 1024,
    maximumArtifactMeasuredBytes: 2 * 1024 * 1024,
    mode: 'test',
    partitionBytes: (1024 * 1024) + 73,
    partitionRuns: 3,
    seed: 0x12345678,
    throughputBytes: 2 * 1024 * 1024,
    ...overrides,
  });
}

test('digest benchmark configurations close quick/full resource geometry', async () => {
  const limits = JSON.parse(await readFile(
    'docs/schema/v3/resource-measurements/limits.json',
    'utf8',
  ));
  const quick = createV3DigestBenchmarkConfiguration('quick');
  const full = createV3DigestBenchmarkConfiguration('full');
  assert.equal(V3_PAYLOAD_MAXIMUM_BYTES, limits.streaming.payloadPlaintextMaximumBytes);
  assert.equal(V3_SHA3_512_UPDATE_MAXIMUM_BYTES, limits.sha3_512.streamUpdateMaximumBytes);
  assert.equal(quick.maximumArtifactMeasuredBytes < V3_PAYLOAD_MAXIMUM_BYTES, true);
  assert.equal(full.maximumArtifactMeasuredBytes, V3_PAYLOAD_MAXIMUM_BYTES);
  assert.equal(full.chunkBytes, V3_SHA3_512_UPDATE_MAXIMUM_BYTES);
  for (const mutate of [
    (value) => { value.extra = true; },
    (value) => { value.chunkBytes = V3_SHA3_512_UPDATE_MAXIMUM_BYTES + 1; },
    (value) => { value.maximumArtifactMeasuredBytes = V3_PAYLOAD_MAXIMUM_BYTES + 1; },
    (value) => { value.mode = 'full'; },
  ]) {
    const value = { ...testConfiguration() };
    mutate(value);
    assert.throws(() => defineV3DigestBenchmarkConfiguration(value));
  }
});

test('digest benchmark covers primitive/framed boundaries, partitions, throughput, maximum, memory, and cancellation', async () => {
  const report = await runV3DigestProfileBenchmark({
    configuration: testConfiguration(),
    digestProvider: provider,
    runtime: { kind: 'test', name: 'node-browser-bundle' },
  });
  assert.equal(report.format, V3_DIGEST_BENCHMARK_FORMAT);
  assert.equal(report.status, V3_DIGEST_BENCHMARK_STATUS);
  assert.equal(report.operationallyEnabled, false);
  assert.equal(report.productionEligible, false);
  assert.equal(report.releaseEligible, false);
  assert.equal(report.conformingBytesEnabled, false);
  assert.equal(new Date(report.measuredAt).toISOString(), report.measuredAt);
  assert.deepEqual(report.persistencePolicy, {
    contentAddressed: false,
    exportedByDefault: false,
    persistedByDefault: false,
  });
  assert.deepEqual(
    report.primitiveBoundaries.map(({ byteLength }) => byteLength),
    V3_DIGEST_BENCHMARK_BOUNDARY_BYTES,
  );
  assert.deepEqual(
    report.framedBoundaries.map(({ payloadBytes }) => payloadBytes),
    V3_DIGEST_BENCHMARK_BOUNDARY_BYTES,
  );
  assert.equal(new Set(report.primitiveBoundaries.map(({ digestHex }) => digestHex)).size, 4);
  assert.equal(new Set(report.framedBoundaries.map(({ digestHex }) => digestHex)).size, 4);
  assert(report.framedBoundaries.every(({ digestHex }) => /^[0-9a-f]{128}$/.test(digestHex)));
  assert(report.framedBoundaries.every(({ frameBytes, payloadBytes }) => frameBytes > payloadBytes));

  const partitionDigests = [
    report.partitions.baseline.digestHex,
    ...report.partitions.runs.map(({ digestHex }) => digestHex),
  ];
  assert.equal(new Set(partitionDigests).size, 1);
  for (const run of [
    report.partitions.baseline,
    ...report.partitions.runs,
    report.throughput,
    report.maximumArtifact,
  ]) {
    assert.equal(run.allocation.liveBytes, 0);
    assert(run.allocation.maximumSingleAllocationBytes <= V3_SHA3_512_UPDATE_MAXIMUM_BYTES);
    assert.match(run.memory.before.source, /^(browser-performance-memory|node-process-memory-usage|unavailable)$/);
  }
  assert(report.throughput.throughputMiBPerSecond > 0);
  assert.equal(report.maximumArtifact.fullMaximumMeasured, false);
  assert.equal(report.maximumArtifact.declaredMaximumBytes, V3_PAYLOAD_MAXIMUM_BYTES);
  assert.deepEqual(report.maximumArtifact.preflight, {
    declaredBytes: V3_PAYLOAD_MAXIMUM_BYTES + 1,
    providerCalls: 0,
    rejectedBeforeProvider: true,
  });
  assert.equal(report.cancellation.normalizedErrorCode, 'digest-cancelled');
  assert.equal(report.cancellation.providerBytesAfterSignal, 0);
  assert.equal(report.cancellation.finalizeCalls, 0);
  assert.equal(report.cancellation.allocation.liveBytes, 0);
  assert(report.cancellation.maximumUpdateBytes <= V3_SHA3_512_UPDATE_MAXIMUM_BYTES);
  assert(report.cancellation.scheduledToSignalMilliseconds >= 0);
  assert(report.cancellation.signalToObservationMilliseconds >= 0);
  assert.equal(report.claimLimits.some((entry) => entry.includes('universal pass threshold')), true);
});

test('digest benchmark rejects forged provider enablement before provider execution', async () => {
  let called = false;
  const forged = Object.freeze({
    ...provider,
    oneShot() {
      called = true;
      throw new Error('must not run');
    },
    productionEligible: true,
  });
  await assert.rejects(
    () => runV3DigestProfileBenchmark({
      configuration: testConfiguration(),
      digestProvider: forged,
      runtime: { kind: 'test' },
    }),
    (error) => error?.code === 'provider-contract-invalid',
  );
  assert.equal(called, false);
});

test('digest benchmark rejects insecure or network-active browser runtimes', async () => {
  const runtime = {
    browser: 'test-browser',
    browserVersion: '1.0.0',
    kind: 'browser',
    networkPolicy: V3_DIGEST_BENCHMARK_BROWSER_NETWORK_POLICY,
    networkRequests: 0,
    platform: 'test-platform',
    secureContext: true,
    userAgent: 'test-agent',
  };
  for (const mutation of [
    { secureContext: false },
    { networkRequests: 1 },
    { networkPolicy: 'allow-network' },
  ]) {
    await assert.rejects(
      () => runV3DigestProfileBenchmark({
        configuration: testConfiguration(),
        digestProvider: provider,
        runtime: { ...runtime, ...mutation },
      }),
      TypeError,
    );
  }
});
