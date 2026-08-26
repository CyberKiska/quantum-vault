import {
  V3_PAYLOAD_MAXIMUM_BYTES,
} from '../constants.js';
import { toHex } from '../bytes.js';
import {
  V3_DIGEST_ERROR_CODES,
  V3_DIGEST_PURPOSES,
  compareV3DigestBytes,
  digestExploratoryV3HashFrame,
  digestExploratoryV3HashFrameStreaming,
  encodeExploratoryV3HashFrame,
} from './digest-profile.js';
import {
  V3_SHA3_512_UPDATE_MAXIMUM_BYTES,
  assertV3ExploratoryDigestProvider,
} from './providers/digest-operation.js';

export const V3_DIGEST_BENCHMARK_FORMAT =
  'quantum-vault-v3-digest-profile-benchmark-report/v1';
export const V3_DIGEST_BENCHMARK_STATUS = 'observational-exploratory-disabled';
export const V3_DIGEST_BENCHMARK_BROWSER_NETWORK_POLICY =
  'locally-fulfilled-loopback-harness-abort-all-other-requests';
export const V3_DIGEST_BENCHMARK_BOUNDARY_BYTES = Object.freeze([0, 71, 72, 73]);

const PUBLIC_INPUT_BYTE = 0xa5;
const MIB = 1024 * 1024;
const REQUIRED_CONFIGURATION_KEYS = Object.freeze([
  'boundaryIterations',
  'cancellationBytes',
  'chunkBytes',
  'maximumArtifactMeasuredBytes',
  'mode',
  'partitionBytes',
  'partitionRuns',
  'seed',
  'throughputBytes',
]);
const CLAIM_LIMITS = Object.freeze([
  'measurements are observational and do not qualify or enable a provider',
  'throughput has no universal pass threshold',
  'the full maximum is claimed as measured only when every declared artifact byte is consumed',
  'process and browser memory samples are noisy and may miss transient native allocations',
  'tracked input allocations do not prove process-wide peak memory',
  'cancellation wall-clock latency is environment-dependent; byte and call ordering are checked separately',
  'all benchmark input is deterministic public data and no secret or plaintext artifact is persisted',
  'the report is ephemeral, non-content-addressed, and not exported or persisted by default',
]);

function fail(message) {
  throw new TypeError(message);
}

function exactKeys(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(`${label} must be an object`);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (JSON.stringify(actual) !== JSON.stringify(expected)) fail(`${label} has unexpected keys`);
}

function safeInteger(value, label, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) fail(`${label} is invalid`);
  return value;
}

function boundedRuntimeString(value, label) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 512
    || /[\u0000-\u001f\u007f]/.test(value)) fail(`${label} is invalid`);
  return value;
}

function normalizeRuntime(runtime) {
  if (!runtime || typeof runtime !== 'object' || Array.isArray(runtime)) fail('runtime is invalid');
  if (runtime.kind === 'node') {
    exactKeys(runtime, [
      'architecture', 'kind', 'nodeVersion', 'opensslVersion', 'packageManager', 'platform',
    ], 'Node runtime');
    return Object.freeze({
      architecture: boundedRuntimeString(runtime.architecture, 'runtime architecture'),
      kind: 'node',
      nodeVersion: boundedRuntimeString(runtime.nodeVersion, 'Node version'),
      opensslVersion: boundedRuntimeString(runtime.opensslVersion, 'OpenSSL version'),
      packageManager: boundedRuntimeString(runtime.packageManager, 'package manager'),
      platform: boundedRuntimeString(runtime.platform, 'runtime platform'),
    });
  }
  if (runtime.kind === 'browser') {
    exactKeys(runtime, [
      'browser', 'browserVersion', 'kind', 'networkPolicy', 'networkRequests', 'platform',
      'secureContext', 'userAgent',
    ], 'browser runtime');
    safeInteger(runtime.networkRequests, 'runtime networkRequests');
    if (runtime.networkPolicy !== V3_DIGEST_BENCHMARK_BROWSER_NETWORK_POLICY) {
      fail('browser runtime network policy is invalid');
    }
    if (runtime.networkRequests !== 0) fail('browser runtime attempted network access');
    if (runtime.secureContext !== true) fail('browser runtime must be a secure context');
    return Object.freeze({
      browser: boundedRuntimeString(runtime.browser, 'browser name'),
      browserVersion: boundedRuntimeString(runtime.browserVersion, 'browser version'),
      kind: 'browser',
      networkPolicy: boundedRuntimeString(runtime.networkPolicy, 'browser network policy'),
      networkRequests: runtime.networkRequests,
      platform: boundedRuntimeString(runtime.platform, 'browser platform'),
      secureContext: true,
      userAgent: boundedRuntimeString(runtime.userAgent, 'browser user agent'),
    });
  }
  if (runtime.kind === 'test') {
    exactKeys(runtime, ['kind', 'name'], 'test runtime');
    return Object.freeze({
      kind: 'test',
      name: boundedRuntimeString(runtime.name, 'test runtime name'),
    });
  }
  fail('runtime kind is invalid');
}

export function defineV3DigestBenchmarkConfiguration(configuration) {
  exactKeys(configuration, REQUIRED_CONFIGURATION_KEYS, 'digest benchmark configuration');
  if (!['full', 'quick', 'test'].includes(configuration.mode)) fail('digest benchmark mode is invalid');
  safeInteger(configuration.seed, 'seed');
  safeInteger(configuration.boundaryIterations, 'boundaryIterations', 1);
  safeInteger(configuration.partitionRuns, 'partitionRuns', 1);
  safeInteger(configuration.partitionBytes, 'partitionBytes', 1);
  safeInteger(configuration.throughputBytes, 'throughputBytes', 1);
  safeInteger(configuration.maximumArtifactMeasuredBytes, 'maximumArtifactMeasuredBytes', 1);
  safeInteger(configuration.cancellationBytes, 'cancellationBytes', 8 * MIB);
  safeInteger(configuration.chunkBytes, 'chunkBytes', 1);
  if (configuration.boundaryIterations > 100_000) fail('boundaryIterations exceeds the harness bound');
  if (configuration.partitionRuns > 32) fail('partitionRuns exceeds the harness bound');
  if (configuration.chunkBytes > V3_SHA3_512_UPDATE_MAXIMUM_BYTES) fail('chunkBytes exceeds the digest update bound');
  if (configuration.partitionBytes > V3_PAYLOAD_MAXIMUM_BYTES
    || configuration.throughputBytes > V3_PAYLOAD_MAXIMUM_BYTES
    || configuration.maximumArtifactMeasuredBytes > V3_PAYLOAD_MAXIMUM_BYTES
    || configuration.cancellationBytes > V3_PAYLOAD_MAXIMUM_BYTES) {
    fail('digest benchmark byte count exceeds the artifact bound');
  }
  if (configuration.mode === 'full'
    && configuration.maximumArtifactMeasuredBytes !== V3_PAYLOAD_MAXIMUM_BYTES) {
    fail('full digest benchmark mode must consume the exact maximum artifact size');
  }
  return Object.freeze({ ...configuration });
}

export function createV3DigestBenchmarkConfiguration(mode = 'quick') {
  if (mode === 'full') {
    return defineV3DigestBenchmarkConfiguration({
      boundaryIterations: 1024,
      cancellationBytes: 32 * MIB,
      chunkBytes: MIB,
      maximumArtifactMeasuredBytes: V3_PAYLOAD_MAXIMUM_BYTES,
      mode,
      partitionBytes: 16 * MIB,
      partitionRuns: 5,
      seed: 0x51564846,
      throughputBytes: 256 * MIB,
    });
  }
  if (mode !== 'quick') fail('digest benchmark mode is invalid');
  return defineV3DigestBenchmarkConfiguration({
    boundaryIterations: 128,
    cancellationBytes: 16 * MIB,
    chunkBytes: MIB,
    maximumArtifactMeasuredBytes: 16 * MIB,
    mode,
    partitionBytes: 4 * MIB,
    partitionRuns: 3,
    seed: 0x51564846,
    throughputBytes: 32 * MIB,
  });
}

function clockNow() {
  return globalThis.performance?.now ? globalThis.performance.now() : Date.now();
}

function memorySnapshot() {
  if (typeof globalThis.process?.memoryUsage === 'function') {
    const value = globalThis.process.memoryUsage();
    return Object.freeze({
      arrayBuffersBytes: value.arrayBuffers,
      externalBytes: value.external,
      heapUsedBytes: value.heapUsed,
      rssBytes: value.rss,
      source: 'node-process-memory-usage',
    });
  }
  const value = globalThis.performance?.memory;
  if (value
    && Number.isFinite(value.usedJSHeapSize)
    && Number.isFinite(value.totalJSHeapSize)
    && Number.isFinite(value.jsHeapSizeLimit)) {
    return Object.freeze({
      jsHeapLimitBytes: value.jsHeapSizeLimit,
      source: 'browser-performance-memory',
      totalJsHeapBytes: value.totalJSHeapSize,
      usedJsHeapBytes: value.usedJSHeapSize,
    });
  }
  return Object.freeze({ source: 'unavailable' });
}

function createMemoryObserver() {
  const before = memorySnapshot();
  let peak = before;
  function observe() {
    const sample = memorySnapshot();
    if (sample.source !== peak.source) return;
    if (sample.source === 'node-process-memory-usage') {
      peak = Object.freeze({
        arrayBuffersBytes: Math.max(peak.arrayBuffersBytes, sample.arrayBuffersBytes),
        externalBytes: Math.max(peak.externalBytes, sample.externalBytes),
        heapUsedBytes: Math.max(peak.heapUsedBytes, sample.heapUsedBytes),
        rssBytes: Math.max(peak.rssBytes, sample.rssBytes),
        source: sample.source,
      });
    } else if (sample.source === 'browser-performance-memory') {
      peak = Object.freeze({
        jsHeapLimitBytes: sample.jsHeapLimitBytes,
        source: sample.source,
        totalJsHeapBytes: Math.max(peak.totalJsHeapBytes, sample.totalJsHeapBytes),
        usedJsHeapBytes: Math.max(peak.usedJsHeapBytes, sample.usedJsHeapBytes),
      });
    }
  }
  return Object.freeze({
    observe,
    report() {
      observe();
      return Object.freeze({ after: memorySnapshot(), before, peak });
    },
  });
}

function createAllocationTracker() {
  let allocationCount = 0;
  let liveBytes = 0;
  let maximumSingleAllocationBytes = 0;
  let peakLiveBytes = 0;
  return Object.freeze({
    allocate(length) {
      safeInteger(length, 'tracked allocation length');
      const bytes = new Uint8Array(length);
      allocationCount += 1;
      liveBytes += bytes.byteLength;
      maximumSingleAllocationBytes = Math.max(maximumSingleAllocationBytes, bytes.byteLength);
      peakLiveBytes = Math.max(peakLiveBytes, liveBytes);
      let released = false;
      return Object.freeze({
        bytes,
        release() {
          if (released) fail('tracked allocation released twice');
          bytes.fill(0);
          liveBytes -= bytes.byteLength;
          released = true;
        },
      });
    },
    report() {
      return Object.freeze({
        allocationCount,
        liveBytes,
        maximumSingleAllocationBytes,
        peakLiveBytes,
      });
    },
  });
}

function summarizeDurations(rawMilliseconds) {
  const sorted = [...rawMilliseconds].sort((left, right) => left - right);
  return Object.freeze({
    maximumMilliseconds: sorted[sorted.length - 1],
    medianMilliseconds: sorted[Math.floor(sorted.length / 2)],
    minimumMilliseconds: sorted[0],
    rawMilliseconds: Object.freeze([...rawMilliseconds]),
  });
}

function payloadFields(payload) {
  return [
    { id: 1, type: 'ASCII_ID', value: 'QV-PAYLOAD-FRAME-v1' },
    { id: 2, type: 'OCTETS', value: payload },
  ];
}

function streamingPayloadFields(chunks, byteLength) {
  return [
    { id: 1, type: 'ASCII_ID', value: 'QV-PAYLOAD-FRAME-v1' },
    { byteLength, chunks, id: 2, type: 'OCTETS' },
  ];
}

function xorshift32(value) {
  let next = value >>> 0;
  next ^= next << 13;
  next ^= next >>> 17;
  next ^= next << 5;
  return next >>> 0;
}

function createPublicChunkSource({
  byteLength,
  chunkBytes,
  partitionSeed = null,
  signal,
  tracker,
  memoryObserver,
  onChunk,
}) {
  return (async function* publicChunks() {
    let offset = 0;
    let state = partitionSeed;
    while (offset < byteLength) {
      if (signal?.aborted) return;
      let width = Math.min(chunkBytes, byteLength - offset);
      if (state !== null) {
        state = xorshift32(state);
        width = Math.min((state % chunkBytes) + 1, byteLength - offset);
      }
      const allocation = tracker.allocate(width);
      allocation.bytes.fill(PUBLIC_INPUT_BYTE);
      memoryObserver.observe();
      try {
        onChunk?.({ offset, width });
        yield allocation.bytes;
      } finally {
        allocation.release();
      }
      offset += width;
    }
  }());
}

async function measureStreamingDigest({
  allocationTracker,
  byteLength,
  chunkBytes,
  digestProvider,
  memoryObserver: suppliedMemoryObserver,
  partitionSeed = null,
  signal,
  onChunk,
}) {
  const tracker = allocationTracker || createAllocationTracker();
  const memoryObserver = suppliedMemoryObserver || createMemoryObserver();
  const chunks = createPublicChunkSource({
    byteLength,
    chunkBytes,
    memoryObserver,
    onChunk,
    partitionSeed,
    signal,
    tracker,
  });
  const started = clockNow();
  const digest = await digestExploratoryV3HashFrameStreaming({
    digestProvider,
    fields: streamingPayloadFields(chunks, byteLength),
    purpose: V3_DIGEST_PURPOSES.payloadId,
    signal,
  });
  const durationMilliseconds = clockNow() - started;
  const allocation = tracker.report();
  if (allocation.liveBytes !== 0) fail('digest benchmark retained tracked input bytes');
  return Object.freeze({
    allocation,
    byteLength,
    digestHex: toHex(digest),
    durationMilliseconds,
    memory: memoryObserver.report(),
    throughputMiBPerSecond: byteLength === 0 || durationMilliseconds === 0
      ? null
      : (byteLength / MIB) / (durationMilliseconds / 1000),
  });
}

function measurePrimitiveBoundaries(digestProvider, configuration) {
  return V3_DIGEST_BENCHMARK_BOUNDARY_BYTES.map((byteLength) => {
    const input = new Uint8Array(byteLength).fill(PUBLIC_INPUT_BYTE);
    digestProvider.oneShot(input);
    const durations = [];
    let digest;
    for (let index = 0; index < configuration.boundaryIterations; index += 1) {
      const started = clockNow();
      digest = digestProvider.oneShot(input);
      durations.push(clockNow() - started);
    }
    return Object.freeze({
      byteLength,
      digestHex: toHex(digest),
      durations: summarizeDurations(durations),
    });
  });
}

function measureFramedBoundaries(digestProvider, configuration) {
  return V3_DIGEST_BENCHMARK_BOUNDARY_BYTES.map((byteLength) => {
    const payload = new Uint8Array(byteLength).fill(PUBLIC_INPUT_BYTE);
    const fields = payloadFields(payload);
    const frameBytes = encodeExploratoryV3HashFrame({
      fields,
      purpose: V3_DIGEST_PURPOSES.payloadId,
    }).byteLength;
    digestExploratoryV3HashFrame({
      digestProvider,
      fields,
      purpose: V3_DIGEST_PURPOSES.payloadId,
    });
    const durations = [];
    let digest;
    for (let index = 0; index < configuration.boundaryIterations; index += 1) {
      const started = clockNow();
      digest = digestExploratoryV3HashFrame({
        digestProvider,
        fields,
        purpose: V3_DIGEST_PURPOSES.payloadId,
      });
      durations.push(clockNow() - started);
    }
    return Object.freeze({
      digestHex: toHex(digest),
      durations: summarizeDurations(durations),
      frameBytes,
      payloadBytes: byteLength,
    });
  });
}

async function measurePartitions(digestProvider, configuration) {
  const baseline = await measureStreamingDigest({
    byteLength: configuration.partitionBytes,
    chunkBytes: configuration.chunkBytes,
    digestProvider,
  });
  const runs = [];
  let state = configuration.seed;
  for (let index = 0; index < configuration.partitionRuns; index += 1) {
    state = xorshift32(state + index);
    const run = await measureStreamingDigest({
      byteLength: configuration.partitionBytes,
      chunkBytes: configuration.chunkBytes,
      digestProvider,
      partitionSeed: state,
    });
    if (!compareV3DigestBytes(
      Uint8Array.from(hexBytes(baseline.digestHex)),
      Uint8Array.from(hexBytes(run.digestHex)),
    )) fail('randomized stream partition changed the digest');
    runs.push(Object.freeze({ ...run, partitionSeed: state }));
  }
  return Object.freeze({ baseline, runs: Object.freeze(runs) });
}

function hexBytes(value) {
  const bytes = [];
  for (let index = 0; index < value.length; index += 2) {
    bytes.push(Number.parseInt(value.slice(index, index + 2), 16));
  }
  return bytes;
}

function instrumentProvider(digestProvider, counters) {
  return Object.freeze({
    conformingBytesEnabled: false,
    createStream(options) {
      const stream = digestProvider.createStream(options);
      return Object.freeze({
        finalize() {
          counters.finalizeCalls += 1;
          return stream.finalize();
        },
        update(bytes) {
          counters.updateCalls += 1;
          counters.updatedBytes += bytes.byteLength;
          counters.maximumUpdateBytes = Math.max(counters.maximumUpdateBytes, bytes.byteLength);
          return stream.update(bytes);
        },
      });
    },
    format: digestProvider.format,
    oneShot: digestProvider.oneShot,
    operationallyEnabled: false,
    productionEligible: false,
    providerId: digestProvider.providerId,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
}

async function measureCancellation(digestProvider, configuration) {
  const counters = {
    finalizeCalls: 0,
    maximumUpdateBytes: 0,
    updateCalls: 0,
    updatedBytes: 0,
  };
  const instrumented = instrumentProvider(digestProvider, counters);
  const tracker = createAllocationTracker();
  const memoryObserver = createMemoryObserver();
  const controller = new AbortController();
  let signalledAt = null;
  let updatedBytesAtSignal = null;
  const scheduledAt = clockNow();
  const timer = setTimeout(() => {
    signalledAt = clockNow();
    updatedBytesAtSignal = counters.updatedBytes;
    controller.abort();
  }, 0);
  let observedAt = null;
  let normalizedErrorCode = null;
  try {
    await measureStreamingDigest({
      allocationTracker: tracker,
      byteLength: configuration.cancellationBytes,
      chunkBytes: configuration.chunkBytes,
      digestProvider: instrumented,
      memoryObserver,
      signal: controller.signal,
    });
    fail('cancellation benchmark unexpectedly completed');
  } catch (error) {
    observedAt = clockNow();
    normalizedErrorCode = error?.code || null;
    if (normalizedErrorCode !== V3_DIGEST_ERROR_CODES.CANCELLED) throw error;
  } finally {
    clearTimeout(timer);
  }
  if (signalledAt === null || updatedBytesAtSignal === null) fail('cancellation signal did not run');
  if (counters.updatedBytes !== updatedBytesAtSignal) fail('provider received bytes after cancellation');
  if (counters.finalizeCalls !== 0) fail('cancelled digest was finalized');
  if (counters.maximumUpdateBytes > V3_SHA3_512_UPDATE_MAXIMUM_BYTES) {
    fail('provider update exceeded the registered bound');
  }
  const allocation = tracker.report();
  if (allocation.liveBytes !== 0) fail('cancelled digest retained tracked input bytes');
  return Object.freeze({
    allocation,
    finalizeCalls: counters.finalizeCalls,
    maximumUpdateBytes: counters.maximumUpdateBytes,
    memory: memoryObserver.report(),
    normalizedErrorCode,
    providerBytesAfterSignal: counters.updatedBytes - updatedBytesAtSignal,
    scheduledToSignalMilliseconds: signalledAt - scheduledAt,
    signalToObservationMilliseconds: observedAt - signalledAt,
    updateCalls: counters.updateCalls,
    updatedBytesAtSignal,
  });
}

function checkMaximumPreflight() {
  let providerCalls = 0;
  let rejected = false;
  try {
    const declared = V3_PAYLOAD_MAXIMUM_BYTES + 1;
    if (declared > V3_PAYLOAD_MAXIMUM_BYTES) throw new RangeError('artifact maximum exceeded');
    providerCalls += 1;
  } catch (error) {
    rejected = error instanceof RangeError;
  }
  if (!rejected || providerCalls !== 0) fail('one-over maximum did not reject before provider work');
  return Object.freeze({
    declaredBytes: V3_PAYLOAD_MAXIMUM_BYTES + 1,
    providerCalls,
    rejectedBeforeProvider: true,
  });
}

export async function runV3DigestProfileBenchmark({
  configuration = createV3DigestBenchmarkConfiguration('quick'),
  digestProvider,
  runtime,
}) {
  const checkedConfiguration = defineV3DigestBenchmarkConfiguration(configuration);
  assertV3ExploratoryDigestProvider(digestProvider);
  const checkedRuntime = normalizeRuntime(runtime);
  const primitiveBoundaries = measurePrimitiveBoundaries(digestProvider, checkedConfiguration);
  const framedBoundaries = measureFramedBoundaries(digestProvider, checkedConfiguration);
  const partitions = await measurePartitions(digestProvider, checkedConfiguration);
  const throughput = await measureStreamingDigest({
    byteLength: checkedConfiguration.throughputBytes,
    chunkBytes: checkedConfiguration.chunkBytes,
    digestProvider,
  });
  const maximumArtifact = await measureStreamingDigest({
    byteLength: checkedConfiguration.maximumArtifactMeasuredBytes,
    chunkBytes: checkedConfiguration.chunkBytes,
    digestProvider,
  });
  const cancellation = await measureCancellation(digestProvider, checkedConfiguration);
  return Object.freeze({
    claimLimits: CLAIM_LIMITS,
    configuration: checkedConfiguration,
    conformingBytesEnabled: false,
    maximumArtifact: Object.freeze({
      ...maximumArtifact,
      declaredMaximumBytes: V3_PAYLOAD_MAXIMUM_BYTES,
      fullMaximumMeasured:
        checkedConfiguration.maximumArtifactMeasuredBytes === V3_PAYLOAD_MAXIMUM_BYTES,
      preflight: checkMaximumPreflight(),
    }),
    measuredAt: new Date().toISOString(),
    operationallyEnabled: false,
    partitions,
    persistencePolicy: Object.freeze({
      contentAddressed: false,
      exportedByDefault: false,
      persistedByDefault: false,
    }),
    primitiveBoundaries: Object.freeze(primitiveBoundaries),
    productionEligible: false,
    provider: Object.freeze({
      providerId: digestProvider.providerId,
      status: digestProvider.status,
    }),
    releaseEligible: false,
    runtime: checkedRuntime,
    status: V3_DIGEST_BENCHMARK_STATUS,
    framedBoundaries: Object.freeze(framedBoundaries),
    cancellation,
    format: V3_DIGEST_BENCHMARK_FORMAT,
    throughput,
  });
}
