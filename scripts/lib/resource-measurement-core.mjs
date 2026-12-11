export async function runPortableResourceMeasurements(planOrInput, suppliedRuntime) {
  const { plan, runtime } = suppliedRuntime === undefined && planOrInput?.plan
    ? planOrInput
    : { plan: planOrInput, runtime: suppliedRuntime };
  const clock = globalThis.performance?.now
    ? () => globalThis.performance.now()
    : () => Date.now();

  function memorySnapshot() {
    if (typeof globalThis.process?.memoryUsage === 'function') {
      const value = globalThis.process.memoryUsage();
      return {
        source: 'node-process-memory-usage',
        rssBytes: value.rss,
        heapUsedBytes: value.heapUsed,
        externalBytes: value.external,
        arrayBuffersBytes: value.arrayBuffers,
      };
    }
    const value = globalThis.performance?.memory;
    if (value && Number.isFinite(value.usedJSHeapSize)) {
      return {
        source: 'browser-performance-memory',
        usedJsHeapBytes: value.usedJSHeapSize,
        totalJsHeapBytes: value.totalJSHeapSize,
        jsHeapLimitBytes: value.jsHeapSizeLimit,
      };
    }
    return { source: 'unavailable' };
  }

  function createAllocationTracker() {
    let liveBytes = 0;
    let peakLiveBytes = 0;
    let maximumSingleAllocationBytes = 0;
    let allocations = 0;
    return {
      allocate(length) {
        const bytes = new Uint8Array(length);
        liveBytes += bytes.byteLength;
        peakLiveBytes = Math.max(peakLiveBytes, liveBytes);
        maximumSingleAllocationBytes = Math.max(maximumSingleAllocationBytes, bytes.byteLength);
        allocations += 1;
        let released = false;
        return {
          bytes,
          release() {
            if (released) throw new Error('tracked allocation released twice');
            bytes.fill(0);
            liveBytes -= bytes.byteLength;
            released = true;
          },
        };
      },
      report() {
        return { allocations, liveBytes, peakLiveBytes, maximumSingleAllocationBytes };
      },
    };
  }

  function summarizeDurations(values) {
    const sorted = [...values].sort((left, right) => left - right);
    return {
      rawMilliseconds: values,
      minimumMilliseconds: sorted[0],
      medianMilliseconds: sorted[Math.floor(sorted.length / 2)],
      maximumMilliseconds: sorted[sorted.length - 1],
    };
  }

  function traversePayload(fixture, seed) {
    const tracker = createAllocationTracker();
    let remaining = fixture.bytes;
    let checksum = seed >>> 0;
    let outputBytes = 0;
    while (remaining > 0) {
      const length = Math.min(remaining, fixture.chunkBytes);
      const allocation = tracker.allocate(length);
      const marker = checksum & 0xff;
      allocation.bytes.fill(marker);
      checksum = ((checksum * 1664525) + 1013904223 + marker + length) >>> 0;
      outputBytes += allocation.bytes.byteLength;
      remaining -= length;
      allocation.release();
    }
    const allocation = tracker.report();
    if (allocation.liveBytes !== 0) throw new Error(`${fixture.id} retained tracked bytes`);
    return { checksum, inputBytes: fixture.bytes, outputBytes, allocation };
  }

  const startedAt = new Date().toISOString();
  const payloads = [];
  for (const fixture of plan.payloadFixtures) {
    for (let index = 0; index < plan.warmupRuns; index += 1) {
      traversePayload(fixture, plan.seed + index);
    }
    const durations = [];
    const runs = [];
    for (let index = 0; index < plan.measuredRuns; index += 1) {
      const beforeMemory = memorySnapshot();
      const before = clock();
      const result = traversePayload(fixture, plan.seed + index);
      const after = clock();
      const afterMemory = memorySnapshot();
      durations.push(after - before);
      runs.push({ ...result, beforeMemory, afterMemory });
    }
    payloads.push({ fixtureId: fixture.id, durations: summarizeDurations(durations), runs });
  }

  const allocations = plan.allocationFixtures.map((fixture) => {
    const declaredBytes = BigInt(fixture.declaredBytes);
    const capBytes = BigInt(fixture.operationalCapBytes);
    const decision = declaredBytes <= capBytes ? 'within-cap' : 'reject-before-allocation';
    return {
      fixtureId: fixture.id,
      declaredBytes: declaredBytes.toString(),
      operationalCapBytes: capBytes.toString(),
      decision,
      allocationAttempted: false,
      expectedDecisionMatched: decision === fixture.expectedDecision,
    };
  });

  const padding = plan.paddingExperiments.map((experiment) => ({
    experimentId: experiment.id,
    wireEligible: experiment.wireEligible,
    cases: experiment.inputBytes.map((inputBytes) => {
      const bucketBytes = experiment.buckets.find((candidate) => candidate >= inputBytes) ?? null;
      const paddingBytes = bucketBytes === null ? null : bucketBytes - inputBytes;
      const overheadPercent = bucketBytes === null || inputBytes === 0
        ? null
        : (paddingBytes / inputBytes) * 100;
      return { inputBytes, bucketBytes, paddingBytes, overheadPercent };
    }),
  }));

  const cancellations = [];
  for (const fixture of plan.cancellationFixtures) {
    const tracker = createAllocationTracker();
    const controller = new AbortController();
    let processedChunks = 0;
    let processedBytes = 0;
    let requestedAt = null;
    let observedAt = null;
    while (processedBytes < fixture.bytes) {
      if (controller.signal.aborted) {
        observedAt = clock();
        break;
      }
      const length = Math.min(fixture.chunkBytes, fixture.bytes - processedBytes);
      const allocation = tracker.allocate(length);
      allocation.bytes.fill((plan.seed + processedChunks) & 0xff);
      processedBytes += length;
      processedChunks += 1;
      allocation.release();
      if (processedChunks === fixture.requestAfterChunks) {
        requestedAt = clock();
        controller.abort();
      }
      if (processedChunks % fixture.yieldEveryChunks === 0) {
        await new Promise((resolvePromise) => setTimeout(resolvePromise, 0));
      }
    }
    if (controller.signal.aborted && observedAt === null) observedAt = clock();
    const allocation = tracker.report();
    cancellations.push({
      fixtureId: fixture.id,
      requested: controller.signal.aborted,
      processedBytes,
      processedChunks,
      cancellationLatencyMilliseconds: requestedAt === null ? null : observedAt - requestedAt,
      cleanupLiveBytes: allocation.liveBytes,
      allocation,
    });
  }

  return {
    format: 'quantum-vault-v3-resource-measurement-report/v1',
    status: 'observational-prototype-measurement',
    planFormat: plan.format,
    startedAt,
    runtime,
    memoryObservation: memorySnapshot().source,
    payloads,
    allocations,
    padding,
    cancellations,
    claimLimits: plan.claimLimits,
  };
}
