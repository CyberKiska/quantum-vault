import { createBrowserBundledExploratoryAdapters } from './browser-bundled.js';
import { createBrowserWebCryptoExploratoryAdapter } from './browser-webcrypto.js';
import { buildExploratoryV3ProviderPlan } from './plan-builder.js';
import { executeExploratoryProviderPublicTestPlan } from './public-test-plan.js';

export async function buildBrowserV3ExploratoryPlan({
  runtimeCrypto = globalThis.crypto,
  signal,
} = {}) {
  return buildExploratoryV3ProviderPlan({
    adapters: [
      createBrowserWebCryptoExploratoryAdapter({ runtimeCrypto }),
      ...createBrowserBundledExploratoryAdapters(),
    ],
    signal,
  });
}

export async function runBrowserV3ExploratoryPublicSelfTest(options = {}) {
  const resolved = await buildBrowserV3ExploratoryPlan(options);
  if (resolved.plan.status !== 'resolved-disabled') {
    return Object.freeze({
      conformingBytesEnabled: false,
      issues: resolved.plan.issues,
      operationallyEnabled: false,
      productionEligible: false,
      releaseEligible: false,
      results: Object.freeze([]),
      status: 'unsupported',
    });
  }
  return executeExploratoryProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
    signal: options.signal,
  });
}
