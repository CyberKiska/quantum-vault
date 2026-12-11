import { createBrowserBundledAdapters } from './browser-bundled.js';
import { createBrowserWebCryptoAdapter } from './browser-webcrypto.js';
import { buildProviderPlan } from './plan-builder.js';
import { executeProviderPublicTestPlan } from './public-test-plan.js';

export async function buildBrowserPlan({
  runtimeCrypto = globalThis.crypto,
  signal,
} = {}) {
  return buildProviderPlan({
    adapters: [
      createBrowserWebCryptoAdapter({ runtimeCrypto }),
      ...createBrowserBundledAdapters(),
    ],
    signal,
  });
}

export async function runBrowserPublicSelfTest(options = {}) {
  const resolved = await buildBrowserPlan(options);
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
  return executeProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
    signal: options.signal,
  });
}
