import * as defaultNodeCrypto from 'node:crypto';
import { createNodeNativeExploratoryAdapter } from './node-native.js';
import { createNodeWebCryptoExploratoryAdapter } from './node-webcrypto.js';
import { buildExploratoryV3ProviderPlan } from './plan-builder.js';
import { executeExploratoryProviderPublicTestPlan } from './public-test-plan.js';

export async function buildNodeV3ExploratoryPlan({
  cryptoModule = defaultNodeCrypto,
  runtimeCrypto = defaultNodeCrypto.webcrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildExploratoryV3ProviderPlan({
    adapters: [
      createNodeNativeExploratoryAdapter({ cryptoModule, runtimeVersion }),
      createNodeWebCryptoExploratoryAdapter({ runtimeCrypto, runtimeVersion }),
    ],
    signal,
  });
}

export async function runNodeV3ExploratoryPublicSelfTest(options = {}) {
  const resolved = await buildNodeV3ExploratoryPlan(options);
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
