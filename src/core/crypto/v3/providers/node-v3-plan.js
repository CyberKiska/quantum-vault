import { createNodeNativeExploratoryAdapter } from './node-native.js';
import { createNodeWebCryptoExploratoryAdapter } from './node-webcrypto.js';
import {
  V3_EXPLORATORY_REQUIRED_OPERATION_IDS,
  V3_EXPLORATORY_SYMMETRIC_OPERATION_IDS,
  buildExploratoryV3ProviderPlan,
} from './plan-builder.js';
import { executeExploratoryProviderPublicTestPlan } from './public-test-plan.js';

export const V3_NODE_API_PUBLIC_TEST_OPERATION_IDS = Object.freeze(
  [...V3_EXPLORATORY_REQUIRED_OPERATION_IDS],
);

function nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }) {
  return [
    createNodeNativeExploratoryAdapter({ cryptoModule, runtimeVersion }),
    createNodeWebCryptoExploratoryAdapter({ runtimeCrypto, runtimeVersion }),
  ];
}

export async function buildNodeV3ExploratoryPlan({
  cryptoModule,
  runtimeCrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildExploratoryV3ProviderPlan({
    adapters: nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }),
    signal,
  });
}

export async function buildNodeV3SymmetricExploratoryPlan({
  cryptoModule,
  runtimeCrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildExploratoryV3ProviderPlan({
    adapters: nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }),
    requiredOperationIds: V3_EXPLORATORY_SYMMETRIC_OPERATION_IDS,
    probeOnlyRequiredOperations: true,
    signal,
  });
}

export async function buildNodeV3ApiPublicTestPlan({
  cryptoModule,
  runtimeCrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildExploratoryV3ProviderPlan({
    adapters: nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }),
    requiredOperationIds: V3_NODE_API_PUBLIC_TEST_OPERATION_IDS,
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

export async function runNodeV3ApiPublicSelfTest(options = {}) {
  const resolved = await buildNodeV3ApiPublicTestPlan(options);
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
