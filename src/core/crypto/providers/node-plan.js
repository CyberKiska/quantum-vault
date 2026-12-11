import { createNodeNativeAdapter } from './node-native.js';
import { createNodeWebCryptoAdapter } from './node-webcrypto.js';
import {
  REQUIRED_OPERATION_IDS,
  SYMMETRIC_OPERATION_IDS,
  buildProviderPlan,
} from './plan-builder.js';
import { executeProviderPublicTestPlan } from './public-test-plan.js';

export const NODE_API_PUBLIC_TEST_OPERATION_IDS = Object.freeze(
  [...REQUIRED_OPERATION_IDS],
);

function nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }) {
  return [
    createNodeNativeAdapter({ cryptoModule, runtimeVersion }),
    createNodeWebCryptoAdapter({ runtimeCrypto, runtimeVersion }),
  ];
}

export async function buildNodePlan({
  cryptoModule,
  runtimeCrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildProviderPlan({
    adapters: nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }),
    signal,
  });
}

export async function buildNodeSymmetricPlan({
  cryptoModule,
  runtimeCrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildProviderPlan({
    adapters: nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }),
    requiredOperationIds: SYMMETRIC_OPERATION_IDS,
    probeOnlyRequiredOperations: true,
    signal,
  });
}

export async function buildNodeApiPublicTestPlan({
  cryptoModule,
  runtimeCrypto,
  runtimeVersion = globalThis.process?.version,
  signal,
} = {}) {
  return buildProviderPlan({
    adapters: nodeAdapters({ cryptoModule, runtimeCrypto, runtimeVersion }),
    requiredOperationIds: NODE_API_PUBLIC_TEST_OPERATION_IDS,
    signal,
  });
}

export async function runNodePublicSelfTest(options = {}) {
  const resolved = await buildNodePlan(options);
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

export async function runNodeApiPublicSelfTest(options = {}) {
  const resolved = await buildNodeApiPublicTestPlan(options);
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
