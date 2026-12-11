import {
  runDigestProfileBenchmark,
} from './digest-benchmark.js';
import {
  createBrowserBundledDigestProvider,
} from './providers/browser-bundled.js';
import {
  buildBrowserPlan,
} from './providers/browser-plan.js';
import {
  executeProviderPublicTestPlan,
} from './providers/public-test-plan.js';

export async function runBrowserDigestProfileBenchmark({ configuration, runtime }) {
  const resolved = await buildBrowserPlan({ runtimeCrypto: globalThis.crypto });
  if (resolved.plan.status !== 'resolved-disabled') {
    throw new Error('browser V3 digest provider plan did not resolve disabled');
  }
  const selfTest = await executeProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
  });
  if (selfTest.status !== 'passed-nonqualifying'
    || selfTest.results.some((result) => result.result !== 'passed')) {
    throw new Error('browser V3 provider self-test did not pass nonqualifying');
  }
  const digestProvider = createBrowserBundledDigestProvider({ resolved });
  return runDigestProfileBenchmark({ configuration, digestProvider, runtime });
}
