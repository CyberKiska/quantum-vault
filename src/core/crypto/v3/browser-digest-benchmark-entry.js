import {
  runV3DigestProfileBenchmark,
} from './digest-benchmark.js';
import {
  createBrowserBundledExploratoryDigestProvider,
} from './providers/browser-bundled.js';
import {
  buildBrowserV3ExploratoryPlan,
} from './providers/browser-v3-plan.js';
import {
  executeExploratoryProviderPublicTestPlan,
} from './providers/public-test-plan.js';

export async function runV3BrowserDigestProfileBenchmark({ configuration, runtime }) {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: globalThis.crypto });
  if (resolved.plan.status !== 'resolved-disabled') {
    throw new Error('browser V3 digest provider plan did not resolve disabled');
  }
  const selfTest = await executeExploratoryProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
  });
  if (selfTest.status !== 'passed-nonqualifying'
    || selfTest.results.some((result) => result.result !== 'passed')) {
    throw new Error('browser V3 provider self-test did not pass nonqualifying');
  }
  const digestProvider = createBrowserBundledExploratoryDigestProvider({ resolved });
  return runV3DigestProfileBenchmark({ configuration, digestProvider, runtime });
}
