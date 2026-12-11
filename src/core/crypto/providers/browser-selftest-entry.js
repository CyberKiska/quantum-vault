import { runBrowserPublicSelfTest } from './browser-plan.js';

export const BROWSER_PROVIDER_SELFTEST_ENTRY_STATUS = 'exploratory-disabled';

export async function runBrowserProviderSelfTest() {
  const report = await runBrowserPublicSelfTest();
  return Object.freeze({
    conformingBytesEnabled: false,
    enabledOperations: 0,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    results: report.results,
    status: report.status,
  });
}
