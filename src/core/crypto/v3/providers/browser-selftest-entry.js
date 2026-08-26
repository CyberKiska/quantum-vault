import { runBrowserV3ExploratoryPublicSelfTest } from './browser-v3-plan.js';

export const V3_BROWSER_PROVIDER_SELFTEST_ENTRY_STATUS = 'exploratory-disabled';

export async function runV3BrowserProviderSelfTest() {
  const report = await runBrowserV3ExploratoryPublicSelfTest();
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
