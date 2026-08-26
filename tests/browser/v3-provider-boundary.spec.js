import { expect, test } from '@playwright/test';

test('built V3 provider corpus passes without enabling V3', async ({ browserName, page }) => {
  await page.goto('./');
  const report = await page.evaluate(async () => {
    const entryUrl = new URL('assets/v3-provider-selftest.js', document.baseURI);
    const providerSelfTest = await import(entryUrl.href);
    return providerSelfTest.runV3BrowserProviderSelfTest();
  });

  expect(report).toMatchObject({
    conformingBytesEnabled: false,
    enabledOperations: 0,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'passed-nonqualifying',
  });
  expect(report.results).toHaveLength(12);
  expect(new Set(report.results.map(({ operationId }) => operationId)).size).toBe(12);
  expect(report.results.every(({ result }) => result === 'passed')).toBe(true);
  expect(['chromium', 'firefox', 'webkit']).toContain(browserName);
});
