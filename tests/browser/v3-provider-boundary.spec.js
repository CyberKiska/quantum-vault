import { expect, test } from '@playwright/test';
import { context } from 'esbuild';
import { fileURLToPath } from 'node:url';
import { V3_EXPLORATORY_REQUIRED_OPERATION_IDS } from '../../src/core/crypto/v3/providers/plan-builder.js';

let build;
const fixtureDirectory = fileURLToPath(new URL('./support/', import.meta.url));
let origin;
test.beforeAll(async () => {
  build = await context({
    entryPoints: [fileURLToPath(new URL('../../src/core/crypto/v3/providers/browser-selftest-entry.js', import.meta.url))],
    bundle: true,
    format: 'esm',
    outfile: fileURLToPath(new URL('./support/provider.js', import.meta.url)),
    write: false,
  });
  const { port } = await build.serve({ host: '127.0.0.1', port: 0, servedir: fixtureDirectory });
  origin = `http://127.0.0.1:${port}/`;
});
test.afterAll(async () => { await build?.dispose(); });

test('built V3 provider corpus passes without enabling V3', async ({ page }) => {
  await page.goto(origin);
  const report = await page.evaluate(async () => {
    const providerSelfTest = await import(new URL('provider.js', location.href).href);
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
  expect(report.results.map(({ operationId }) => operationId).sort())
    .toEqual([...V3_EXPLORATORY_REQUIRED_OPERATION_IDS].sort());
  expect(report.results.every(({ result }) => result === 'passed')).toBe(true);
});
