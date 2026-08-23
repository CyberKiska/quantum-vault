import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { runPortableResourceMeasurements } from './lib/v3-resource-measurement-core.mjs';
import { verifyV3ResourceMeasurementPlan } from './verify-v3-resource-plan.mjs';
import { readJsonStrictWithBytes } from './lib/strict-json.mjs';

function parseArguments(args) {
  const options = { runtime: 'node', browser: 'chromium', out: null };
  for (const argument of args) {
    if (argument.startsWith('--runtime=')) options.runtime = argument.slice('--runtime='.length);
    else if (argument.startsWith('--browser=')) options.browser = argument.slice('--browser='.length);
    else if (argument.startsWith('--out=')) options.out = argument.slice('--out='.length);
    else throw new Error(`unknown argument ${argument}`);
  }
  if (!['node', 'browser'].includes(options.runtime)) throw new Error(`unsupported runtime ${options.runtime}`);
  if (!['chromium', 'firefox', 'webkit'].includes(options.browser)) throw new Error(`unsupported browser ${options.browser}`);
  return options;
}

async function runBrowser(plan, browserName) {
  const playwright = await import('@playwright/test');
  const browserType = playwright[browserName];
  const browser = await browserType.launch();
  try {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    const page = await context.newPage();
    let networkRequests = 0;
    await page.route('**/*', async (route) => {
      networkRequests += 1;
      await route.abort();
    });
    await page.goto('about:blank');
    const browserVersion = browser.version();
    const report = await page.evaluate(runPortableResourceMeasurements, {
      plan,
      runtime: {
        kind: 'browser',
        browser: browserName,
        browserVersion,
        userAgent: await page.evaluate(() => navigator.userAgent),
        platform: await page.evaluate(() => navigator.platform),
        pageNetworkPolicy: 'abort-all-requests',
      },
    });
    report.runtime.networkRequests = networkRequests;
    await context.close();
    return report;
  } finally {
    await browser.close();
  }
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const planPath = resolve('docs/schema/v3/resource-measurements/plan.json');
  const { bytes: planBytes, value: plan } = await readJsonStrictWithBytes(planPath, {
    maxBytes: 1024 * 1024,
  });
  verifyV3ResourceMeasurementPlan(plan);

  const report = options.runtime === 'browser'
    ? await runBrowser(plan, options.browser)
    : await runPortableResourceMeasurements(plan, {
      kind: 'node',
      nodeVersion: process.version,
      npmUserAgent: process.env.npm_config_user_agent || null,
      platform: process.platform,
      architecture: process.arch,
    });
  report.planSha3_512 = createHash('sha3-512').update(planBytes).digest('hex');

  const json = `${JSON.stringify(report, null, 2)}\n`;
  if (options.out) {
    const outputPath = resolve(options.out);
    await mkdir(dirname(outputPath), { recursive: true });
    await writeFile(outputPath, json, { flag: 'wx' });
    console.error(`Wrote observational V3 resource report to ${outputPath}`);
  } else {
    process.stdout.write(json);
  }
}

main().catch((error) => {
  console.error(`V3 resource measurement: FAIL: ${error.message}`);
  process.exit(1);
});
