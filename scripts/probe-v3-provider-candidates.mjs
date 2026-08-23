import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { runWebCryptoPublicProbes } from './lib/v3-provider-public-probes.mjs';
import { runV3ProviderMatrixCheck } from './verify-v3-provider-matrix.mjs';

function parseArguments(args) {
  const options = { runtime: 'node', browser: 'chromium', out: null };
  for (const argument of args) {
    if (argument.startsWith('--runtime=')) options.runtime = argument.slice('--runtime='.length);
    else if (argument.startsWith('--browser=')) options.browser = argument.slice('--browser='.length);
    else if (argument.startsWith('--out=')) options.out = argument.slice('--out='.length);
    else throw new Error(`unknown argument ${argument}`);
  }
  if (!['browser', 'node'].includes(options.runtime)) throw new Error(`unsupported runtime ${options.runtime}`);
  if (!['chromium', 'firefox', 'webkit'].includes(options.browser)) throw new Error(`unsupported browser ${options.browser}`);
  return options;
}

function sha3PublicKat() {
  const expected = 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26';
  const actual = createHash('sha3-512').update(new Uint8Array()).digest('hex');
  return {
    id: 'sha3-512-fips202-empty-public-kat',
    result: actual === expected ? 'pass' : 'fail',
  };
}

function qualificationSummary({ kind, exactVersionCandidate, publicProbes }) {
  const probeFailure = publicProbes.some((probe) => probe.result !== 'pass');
  const exactRuntimeMatched = kind === 'node' ? process.version === exactVersionCandidate : false;
  return {
    result: 'unsupported-for-release',
    reasons: [
      ...(probeFailure ? ['one-or-more-public-probes-failed'] : []),
      ...(kind === 'node' && !exactRuntimeMatched ? ['runtime-is-not-exact-node-24.19.0'] : []),
      'complete-operation-kat-error-resource-cancellation-evidence-absent',
      ...(kind === 'browser' ? [
        'clean-profile-build-identity-persistence-qualification-absent',
        'bundled-pq-kmac-hard-audit-predicate-open',
      ] : []),
    ],
  };
}

async function runNodeProbe() {
  const publicProbes = [sha3PublicKat(), ...await runWebCryptoPublicProbes(globalThis.crypto)];
  return {
    runtime: {
      kind: 'node',
      nodeVersion: process.version,
      opensslVersion: process.versions.openssl,
      platform: process.platform,
      architecture: process.arch,
    },
    unexpectedPageNetworkRequests: null,
    publicProbes,
    qualification: qualificationSummary({
      kind: 'node',
      exactVersionCandidate: 'v24.19.0',
      publicProbes,
    }),
  };
}

async function runBrowserProbe(browserName) {
  const playwright = await import('@playwright/test');
  const browser = await playwright[browserName].launch();
  try {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    const page = await context.newPage();
    let unexpectedPageNetworkRequests = 0;
    const harnessUrl = 'http://127.0.0.1/v3-provider-groundwork-probe';
    await page.route('**/*', async (route) => {
      if (route.request().url() === harnessUrl) {
        await route.fulfill({
          status: 200,
          contentType: 'text/html',
          body: '<!doctype html><meta charset="utf-8"><title>QV provider groundwork probe</title>',
        });
        return;
      }
      unexpectedPageNetworkRequests += 1;
      await route.abort();
    });
    await page.goto(harnessUrl);
    const publicProbes = await page.evaluate(runWebCryptoPublicProbes);
    const runtime = {
      kind: 'browser',
      browser: browserName,
      browserVersion: browser.version(),
      userAgent: await page.evaluate(() => navigator.userAgent),
      platform: await page.evaluate(() => navigator.platform),
      secureContext: await page.evaluate(() => isSecureContext),
      pageNetworkPolicy: 'locally-fulfilled-loopback-harness-abort-all-other-requests',
    };
    await context.close();
    return {
      runtime,
      unexpectedPageNetworkRequests,
      publicProbes,
      qualification: qualificationSummary({ kind: 'browser', publicProbes }),
    };
  } finally {
    await browser.close();
  }
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const matrixReport = await runV3ProviderMatrixCheck();
  const measured = options.runtime === 'browser'
    ? await runBrowserProbe(options.browser)
    : await runNodeProbe();
  const report = {
    format: 'quantum-vault-v3-provider-groundwork-probe-report/v1',
    status: 'ephemeral-observational-not-local-capability-report',
    measuredAt: new Date().toISOString(),
    matrixSummary: matrixReport,
    ...measured,
    claimLimits: [
      'API and version facts are hints only',
      'public KAT success does not qualify a provider or composition',
      'this report is not the M0-frozen LocalCapabilityReport',
      'this report is not content-addressed, persisted, or exported by default',
      'unsupported-for-release is distinct from malformed artifact input',
    ],
  };
  const json = `${JSON.stringify(report, null, 2)}\n`;
  if (options.out) {
    const outputPath = resolve(options.out);
    await mkdir(dirname(outputPath), { recursive: true });
    await writeFile(outputPath, json, { flag: 'wx' });
    console.error(`Wrote ephemeral V3 provider groundwork report to ${outputPath}`);
  } else {
    process.stdout.write(json);
  }
}

main().catch((error) => {
  console.error(`V3 provider candidate probe: FAIL: ${error.message}`);
  process.exit(1);
});
