import * as nodeCrypto from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import {
  V3_DIGEST_BENCHMARK_BROWSER_NETWORK_POLICY,
  createV3DigestBenchmarkConfiguration,
  runV3DigestProfileBenchmark,
} from '../src/core/crypto/v3/digest-benchmark.js';
import {
  createNodeNativeExploratoryDigestProvider,
} from '../src/core/crypto/v3/providers/node-native.js';
import {
  buildNodeV3ApiPublicTestPlan,
} from '../src/core/crypto/v3/providers/node-v3-plan.js';
import {
  executeExploratoryProviderPublicTestPlan,
} from '../src/core/crypto/v3/providers/public-test-plan.js';
import { V3_NODE_EXACT_RUNTIME } from '../src/core/crypto/v3/providers/provider-test-helpers.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BROWSER_ENTRY = resolve(
  ROOT,
  'src/core/crypto/v3/browser-digest-benchmark-entry.js',
);
const BROWSER_NAMES = Object.freeze(['chromium', 'firefox', 'webkit']);

export function parseDigestBenchmarkArguments(args) {
  const options = { browser: 'chromium', mode: 'quick', out: null, runtime: 'node' };
  const supplied = new Set();
  for (const argument of args) {
    let option;
    if (argument === '--quick' || argument === '--full') option = 'mode';
    else if (argument.startsWith('--runtime=')) option = 'runtime';
    else if (argument.startsWith('--browser=')) option = 'browser';
    else if (argument.startsWith('--out=')) option = 'out';
    else throw new Error(`unknown argument ${argument}`);
    if (supplied.has(option)) throw new Error(`duplicate ${option} argument`);
    supplied.add(option);
    if (argument === '--quick') options.mode = 'quick';
    else if (argument === '--full') options.mode = 'full';
    else if (option === 'runtime') options.runtime = argument.slice('--runtime='.length);
    else if (option === 'browser') options.browser = argument.slice('--browser='.length);
    else options.out = argument.slice('--out='.length);
  }
  if (!['browser', 'node'].includes(options.runtime)) throw new Error(`unsupported runtime ${options.runtime}`);
  if (!BROWSER_NAMES.includes(options.browser)) throw new Error(`unsupported browser ${options.browser}`);
  if (supplied.has('browser') && options.runtime !== 'browser') {
    throw new Error('browser selection requires --runtime=browser');
  }
  if (options.out !== null && (options.out.length < 1 || options.out.length > 4096
    || options.out.includes('\0'))) {
    throw new Error('output path is invalid');
  }
  return Object.freeze(options);
}

async function pinnedPackageManager() {
  const packageJson = JSON.parse(await readFile(resolve(ROOT, 'package.json'), 'utf8'));
  const value = String(packageJson.packageManager || '');
  if (!/^npm@\d+\.\d+\.\d+$/.test(value)) {
    throw new Error('package.json does not pin an exact npm package manager');
  }
  return value;
}

async function assertProviderSelfTest(resolved, label) {
  const selfTest = await executeExploratoryProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
  });
  if (selfTest.status !== 'passed-nonqualifying'
    || selfTest.results.some((result) => result.result !== 'passed')) {
    throw new Error(`${label} provider self-test did not pass nonqualifying`);
  }
}

export async function runNodeDigestBenchmark(configuration) {
  if (process.version !== V3_NODE_EXACT_RUNTIME) {
    throw new Error(`exact Node ${V3_NODE_EXACT_RUNTIME} is required for the native digest benchmark`);
  }
  // The native Node API cannot export the raw FIPS 203 seed-expanded key
  // representation, so the complete 13-operation plan must remain
  // unsupported. The digest benchmark uses the explicitly bounded 12-
  // operation Node API lane and still self-tests that entire lane before
  // selecting its SHA3-512 assignments.
  const resolved = await buildNodeV3ApiPublicTestPlan({
    cryptoModule: nodeCrypto,
    runtimeCrypto: nodeCrypto.webcrypto,
    runtimeVersion: process.version,
  });
  if (resolved.plan.status !== 'resolved-disabled') {
    throw new Error('exact Node digest provider plan did not resolve disabled');
  }
  await assertProviderSelfTest(resolved, 'Node');
  const digestProvider = createNodeNativeExploratoryDigestProvider({
    cryptoModule: nodeCrypto,
    resolved,
    runtimeVersion: process.version,
  });
  return runV3DigestProfileBenchmark({
    configuration,
    digestProvider,
    runtime: {
      architecture: process.arch,
      kind: 'node',
      nodeVersion: process.version,
      opensslVersion: process.versions.openssl,
      packageManager: await pinnedPackageManager(),
      platform: process.platform,
    },
  });
}

export async function buildBrowserDigestBenchmarkBundle() {
  const result = await build({
    bundle: true,
    entryPoints: [BROWSER_ENTRY],
    format: 'esm',
    legalComments: 'none',
    minify: true,
    platform: 'browser',
    sourcemap: false,
    target: ['es2022'],
    write: false,
  });
  if (result.outputFiles?.length !== 1) throw new Error('browser benchmark bundle is incomplete');
  return new Uint8Array(result.outputFiles[0].contents);
}

export async function runBrowserDigestBenchmark(configuration, browserName) {
  if (!BROWSER_NAMES.includes(browserName)) throw new Error(`unsupported browser ${browserName}`);
  const [{ [browserName]: browserType }, bundle] = await Promise.all([
    import('@playwright/test'),
    buildBrowserDigestBenchmarkBundle(),
  ]);
  const browser = await browserType.launch();
  const harnessUrl = 'http://127.0.0.1/qv-v3-digest-benchmark/index.html';
  const bundleUrl = 'http://127.0.0.1/qv-v3-digest-benchmark/benchmark.js';
  let unexpectedNetworkRequests = 0;
  try {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    const page = await context.newPage();
    await page.route('**/*', async (route) => {
      const url = route.request().url();
      if (url === harnessUrl) {
        await route.fulfill({
          body: '<!doctype html><meta charset="utf-8"><title>QV V3 digest benchmark</title>',
          contentType: 'text/html; charset=utf-8',
          status: 200,
        });
        return;
      }
      if (url === bundleUrl) {
        await route.fulfill({
          body: Buffer.from(bundle),
          contentType: 'text/javascript; charset=utf-8',
          status: 200,
        });
        return;
      }
      unexpectedNetworkRequests += 1;
      await route.abort();
    });
    await page.goto(harnessUrl);
    const browserVersion = browser.version();
    const runtime = await page.evaluate(({ networkPolicy, selectedBrowser, version }) => ({
      browser: selectedBrowser,
      browserVersion: version,
      kind: 'browser',
      networkPolicy,
      networkRequests: 0,
      platform: navigator.platform,
      secureContext: isSecureContext,
      userAgent: navigator.userAgent,
    }), {
      networkPolicy: V3_DIGEST_BENCHMARK_BROWSER_NETWORK_POLICY,
      selectedBrowser: browserName,
      version: browserVersion,
    });
    const report = await page.evaluate(async ({ benchmarkConfiguration, benchmarkRuntime }) => {
      const entry = await import(new URL('benchmark.js', document.baseURI).href);
      return entry.runV3BrowserDigestProfileBenchmark({
        configuration: benchmarkConfiguration,
        runtime: benchmarkRuntime,
      });
    }, { benchmarkConfiguration: configuration, benchmarkRuntime: runtime });
    if (unexpectedNetworkRequests !== 0) {
      throw new Error('browser digest benchmark attempted unexpected network access');
    }
    await context.close();
    return report;
  } finally {
    await browser.close();
  }
}

async function main() {
  const options = parseDigestBenchmarkArguments(process.argv.slice(2));
  const configuration = createV3DigestBenchmarkConfiguration(options.mode);
  const report = options.runtime === 'browser'
    ? await runBrowserDigestBenchmark(configuration, options.browser)
    : await runNodeDigestBenchmark(configuration);
  const serialized = `${JSON.stringify(report, null, 2)}\n`;
  if (options.out === null) {
    process.stdout.write(serialized);
    return;
  }
  const outputPath = resolve(options.out);
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, serialized, { flag: 'wx' });
  process.stderr.write(`Wrote ephemeral nonqualifying digest benchmark to ${outputPath}\n`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    process.stderr.write(`V3 digest benchmark: FAIL: ${error?.message || 'unknown error'}\n`);
    process.exitCode = 1;
  });
}
