import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { runWebCryptoPublicProbes } from './lib/v3-provider-public-probes.mjs';
import { runV3ProviderMatrixCheck } from './verify-v3-provider-matrix.mjs';

export const OPENSSL_PUBLIC_VECTORS = Object.freeze({
  sha3Empty: 'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  kmacKeyHex: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
  kmacMessageHex: '00010203',
  kmacCustomization: 'My Tagged Application',
  kmacL64: '2820be6ada810d2d',
  kmacL256: 'f2d95c33c9a201eb10c524b9084b4bacae0092f869122df7d7870b92c842e05b',
  kmacNistL512: '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd',
});

export const OPENSSL_PUBLIC_VECTOR_PROVENANCE = Object.freeze({
  kmacNistL512: 'NIST SP 800-185 KMAC256 sample 4',
  kmacL64: 'QV-derived fixed-output fixture independently reproduced with OpenSSL and @noble/hashes; not an official NIST vector',
  kmacL256: 'QV-derived fixed-output fixture independently reproduced with OpenSSL and @noble/hashes; not an official NIST vector',
});

const OPENSSL_PROBE_TIMEOUT_MS = 10_000;

export function parseArguments(args) {
  const options = { runtime: 'node', browser: 'chromium', out: null };
  for (const argument of args) {
    if (argument.startsWith('--runtime=')) options.runtime = argument.slice('--runtime='.length);
    else if (argument.startsWith('--browser=')) options.browser = argument.slice('--browser='.length);
    else if (argument.startsWith('--out=')) options.out = argument.slice('--out='.length);
    else throw new Error(`unknown argument ${argument}`);
  }
  if (!['browser', 'node', 'openssl'].includes(options.runtime)) throw new Error(`unsupported runtime ${options.runtime}`);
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
      ...(kind === 'node' && !exactRuntimeMatched ? ['runtime-is-not-exact-node-26.13.0'] : []),
      ...(kind === 'openssl' ? [
        'openssl-runtime-candidate-is-unpinned-and-unselected',
        'complete-openssl-operation-and-cross-provider-corpus-absent',
      ] : []),
      'complete-operation-kat-error-resource-cancellation-evidence-absent',
      ...(kind === 'browser' ? [
        'clean-profile-build-identity-persistence-qualification-absent',
        'bundled-pq-kmac-hard-audit-predicate-open',
      ] : []),
    ],
  };
}

function runOpenSslCommand(args, input, runner) {
  const result = runner('openssl', args, {
    input,
    encoding: null,
    maxBuffer: 1024 * 1024,
    timeout: OPENSSL_PROBE_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  if (result.error) return { ok: false, reason: 'openssl-command-unavailable', bytes: new Uint8Array() };
  if (result.status !== 0) return { ok: false, reason: 'openssl-command-failed', bytes: new Uint8Array() };
  return { ok: true, reason: null, bytes: new Uint8Array(result.stdout || []) };
}

function publicOutputProbe(id, commandResult, expectedHex) {
  const actualHex = Buffer.from(commandResult.bytes).toString('hex').toLowerCase();
  return {
    id,
    result: commandResult.ok && actualHex === expectedHex ? 'pass' : 'fail',
    ...(commandResult.ok ? {} : { reason: commandResult.reason }),
  };
}

export function runOpenSslPublicProbes(runner = spawnSync) {
  const versionResult = runner('openssl', ['version'], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024,
    timeout: OPENSSL_PROBE_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  const versionOutput = !versionResult.error && versionResult.status === 0
    ? String(versionResult.stdout || '').trim()
    : '';
  const versionMatch = /^OpenSSL\s+(\d+\.\d+\.\d+)/.exec(versionOutput);
  const message = Buffer.from(OPENSSL_PUBLIC_VECTORS.kmacMessageHex, 'hex');
  const commonKmacArgs = [
    'mac',
    '-binary',
    '-macopt', `hexkey:${OPENSSL_PUBLIC_VECTORS.kmacKeyHex}`,
    '-macopt', `custom:${OPENSSL_PUBLIC_VECTORS.kmacCustomization}`,
  ];
  const sha3 = runOpenSslCommand(['dgst', '-sha3-512', '-binary'], new Uint8Array(), runner);
  const kmac64 = runOpenSslCommand([...commonKmacArgs, '-macopt', 'size:8', '-macopt', 'xof:0', 'KMAC256'], message, runner);
  const kmac256 = runOpenSslCommand([...commonKmacArgs, '-macopt', 'size:32', '-macopt', 'xof:0', 'KMAC256'], message, runner);
  const kmac512 = runOpenSslCommand([...commonKmacArgs, '-macopt', 'size:64', '-macopt', 'xof:0', 'KMAC256'], message, runner);
  const kmac64Hex = Buffer.from(kmac64.bytes).toString('hex').toLowerCase();
  const kmac256Hex = Buffer.from(kmac256.bytes).toString('hex').toLowerCase();
  const kmac512Hex = Buffer.from(kmac512.bytes).toString('hex').toLowerCase();
  const publicProbes = [
    publicOutputProbe('openssl-kmac256-l256-public-fixed-output', kmac256, OPENSSL_PUBLIC_VECTORS.kmacL256),
    publicOutputProbe('openssl-kmac256-l64-public-fixed-output', kmac64, OPENSSL_PUBLIC_VECTORS.kmacL64),
    {
      id: 'openssl-kmac256-public-non-prefix',
      result: kmac64.ok && kmac256.ok && kmac512.ok
        && !kmac512Hex.startsWith(kmac64Hex)
        && !kmac512Hex.startsWith(kmac256Hex)
        && !kmac256Hex.startsWith(kmac64Hex)
        ? 'pass'
        : 'fail',
    },
    publicOutputProbe('openssl-kmac256-sp800-185-sample-4-public-kat', kmac512, OPENSSL_PUBLIC_VECTORS.kmacNistL512),
    publicOutputProbe('openssl-sha3-512-fips202-empty-public-kat', sha3, OPENSSL_PUBLIC_VECTORS.sha3Empty),
  ];
  return {
    runtime: {
      kind: 'openssl',
      implementation: versionMatch ? 'OpenSSL' : 'unknown',
      version: versionMatch?.[1] || null,
      versionHintOnly: true,
      platform: process.platform,
      architecture: process.arch,
    },
    unexpectedPageNetworkRequests: null,
    publicProbes,
    publicVectorProvenance: OPENSSL_PUBLIC_VECTOR_PROVENANCE,
    qualification: qualificationSummary({ kind: 'openssl', publicProbes }),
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
      exactVersionCandidate: 'v26.13.0',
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
    : options.runtime === 'openssl'
      ? runOpenSslPublicProbes()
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

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 provider candidate probe: FAIL: ${error.message}`);
    process.exit(1);
  });
}
