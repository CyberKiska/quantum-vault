import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildBrowserDigestBenchmarkBundle,
  parseDigestBenchmarkArguments,
  runNodeDigestBenchmark,
} from '../../scripts/benchmark-digest-profile.mjs';
import {
  createV3DigestBenchmarkConfiguration,
} from '../../src/core/crypto/v3/digest-benchmark.js';
import {
  V3_NODE_EXACT_RUNTIME,
} from '../../src/core/crypto/v3/providers/provider-test-helpers.js';

test('digest benchmark CLI arguments are closed and unambiguous', () => {
  assert.deepEqual(parseDigestBenchmarkArguments([]), {
    browser: 'chromium',
    mode: 'quick',
    out: null,
    runtime: 'node',
  });
  assert.deepEqual(
    parseDigestBenchmarkArguments([
      '--runtime=browser',
      '--browser=webkit',
      '--full',
      '--out=report.json',
    ]),
    {
      browser: 'webkit',
      mode: 'full',
      out: 'report.json',
      runtime: 'browser',
    },
  );
  for (const arguments_ of [
    ['--unknown'],
    ['--quick', '--full'],
    ['--runtime=node', '--runtime=node'],
    ['--runtime=node', '--browser=chromium'],
    ['--runtime=unknown'],
    ['--runtime=browser', '--browser=unknown'],
    ['--out='],
    [`--out=bad\0path`],
  ]) {
    assert.throws(() => parseDigestBenchmarkArguments(arguments_));
  }
});

test('browser digest benchmark bundle is self-contained and runtime-neutral', async () => {
  const bundle = await buildBrowserDigestBenchmarkBundle();
  const source = new TextDecoder().decode(bundle);
  assert(bundle.byteLength > 1024);
  assert.match(source, /runV3BrowserDigestProfileBenchmark/);
  assert.doesNotMatch(source, /node:crypto/);
  assert.doesNotMatch(source, /node:process/);
});

test('native digest benchmark requires the exact qualified Node runtime', async (context) => {
  if (process.version === V3_NODE_EXACT_RUNTIME) {
    const report = await runNodeDigestBenchmark(createV3DigestBenchmarkConfiguration('quick'));
    assert.equal(report.runtime.nodeVersion, V3_NODE_EXACT_RUNTIME);
    assert.equal(report.provider.providerId, 'node-native-26.13.0');
    assert.equal(report.runtime.packageManager, 'npm@11.20.0');
    assert.equal(report.maximumArtifact.fullMaximumMeasured, false);
    assert.equal(report.operationallyEnabled, false);
    assert.equal(report.productionEligible, false);
    assert.equal(report.releaseEligible, false);
    return;
  }
  context.diagnostic(`running fail-closed branch on ${process.version}`);
  await assert.rejects(
    () => runNodeDigestBenchmark(createV3DigestBenchmarkConfiguration('quick')),
    new RegExp(`exact Node ${V3_NODE_EXACT_RUNTIME.replaceAll('.', '\\.')} is required`),
  );
});
