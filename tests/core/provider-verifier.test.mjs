import assert from 'node:assert/strict';
import test from 'node:test';
import { runNodeProviderSelfTest } from '../../scripts/provider-selftest.mjs';
import { runCryptoProviderBoundaryCheck } from '../../scripts/verify-crypto-provider-boundary.mjs';

test('V3 provider boundary verifier binds adapters to registries with zero enablement', async () => {
  const report = await runCryptoProviderBoundaryCheck();
  assert.deepEqual(report, {
    browserPublicTests: 13,
    bundledAuditBlockedAdapters: 3,
    enabledOperations: 0,
    registeredAdapters: 6,
    requiredOperations: 13,
    sourceFileCount: 22,
    status: 'exploratory-disabled',
  });
});

test('live Node provider self-test is nonqualifying or fails closed on a non-pinned runtime', async () => {
  const report = await runNodeProviderSelfTest();
  assert.equal(report.enabledOperations, 0);
  if (process.version === 'v26.14.0') {
    assert.equal(report.status, 'passed-nonqualifying');
    assert.equal(report.passedTests, 13);
  } else {
    assert.equal(report.status, 'unsupported-exact-runtime-mismatch');
    assert.equal(report.passedTests, 0);
    await assert.rejects(
      () => runNodeProviderSelfTest({ requireExactNode: true }),
      /exact Node v26\.13\.0 provider plan is required/,
    );
  }
});
