import assert from 'node:assert/strict';
import test from 'node:test';
import { runV3NodeProviderSelfTest } from '../../scripts/provider-selftest.mjs';
import { runV3CryptoProviderBoundaryCheck } from '../../scripts/verify-crypto-provider-boundary.mjs';

test('V3 provider boundary verifier binds adapters to registries with zero enablement', async () => {
  const report = await runV3CryptoProviderBoundaryCheck();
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
  const report = await runV3NodeProviderSelfTest();
  assert.equal(report.enabledOperations, 0);
  if (process.version === 'v26.13.0') {
    assert.equal(report.status, 'passed-nonqualifying');
    assert.equal(report.passedTests, 13);
  } else {
    assert.equal(report.status, 'unsupported-exact-runtime-mismatch');
    assert.equal(report.passedTests, 0);
    await assert.rejects(
      () => runV3NodeProviderSelfTest({ requireExactNode: true }),
      /exact Node v26\.13\.0 provider plan is required/,
    );
  }
});
