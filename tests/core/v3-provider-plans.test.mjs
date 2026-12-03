import assert from 'node:assert/strict';
import * as nodeCrypto from 'node:crypto';
import test from 'node:test';
import {
  buildBrowserV3ExploratoryPlan,
  runBrowserV3ExploratoryPublicSelfTest,
} from '../../src/core/crypto/v3/providers/browser-v3-plan.js';
import { bindExploratoryPlanToImplementationManifest } from '../../src/core/crypto/v3/providers/implementation-manifest-binding.js';
import {
  createV3LocalCapabilityReport,
  parseV3LocalCapabilityReport,
  serializeV3LocalCapabilityReport,
} from '../../src/core/crypto/v3/providers/local-capability-report.js';
import {
  V3_NODE_API_PUBLIC_TEST_OPERATION_IDS,
  buildNodeV3ApiPublicTestPlan,
  buildNodeV3ExploratoryPlan,
  buildNodeV3SymmetricExploratoryPlan,
  runNodeV3ApiPublicSelfTest,
  runNodeV3ExploratoryPublicSelfTest,
} from '../../src/core/crypto/v3/providers/node-v3-plan.js';
import { executeExploratoryProviderPublicTestPlan } from '../../src/core/crypto/v3/providers/public-test-plan.js';

test('browser V3 plan resolves the whole suite before public tests and stays disabled', async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  assert.equal(resolved.plan.status, 'resolved-disabled');
  assert.equal(resolved.plan.assignments.length, 13);
  assert.equal(resolved.plan.operationallyEnabled, false);
  assert.equal(resolved.plan.productionEligible, false);
  assert.equal(resolved.plan.releaseEligible, false);
  assert.equal(resolved.plan.conformingBytesEnabled, false);
  const report = await executeExploratoryProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
  });
  assert.equal(report.status, 'passed-nonqualifying');
  assert.equal(report.results.length, 13);
  assert.equal(report.results.every((result) => result.result === 'passed'), true);
});

test('complete Node V3 plan resolves only on the exact runtime with seed expansion', async () => {
  const runtimeOptions = {
    cryptoModule: nodeCrypto,
    runtimeCrypto: nodeCrypto.webcrypto,
  };
  const resolved = await buildNodeV3ExploratoryPlan(runtimeOptions);
  if (process.version === 'v26.14.0') {
    assert.equal(resolved.plan.status, 'resolved-disabled');
    assert.equal(resolved.plan.assignments.length, 13);
    assert.deepEqual(resolved.plan.issues, []);
  } else {
    assert.equal(resolved.plan.status, 'unsupported');
    assert.deepEqual(resolved.plan.assignments, []);
    const report = await runNodeV3ExploratoryPublicSelfTest(runtimeOptions);
    assert.equal(report.status, 'unsupported');
    assert.equal(report.results.length, 0);
  }
});

test('symmetric Node plan resolves and tests without any lattice API', async (t) => {
  if (process.version !== 'v26.14.0') return t.skip('exact Node v26.14.0 required');
  let asymmetricTouches = 0;
  const cryptoModule = new Proxy({ createHash: nodeCrypto.createHash }, {
    get(target, name) {
      if (['encapsulate', 'decapsulate', 'createPrivateKey', 'createPublicKey', 'sign', 'verify'].includes(name)) {
        asymmetricTouches += 1;
        throw new Error('asymmetric API disabled');
      }
      return target[name];
    },
  });
  const resolved = await buildNodeV3SymmetricExploratoryPlan({
    cryptoModule,
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  assert.equal(asymmetricTouches, 0);
  assert.equal(resolved.plan.status, 'resolved-disabled');
  assert.equal(resolved.plan.assignments.length, 9);
  assert.equal(resolved.capabilityObservations.flatMap((observation) => observation.operationResults)
    .some(({ operationId }) => operationId.startsWith('ml-kem-') || operationId.includes('dsa')), false);
  const report = await executeExploratoryProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
  });
  assert.equal(report.status, 'passed-nonqualifying');
  assert.equal(report.results.length, 9);
});

test('exact Node API KAT lane includes deterministic seed expansion without enablement', async (t) => {
  if (process.version !== 'v26.14.0') return t.skip('exact Node v26.14.0 required');
  assert.equal(V3_NODE_API_PUBLIC_TEST_OPERATION_IDS.length, 13);
  assert.equal(V3_NODE_API_PUBLIC_TEST_OPERATION_IDS.includes('ml-kem-1024-seed-expand'), true);
  const runtimeOptions = {
    cryptoModule: nodeCrypto,
    runtimeCrypto: nodeCrypto.webcrypto,
  };
  const resolved = await buildNodeV3ApiPublicTestPlan(runtimeOptions);
  assert.equal(resolved.plan.status, 'resolved-disabled');
  assert.equal(resolved.plan.assignments.length, 13);
  const report = await runNodeV3ApiPublicSelfTest(runtimeOptions);
  assert.equal(report.status, 'passed-nonqualifying');
  assert.equal(report.results.length, 13);
  assert.equal(report.results.some(({ operationId }) => operationId === 'ml-kem-1024-seed-expand'), true);
  assert.equal(report.conformingBytesEnabled, false);
  assert.equal(report.operationallyEnabled, false);
  assert.equal(report.productionEligible, false);
  assert.equal(report.releaseEligible, false);
});

test('public-test plan never falls back after the selected provider fails', async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const selected = resolved.plan.assignments[0];
  let selectedCalls = 0;
  let otherCalls = 0;
  const adapters = resolved.adapters.map((adapter) => {
    if (adapter.descriptor.id === selected.providerId) {
      return Object.freeze({
        ...adapter,
        async executePublicTest(input) {
          selectedCalls += 1;
          if (input.operationId === selected.operationId) throw new Error('injected operational failure');
          return adapter.executePublicTest(input);
        },
      });
    }
    return Object.freeze({
      ...adapter,
      async executePublicTest(input) {
        otherCalls += 1;
        return adapter.executePublicTest(input);
      },
    });
  });
  await assert.rejects(
    () => executeExploratoryProviderPublicTestPlan({ adapters, plan: resolved.plan }),
    (error) => error.code === 'provider-operation-failed'
      && !error.message.includes('injected operational failure'),
  );
  assert.equal(selectedCalls, 1);
  assert.equal(otherCalls, 0);
});

test('ephemeral LocalCapabilityReport round-trips strict JSON without becoming release evidence', async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const report = createV3LocalCapabilityReport({
    capabilityObservations: resolved.capabilityObservations,
    generatedAt: '2026-08-26T00:00:00.000Z',
    runtime: { kind: 'browser', name: 'test-browser', version: '1.0.0' },
  });
  assert.equal(report.status, 'complete');
  assert.equal(report.operationResults.length, 17);
  assert.deepEqual(report.persistencePolicy, {
    contentAddressed: false,
    exportedByDefault: false,
    persistedByDefault: false,
  });
  assert.equal(Object.isFrozen(report), true);
  const serialized = serializeV3LocalCapabilityReport(report);
  const parsed = parseV3LocalCapabilityReport(serialized);
  assert.equal(JSON.stringify(parsed), JSON.stringify(report));
  assert.equal(Object.getPrototypeOf(parsed), null);
  assert.deepEqual(serializeV3LocalCapabilityReport(parsed), serialized);
  const forged = structuredClone(report);
  forged.persistencePolicy.persistedByDefault = true;
  assert.throws(() => parseV3LocalCapabilityReport(new TextEncoder().encode(JSON.stringify(forged))));
});

test('ImplementationManifest provider rows must exactly match the disabled plan and cannot be replaced by local facts', async () => {
  const resolved = await buildBrowserV3ExploratoryPlan({ runtimeCrypto: nodeCrypto.webcrypto });
  const target = 'browser-production-bundle';
  const cryptoProviders = resolved.plan.assignments.map(({ operationId, providerId }) => ({
    binaryRef: null,
    configurationRef: null,
    implementationVersion: '0.0.0-exploratory',
    operationId,
    providerId,
    sourceRef: { objectType: 'build-artifact' },
    target,
  }));
  const manifest = {
    cryptoProviders,
    generation: 3,
    manifestProfile: 'QV-IMPLEMENTATION-MANIFEST-CANDIDATE-v1',
    objectType: 'implementation-manifest',
  };
  assert.deepEqual(bindExploratoryPlanToImplementationManifest({ manifest, plan: resolved.plan, target }), {
    conformingBytesEnabled: false,
    operationCount: 13,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'matched-disabled',
    target,
  });
  const substituted = structuredClone(manifest);
  substituted.cryptoProviders[0].providerId = 'local-capability-report';
  assert.throws(() => bindExploratoryPlanToImplementationManifest({
    manifest: substituted,
    plan: resolved.plan,
    target,
  }));
});

test('browser and exact-API Node public self-test reports never claim enablement', async () => {
  const browser = await runBrowserV3ExploratoryPublicSelfTest({ runtimeCrypto: nodeCrypto.webcrypto });
  const node = await runNodeV3ExploratoryPublicSelfTest({
    cryptoModule: nodeCrypto,
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  assert.equal(browser.status, 'passed-nonqualifying');
  assert.equal(browser.results.length, 13);
  if (process.version === 'v26.14.0') {
    assert.equal(node.status, 'passed-nonqualifying');
    assert.equal(node.results.length, 13);
  } else {
    assert.equal(node.status, 'unsupported');
    assert.equal(node.results.length, 0);
  }
  for (const report of [browser, node]) {
    assert.equal(report.operationallyEnabled, false);
    assert.equal(report.productionEligible, false);
    assert.equal(report.releaseEligible, false);
    assert.equal(report.conformingBytesEnabled, false);
  }
});
