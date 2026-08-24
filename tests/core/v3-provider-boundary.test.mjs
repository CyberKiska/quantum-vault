import assert from 'node:assert/strict';
import test from 'node:test';
import {
  V3_EXPLORATORY_PROVIDER_STATUS,
  defineExploratoryProviderDescriptor,
} from '../../src/core/crypto/v3/providers/contract.js';
import { runExploratoryCapabilityProbe } from '../../src/core/crypto/v3/providers/capability-probe.js';
import {
  V3_PROVIDER_ERROR_CODES,
  V3ProviderBoundaryError,
} from '../../src/core/crypto/v3/providers/errors.js';
import {
  createExploratoryProviderRegistry,
  resolveExploratoryProviderPlan,
} from '../../src/core/crypto/v3/providers/registry.js';

function descriptor(id, operationIds, runtimeKind = 'node') {
  return defineExploratoryProviderDescriptor({
    id,
    operationIds,
    runtimeKind,
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
}

async function observation(provider, supported = new Set(provider.operationIds)) {
  return runExploratoryCapabilityProbe({
    descriptor: provider,
    probeOperation: async ({ operationId }) => ({ supported: supported.has(operationId) }),
  });
}

test('exploratory descriptors expose no execution or enablement surface', () => {
  const value = descriptor('node-native-test', ['sha3-512-one-shot']);
  assert.deepEqual(value, {
    conformingBytesEnabled: false,
    format: 'quantum-vault-v3-exploratory-provider-descriptor/v1',
    id: 'node-native-test',
    operationIds: ['sha3-512-one-shot'],
    productionEligible: false,
    releaseEligible: false,
    runtimeKind: 'node',
    status: 'exploratory-disabled',
  });
  assert.equal(Object.hasOwn(value, 'execute'), false);
  assert.equal(Object.isFrozen(value), true);
  assert.equal(Object.isFrozen(value.operationIds), true);
});

test('descriptor validation rejects widening, aliases, and enabled status', () => {
  const invalid = [
    { id: 'node-native', operationIds: ['sha3-512-one-shot'], runtimeKind: 'node', status: 'enabled' },
    { id: 'Node-Native', operationIds: ['sha3-512-one-shot'], runtimeKind: 'node', status: 'exploratory-disabled' },
    { id: 'node-native', operationIds: ['z-op', 'a-op'], runtimeKind: 'node', status: 'exploratory-disabled' },
    { id: 'node-native', operationIds: ['a-op', 'a-op'], runtimeKind: 'node', status: 'exploratory-disabled' },
    { id: 'node-native', operationIds: [], runtimeKind: 'node', status: 'exploratory-disabled' },
    { id: 'node-native', operationIds: ['a-op'], runtimeKind: 'server', status: 'exploratory-disabled' },
    { id: 'node-native', operationIds: ['a-op'], runtimeKind: 'node', status: 'exploratory-disabled', execute() {} },
  ];
  for (const value of invalid) {
    assert.throws(
      () => defineExploratoryProviderDescriptor(value),
      (error) => error instanceof V3ProviderBoundaryError
        && error.code === V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT,
    );
  }
});

test('capability probes receive no secret input and remain ephemeral and nonqualifying', async () => {
  const value = descriptor('node-native-test', ['sha3-512-one-shot']);
  let received;
  const report = await runExploratoryCapabilityProbe({
    descriptor: value,
    probeOperation: async (input) => {
      received = input;
      return { supported: true };
    },
  });
  assert.deepEqual(Object.keys(received).sort(), ['operationId', 'providerId', 'signal']);
  assert.equal(received.operationId, 'sha3-512-one-shot');
  assert.equal(received.providerId, 'node-native-test');
  assert.equal(received.signal, undefined);
  assert.equal(report.status, 'observed-nonqualifying');
  assert.equal(report.operationResults[0].result, 'supported');
  assert.equal(report.operationResults[0].operationallyEnabled, false);
  assert.deepEqual(report.persistencePolicy, {
    contentAddressed: false,
    exportedByDefault: false,
    persistedByDefault: false,
  });
  assert.equal(report.productionEligible, false);
  assert.equal(report.releaseEligible, false);
  assert.equal(report.conformingBytesEnabled, false);
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.operationResults), true);
});

test('probe failures are normalized without reflecting provider diagnostics', async () => {
  const value = descriptor('node-native-test', ['sha3-512-one-shot']);
  const report = await runExploratoryCapabilityProbe({
    descriptor: value,
    probeOperation: async () => { throw new Error('private provider detail'); },
  });
  assert.equal(report.operationResults[0].result, 'unsupported');
  assert.equal(JSON.stringify(report).includes('private provider detail'), false);
  await assert.rejects(
    () => runExploratoryCapabilityProbe({
      descriptor: value,
      probeOperation: async () => ({ supported: true, output: new Uint8Array([1]) }),
    }),
    (error) => error.code === V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT,
  );
});

test('capability probe cancellation releases no partial observation', async () => {
  const value = descriptor('node-native-test', ['sha3-512-one-shot']);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    () => runExploratoryCapabilityProbe({
      descriptor: value,
      probeOperation: async () => ({ supported: true }),
      signal: controller.signal,
    }),
    (error) => error.code === V3_PROVIDER_ERROR_CODES.CANCELLED,
  );
});

test('whole-plan resolution is disabled even when every observation passes', async () => {
  const native = descriptor('node-native-test', ['sha3-512-one-shot']);
  const webcrypto = descriptor('node-webcrypto-test', ['aes-256-gcm-encrypt']);
  const registry = createExploratoryProviderRegistry([webcrypto, native]);
  const plan = resolveExploratoryProviderPlan({
    registry,
    requiredOperationIds: ['aes-256-gcm-encrypt', 'sha3-512-one-shot'],
    capabilityObservations: [await observation(native), await observation(webcrypto)],
  });
  assert.deepEqual(plan.assignments, [
    { operationId: 'aes-256-gcm-encrypt', providerId: 'node-webcrypto-test' },
    { operationId: 'sha3-512-one-shot', providerId: 'node-native-test' },
  ]);
  assert.equal(plan.status, 'resolved-disabled');
  assert.equal(plan.operationallyEnabled, false);
  assert.equal(plan.productionEligible, false);
  assert.equal(plan.releaseEligible, false);
  assert.equal(plan.conformingBytesEnabled, false);
  assert.equal(Object.isFrozen(plan.assignments[0]), true);
});

test('plan resolution returns no partial assignment and never chooses an ambiguous fallback', async () => {
  const first = descriptor('node-first', ['sha3-512-one-shot']);
  const second = descriptor('node-second', ['sha3-512-one-shot']);
  const missing = descriptor('node-webcrypto-test', ['aes-256-gcm-encrypt']);
  const registry = createExploratoryProviderRegistry([first, missing, second]);
  const plan = resolveExploratoryProviderPlan({
    registry,
    requiredOperationIds: ['aes-256-gcm-encrypt', 'sha3-512-one-shot'],
    capabilityObservations: [
      await observation(first),
      await observation(missing, new Set()),
      await observation(second),
    ],
  });
  assert.equal(plan.status, 'unsupported');
  assert.deepEqual(plan.assignments, []);
  assert.deepEqual(plan.issues, [
    'aes-256-gcm-encrypt:unsupported',
    'sha3-512-one-shot:ambiguous-provider-set',
  ]);
});

test('plan resolution rejects forged observation enablement and persistence claims', async () => {
  const provider = descriptor('node-native-test', ['sha3-512-one-shot']);
  const registry = createExploratoryProviderRegistry([provider]);
  const valid = await observation(provider);
  for (const mutate of [
    (report) => { report.operationResults[0].operationallyEnabled = true; },
    (report) => { report.persistencePolicy.persistedByDefault = true; },
    (report) => { report.operationResults[0].selfTestResult = 'failed'; },
    (report) => { report.extra = true; },
  ]) {
    const forged = structuredClone(valid);
    mutate(forged);
    assert.throws(
      () => resolveExploratoryProviderPlan({
        registry,
        requiredOperationIds: ['sha3-512-one-shot'],
        capabilityObservations: [forged],
      }),
      (error) => error.code === V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT,
    );
  }
});

test('provider registry rejects duplicate identities', () => {
  const first = descriptor('node-native-test', ['sha3-512-one-shot']);
  const second = descriptor('node-native-test', ['sha3-512-stream']);
  assert.throws(
    () => createExploratoryProviderRegistry([first, second]),
    (error) => error.code === V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT,
  );
});
