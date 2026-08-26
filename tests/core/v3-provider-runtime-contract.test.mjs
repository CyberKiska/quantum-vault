import assert from 'node:assert/strict';
import test from 'node:test';
import {
  V3_EXPLORATORY_PROVIDER_STATUS,
  defineExploratoryProviderDescriptor,
} from '../../src/core/crypto/v3/providers/contract.js';
import {
  V3_PROVIDER_ERROR_CODES,
  V3ProviderBoundaryError,
  normalizeV3ProviderOperationFailure,
} from '../../src/core/crypto/v3/providers/errors.js';
import {
  assertExploratoryRuntimeAdapter,
  defineExploratoryRuntimeAdapter,
} from '../../src/core/crypto/v3/providers/runtime-adapter.js';
import {
  V3_PROVIDER_PUBLIC_TEST_VECTORS,
  bytesFromProviderTestHex,
  hexFromProviderTestBytes,
} from '../../src/core/crypto/v3/providers/public-test-vectors.js';

function descriptor(operationIds = ['sha3-512-one-shot']) {
  return defineExploratoryProviderDescriptor({
    id: 'node-native-test',
    operationIds,
    runtimeKind: 'node',
    status: V3_EXPLORATORY_PROVIDER_STATUS,
  });
}

function runtimeAdapter() {
  return defineExploratoryRuntimeAdapter({
    descriptor: descriptor(),
    publicTests: [{
      id: 'sha3-512-fips202-empty',
      operationId: 'sha3-512-one-shot',
      async run() {
        return {
          evidence: ['fips-202-empty-kat'],
          id: 'sha3-512-fips202-empty',
          operationId: 'sha3-512-one-shot',
          result: 'passed',
        };
      },
    }],
  });
}

test('runtime adapters expose only public tests and a capability probe while remaining disabled', async () => {
  const adapter = runtimeAdapter();
  assertExploratoryRuntimeAdapter(adapter);
  assert.deepEqual(Object.keys(adapter).sort(), [
    'descriptor', 'executePublicTest', 'format', 'probeOperation', 'publicTestIds', 'status',
  ]);
  assert.equal(adapter.status, 'exploratory-disabled');
  assert.equal(Object.hasOwn(adapter, 'execute'), false);
  assert.deepEqual(await adapter.probeOperation({
    operationId: 'sha3-512-one-shot',
    providerId: 'node-native-test',
    signal: undefined,
  }), { supported: true });
  assert.deepEqual(await adapter.executePublicTest({
    operationId: 'sha3-512-one-shot',
    providerId: 'node-native-test',
    signal: undefined,
  }), {
    evidence: ['fips-202-empty-kat'],
    id: 'sha3-512-fips202-empty',
    operationId: 'sha3-512-one-shot',
    result: 'passed',
  });
});

test('runtime adapter definitions require exactly one closed public test per declared operation', () => {
  for (const publicTests of [
    [],
    [{ id: 'wrong', operationId: 'unknown', run() {} }],
    [
      { id: 'duplicate', operationId: 'sha3-512-one-shot', run() {} },
      { id: 'duplicate', operationId: 'sha3-512-one-shot', run() {} },
    ],
  ]) {
    assert.throws(
      () => defineExploratoryRuntimeAdapter({ descriptor: descriptor(), publicTests }),
      (error) => error.code === V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT,
    );
  }
});

test('runtime adapter cancellation and provider failures release no partial test result or provider detail', async () => {
  const cancelled = new AbortController();
  cancelled.abort();
  await assert.rejects(
    () => runtimeAdapter().executePublicTest({
      operationId: 'sha3-512-one-shot',
      providerId: 'node-native-test',
      signal: cancelled.signal,
    }),
    (error) => error.code === V3_PROVIDER_ERROR_CODES.CANCELLED,
  );
  const adapter = defineExploratoryRuntimeAdapter({
    descriptor: descriptor(),
    publicTests: [{
      id: 'sha3-512-fips202-empty',
      operationId: 'sha3-512-one-shot',
      async run() { throw new Error('provider-private-detail'); },
    }],
  });
  await assert.rejects(
    () => adapter.executePublicTest({
      operationId: 'sha3-512-one-shot',
      providerId: 'node-native-test',
      signal: undefined,
    }),
    (error) => error instanceof V3ProviderBoundaryError
      && error.code === V3_PROVIDER_ERROR_CODES.OPERATION_FAILED
      && !error.message.includes('provider-private-detail'),
  );
  assert.deepEqual(await adapter.probeOperation({
    operationId: 'sha3-512-one-shot',
    providerId: 'node-native-test',
    signal: undefined,
  }), { supported: false });

  const cancelledDuringProviderWork = new AbortController();
  const abortingAdapter = defineExploratoryRuntimeAdapter({
    descriptor: descriptor(),
    publicTests: [{
      id: 'sha3-512-fips202-empty',
      operationId: 'sha3-512-one-shot',
      async run() {
        cancelledDuringProviderWork.abort();
        return {
          evidence: ['must-not-be-released'],
          id: 'sha3-512-fips202-empty',
          operationId: 'sha3-512-one-shot',
          result: 'passed',
        };
      },
    }],
  });
  await assert.rejects(
    () => abortingAdapter.executePublicTest({
      operationId: 'sha3-512-one-shot',
      providerId: 'node-native-test',
      signal: cancelledDuringProviderWork.signal,
    }),
    (error) => error.code === V3_PROVIDER_ERROR_CODES.CANCELLED
      && !error.message.includes('must-not-be-released'),
  );
});

test('operation errors distinguish invalid, authentication, integrity, operational, and unsupported lanes', () => {
  assert.deepEqual(Object.values(V3_PROVIDER_ERROR_CODES).sort(), [
    'provider-authentication-failed',
    'provider-cancelled',
    'provider-contract-invalid',
    'provider-input-invalid',
    'provider-key-wrap-integrity-failed',
    'provider-operation-failed',
    'provider-probe-failed',
    'provider-unsupported',
  ]);
  const normalized = normalizeV3ProviderOperationFailure(new Error('secret'));
  assert.equal(normalized.code, V3_PROVIDER_ERROR_CODES.OPERATION_FAILED);
  assert.equal(normalized.message.includes('secret'), false);
});

test('public provider vectors are frozen and strict hex helpers preserve exact bytes', () => {
  assert.equal(Object.isFrozen(V3_PROVIDER_PUBLIC_TEST_VECTORS), true);
  assert.equal(Object.isFrozen(V3_PROVIDER_PUBLIC_TEST_VECTORS.kmac), true);
  const bytes = bytesFromProviderTestHex('0001feff');
  assert.equal(hexFromProviderTestBytes(bytes), '0001feff');
  for (const invalid of ['0', 'AA', '0g', null]) {
    assert.throws(() => bytesFromProviderTestHex(invalid));
  }
});
