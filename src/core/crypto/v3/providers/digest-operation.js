import { sha3_512 } from '@noble/hashes/sha3.js';
import { assertExploratoryProviderDescriptor } from './contract.js';
import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
  normalizeV3ProviderOperationFailure,
} from './errors.js';
import { V3_BROWSER_BUNDLED_PROVIDER_IDS } from './browser-bundled.js';
import { V3_NODE_NATIVE_PROVIDER_ID } from './node-native.js';
import { V3_EXPLORATORY_PROVIDER_PLAN_FORMAT } from './registry.js';
import { assertExploratoryRuntimeAdapter } from './runtime-adapter.js';
import { V3_NODE_EXACT_RUNTIME } from './provider-test-helpers.js';

export const V3_EXPLORATORY_DIGEST_PROVIDER_FORMAT =
  'quantum-vault-v3-exploratory-digest-provider/v1';
export const V3_SHA3_512_OUTPUT_BYTES = 64;
export const V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES = 16 * 1024 * 1024;
export const V3_SHA3_512_STREAM_MAXIMUM_BYTES = 64n * 1024n * 1024n * 1024n;
export const V3_SHA3_512_UPDATE_MAXIMUM_BYTES = 1024 * 1024;

const DIGEST_OPERATION_IDS = Object.freeze([
  'sha3-512-one-shot',
  'sha3-512-stream',
]);

function fail(code) {
  throw createV3ProviderBoundaryError(code);
}

function assertNotCancelled(signal) {
  if (signal?.aborted === true) fail(V3_PROVIDER_ERROR_CODES.CANCELLED);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
}

function copyDigestOutput(output) {
  if (!(output instanceof Uint8Array) || output.byteLength !== V3_SHA3_512_OUTPUT_BYTES) {
    fail(V3_PROVIDER_ERROR_CODES.OPERATION_FAILED);
  }
  return new Uint8Array(output);
}

function assertResolvedDigestProvider(resolved, expectedProviderId) {
  exactKeys(resolved, [
    'adapters',
    'capabilityObservations',
    'plan',
    'registry',
    'requiredOperationIds',
  ]);
  const { plan } = resolved;
  if (plan?.format !== V3_EXPLORATORY_PROVIDER_PLAN_FORMAT
    || plan.status !== 'resolved-disabled'
    || plan.operationallyEnabled !== false
    || plan.productionEligible !== false
    || plan.releaseEligible !== false
    || plan.conformingBytesEnabled !== false) {
    fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  if (!Array.isArray(resolved.adapters)) fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  const adapter = resolved.adapters.find(
    (candidate) => candidate?.descriptor?.id === expectedProviderId,
  );
  if (!adapter) fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  assertExploratoryRuntimeAdapter(adapter);
  for (const operationId of DIGEST_OPERATION_IDS) {
    const assignment = plan.assignments.find((entry) => entry.operationId === operationId);
    if (assignment?.providerId !== expectedProviderId) {
      fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }
  }
  assertExploratoryProviderDescriptor(adapter.descriptor);
  return adapter.descriptor;
}

function defineExploratoryDigestProvider({ descriptor, digestOneShot, createDigestState }) {
  assertExploratoryProviderDescriptor(descriptor);
  if (!DIGEST_OPERATION_IDS.every((operationId) => descriptor.operationIds.includes(operationId))
    || typeof digestOneShot !== 'function'
    || typeof createDigestState !== 'function') {
    fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }

  function oneShot(bytes, { signal } = {}) {
    if (!(bytes instanceof Uint8Array)
      || bytes.byteLength > V3_SHA3_512_ONE_SHOT_MAXIMUM_BYTES) {
      fail(V3_PROVIDER_ERROR_CODES.INVALID_INPUT);
    }
    assertNotCancelled(signal);
    try {
      const output = copyDigestOutput(digestOneShot(bytes));
      assertNotCancelled(signal);
      return output;
    } catch (error) {
      throw normalizeV3ProviderOperationFailure(error);
    }
  }

  function createStream({ signal } = {}) {
    assertNotCancelled(signal);
    let state;
    try {
      state = createDigestState();
    } catch (error) {
      throw normalizeV3ProviderOperationFailure(error);
    }
    if (!state || typeof state.update !== 'function' || typeof state.digest !== 'function') {
      fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }
    let finalized = false;
    let totalBytes = 0n;

    function assertOpen() {
      if (finalized) fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }

    function update(bytes) {
      assertOpen();
      if (!(bytes instanceof Uint8Array)
        || bytes.byteLength > V3_SHA3_512_UPDATE_MAXIMUM_BYTES) {
        fail(V3_PROVIDER_ERROR_CODES.INVALID_INPUT);
      }
      const nextTotal = totalBytes + BigInt(bytes.byteLength);
      if (nextTotal > V3_SHA3_512_STREAM_MAXIMUM_BYTES) {
        fail(V3_PROVIDER_ERROR_CODES.INVALID_INPUT);
      }
      assertNotCancelled(signal);
      try {
        state.update(bytes);
      } catch (error) {
        throw normalizeV3ProviderOperationFailure(error);
      }
      totalBytes = nextTotal;
      assertNotCancelled(signal);
      return stream;
    }

    function finalize() {
      assertOpen();
      assertNotCancelled(signal);
      finalized = true;
      try {
        const output = copyDigestOutput(state.digest());
        assertNotCancelled(signal);
        return output;
      } catch (error) {
        throw normalizeV3ProviderOperationFailure(error);
      }
    }

    const stream = Object.freeze({ finalize, update });
    return stream;
  }

  return Object.freeze({
    conformingBytesEnabled: false,
    createStream,
    format: V3_EXPLORATORY_DIGEST_PROVIDER_FORMAT,
    oneShot,
    operationallyEnabled: false,
    productionEligible: false,
    providerId: descriptor.id,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
}

export function assertV3ExploratoryDigestProvider(provider) {
  exactKeys(provider, [
    'conformingBytesEnabled',
    'createStream',
    'format',
    'oneShot',
    'operationallyEnabled',
    'productionEligible',
    'providerId',
    'releaseEligible',
    'status',
  ]);
  if (provider.format !== V3_EXPLORATORY_DIGEST_PROVIDER_FORMAT
    || provider.status !== 'exploratory-disabled'
    || provider.conformingBytesEnabled !== false
    || provider.operationallyEnabled !== false
    || provider.productionEligible !== false
    || provider.releaseEligible !== false
    || typeof provider.providerId !== 'string'
    || typeof provider.oneShot !== 'function'
    || typeof provider.createStream !== 'function') {
    fail(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  return provider;
}

export function createBrowserBundledExploratoryDigestProvider({ resolved }) {
  const descriptor = assertResolvedDigestProvider(
    resolved,
    V3_BROWSER_BUNDLED_PROVIDER_IDS.sha3,
  );
  return defineExploratoryDigestProvider({
    descriptor,
    createDigestState: () => sha3_512.create(),
    digestOneShot: (bytes) => sha3_512(bytes),
  });
}

export function createNodeNativeExploratoryDigestProvider({
  cryptoModule,
  resolved,
  runtimeVersion = globalThis.process?.version,
}) {
  if (runtimeVersion !== V3_NODE_EXACT_RUNTIME) {
    fail(V3_PROVIDER_ERROR_CODES.UNSUPPORTED);
  }
  const descriptor = assertResolvedDigestProvider(resolved, V3_NODE_NATIVE_PROVIDER_ID);
  if (!cryptoModule || typeof cryptoModule.createHash !== 'function') {
    fail(V3_PROVIDER_ERROR_CODES.UNSUPPORTED);
  }
  return defineExploratoryDigestProvider({
    descriptor,
    createDigestState: () => cryptoModule.createHash('sha3-512'),
    digestOneShot: (bytes) => cryptoModule.createHash('sha3-512').update(bytes).digest(),
  });
}
