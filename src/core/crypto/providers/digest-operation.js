import { assertProviderDescriptor } from './contract.js';
import {
  PROVIDER_ERROR_CODES,
  createProviderBoundaryError,
  normalizeProviderOperationFailure,
} from './errors.js';
import { PROVIDER_PLAN_FORMAT } from './registry.js';
import { assertRuntimeAdapter } from './runtime-adapter.js';

export const DIGEST_PROVIDER_FORMAT =
  'quantum-vault-v3-exploratory-digest-provider/v1';
export const SHA3_512_OUTPUT_BYTES = 64;
export const SHA3_512_ONE_SHOT_MAXIMUM_BYTES = 16 * 1024 * 1024;
export const SHA3_512_STREAM_MAXIMUM_BYTES = 64n * 1024n * 1024n * 1024n;
export const SHA3_512_UPDATE_MAXIMUM_BYTES = 1024 * 1024;

export const DIGEST_OPERATION_IDS = Object.freeze([
  'sha3-512-one-shot',
  'sha3-512-stream',
]);

function fail(code) {
  throw createProviderBoundaryError(code);
}

function assertNotCancelled(signal) {
  if (signal?.aborted === true) fail(PROVIDER_ERROR_CODES.CANCELLED);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
}

function copyDigestOutput(output) {
  if (!(output instanceof Uint8Array) || output.byteLength !== SHA3_512_OUTPUT_BYTES) {
    fail(PROVIDER_ERROR_CODES.OPERATION_FAILED);
  }
  return new Uint8Array(output);
}

export function assertResolvedDigestProvider(resolved, expectedProviderId) {
  exactKeys(resolved, [
    'adapters',
    'capabilityObservations',
    'plan',
    'registry',
    'requiredOperationIds',
  ]);
  const { plan } = resolved;
  if (plan?.format !== PROVIDER_PLAN_FORMAT
    || plan.status !== 'resolved-disabled'
    || plan.operationallyEnabled !== false
    || plan.productionEligible !== false
    || plan.releaseEligible !== false
    || plan.conformingBytesEnabled !== false) {
    fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  if (!Array.isArray(resolved.adapters)) fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  const adapter = resolved.adapters.find(
    (candidate) => candidate?.descriptor?.id === expectedProviderId,
  );
  if (!adapter) fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  assertRuntimeAdapter(adapter);
  for (const operationId of DIGEST_OPERATION_IDS) {
    const assignment = plan.assignments.find((entry) => entry.operationId === operationId);
    if (assignment?.providerId !== expectedProviderId) {
      fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }
  }
  assertProviderDescriptor(adapter.descriptor);
  return adapter.descriptor;
}

export function defineDigestProvider({ descriptor, digestOneShot, createDigestState }) {
  assertProviderDescriptor(descriptor);
  if (!DIGEST_OPERATION_IDS.every((operationId) => descriptor.operationIds.includes(operationId))
    || typeof digestOneShot !== 'function'
    || typeof createDigestState !== 'function') {
    fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }

  function oneShot(bytes, { signal } = {}) {
    if (!(bytes instanceof Uint8Array)
      || bytes.byteLength > SHA3_512_ONE_SHOT_MAXIMUM_BYTES) {
      fail(PROVIDER_ERROR_CODES.INVALID_INPUT);
    }
    assertNotCancelled(signal);
    try {
      const output = copyDigestOutput(digestOneShot(bytes));
      assertNotCancelled(signal);
      return output;
    } catch (error) {
      throw normalizeProviderOperationFailure(error);
    }
  }

  function createStream({ signal } = {}) {
    assertNotCancelled(signal);
    let state;
    try {
      state = createDigestState();
    } catch (error) {
      throw normalizeProviderOperationFailure(error);
    }
    if (!state || typeof state.update !== 'function' || typeof state.digest !== 'function') {
      fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }
    let finalized = false;
    let totalBytes = 0n;

    function assertOpen() {
      if (finalized) fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }

    function update(bytes) {
      assertOpen();
      if (!(bytes instanceof Uint8Array)
        || bytes.byteLength > SHA3_512_UPDATE_MAXIMUM_BYTES) {
        fail(PROVIDER_ERROR_CODES.INVALID_INPUT);
      }
      const nextTotal = totalBytes + BigInt(bytes.byteLength);
      if (nextTotal > SHA3_512_STREAM_MAXIMUM_BYTES) {
        fail(PROVIDER_ERROR_CODES.INVALID_INPUT);
      }
      assertNotCancelled(signal);
      try {
        state.update(bytes);
      } catch (error) {
        throw normalizeProviderOperationFailure(error);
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
        throw normalizeProviderOperationFailure(error);
      }
    }

    const stream = Object.freeze({ finalize, update });
    return stream;
  }

  return Object.freeze({
    conformingBytesEnabled: false,
    createStream,
    format: DIGEST_PROVIDER_FORMAT,
    oneShot,
    operationallyEnabled: false,
    productionEligible: false,
    providerId: descriptor.id,
    releaseEligible: false,
    status: 'exploratory-disabled',
  });
}

export function assertDigestProvider(provider) {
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
  if (provider.format !== DIGEST_PROVIDER_FORMAT
    || provider.status !== 'exploratory-disabled'
    || provider.conformingBytesEnabled !== false
    || provider.operationallyEnabled !== false
    || provider.productionEligible !== false
    || provider.releaseEligible !== false
    || typeof provider.providerId !== 'string'
    || typeof provider.oneShot !== 'function'
    || typeof provider.createStream !== 'function') {
    fail(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  return provider;
}
