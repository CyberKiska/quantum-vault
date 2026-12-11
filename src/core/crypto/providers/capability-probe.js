import {
  assertOperationIds,
  assertProviderDescriptor,
} from './contract.js';
import {
  PROVIDER_ERROR_CODES,
  createProviderBoundaryError,
  normalizeProviderProbeFailure,
} from './errors.js';

export const CAPABILITY_OBSERVATION_FORMAT =
  'quantum-vault-v3-exploratory-capability-observation/v1';

function assertNotCancelled(signal) {
  if (signal?.aborted === true) {
    throw createProviderBoundaryError(PROVIDER_ERROR_CODES.CANCELLED);
  }
}

function exactProbeResult(value) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && JSON.stringify(Object.keys(value).sort()) === JSON.stringify(['supported'])
    && typeof value.supported === 'boolean';
}

export async function runCapabilityProbe({
  descriptor,
  operationIds = descriptor?.operationIds,
  probeOperation,
  signal,
}) {
  assertProviderDescriptor(descriptor);
  assertOperationIds(operationIds);
  if (!operationIds.every((operationId) => descriptor.operationIds.includes(operationId))) {
    throw createProviderBoundaryError(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  if (typeof probeOperation !== 'function') {
    throw createProviderBoundaryError(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  assertNotCancelled(signal);
  const operationResults = [];
  for (const operationId of operationIds) {
    assertNotCancelled(signal);
    let result;
    try {
      result = await probeOperation(Object.freeze({
        operationId,
        providerId: descriptor.id,
        signal,
      }));
    } catch (error) {
      const normalized = normalizeProviderProbeFailure(error);
      if (normalized.code === PROVIDER_ERROR_CODES.CANCELLED) throw normalized;
      result = { supported: false };
    }
    assertNotCancelled(signal);
    if (!exactProbeResult(result)) {
      throw createProviderBoundaryError(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
    }
    operationResults.push(Object.freeze({
      operationId,
      operationallyEnabled: false,
      result: result.supported ? 'supported' : 'unsupported',
      selfTestResult: result.supported ? 'passed' : 'failed',
    }));
  }
  return Object.freeze({
    conformingBytesEnabled: false,
    format: CAPABILITY_OBSERVATION_FORMAT,
    operationResults: Object.freeze(operationResults),
    persistencePolicy: Object.freeze({
      contentAddressed: false,
      exportedByDefault: false,
      persistedByDefault: false,
    }),
    productionEligible: false,
    providerId: descriptor.id,
    releaseEligible: false,
    runtimeKind: descriptor.runtimeKind,
    status: 'observed-nonqualifying',
  });
}
