import {
  assertExploratoryOperationIds,
  assertExploratoryProviderDescriptor,
} from './contract.js';
import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
  normalizeV3ProviderProbeFailure,
} from './errors.js';

export const V3_EXPLORATORY_CAPABILITY_OBSERVATION_FORMAT =
  'quantum-vault-v3-exploratory-capability-observation/v1';

function assertNotCancelled(signal) {
  if (signal?.aborted === true) {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.CANCELLED);
  }
}

function exactProbeResult(value) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && JSON.stringify(Object.keys(value).sort()) === JSON.stringify(['supported'])
    && typeof value.supported === 'boolean';
}

export async function runExploratoryCapabilityProbe({
  descriptor,
  operationIds = descriptor?.operationIds,
  probeOperation,
  signal,
}) {
  assertExploratoryProviderDescriptor(descriptor);
  assertExploratoryOperationIds(operationIds);
  if (!operationIds.every((operationId) => descriptor.operationIds.includes(operationId))) {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
  }
  if (typeof probeOperation !== 'function') {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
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
      const normalized = normalizeV3ProviderProbeFailure(error);
      if (normalized.code === V3_PROVIDER_ERROR_CODES.CANCELLED) throw normalized;
      result = { supported: false };
    }
    assertNotCancelled(signal);
    if (!exactProbeResult(result)) {
      throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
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
    format: V3_EXPLORATORY_CAPABILITY_OBSERVATION_FORMAT,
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
