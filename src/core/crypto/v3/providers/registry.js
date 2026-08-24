import {
  assertExploratoryOperationIds,
  assertExploratoryProviderDescriptor,
} from './contract.js';
import { V3_EXPLORATORY_CAPABILITY_OBSERVATION_FORMAT } from './capability-probe.js';
import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
} from './errors.js';

export const V3_EXPLORATORY_PROVIDER_REGISTRY_FORMAT =
  'quantum-vault-v3-exploratory-provider-registry/v1';
export const V3_EXPLORATORY_PROVIDER_PLAN_FORMAT =
  'quantum-vault-v3-exploratory-provider-plan/v1';

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function failContract() {
  throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) failContract();
  if (JSON.stringify(Object.keys(value).sort(compareText))
    !== JSON.stringify([...expected].sort(compareText))) failContract();
}

function deepFreeze(value) {
  if (!value || typeof value !== 'object' || Object.isFrozen(value)) return value;
  for (const member of Object.values(value)) deepFreeze(member);
  return Object.freeze(value);
}

export function createExploratoryProviderRegistry(descriptors) {
  if (!Array.isArray(descriptors) || descriptors.length === 0 || descriptors.length > 64) failContract();
  descriptors.forEach(assertExploratoryProviderDescriptor);
  const sorted = [...descriptors].sort((left, right) => compareText(left.id, right.id));
  if (new Set(sorted.map((descriptor) => descriptor.id)).size !== sorted.length) failContract();
  return deepFreeze({
    conformingBytesEnabled: false,
    format: V3_EXPLORATORY_PROVIDER_REGISTRY_FORMAT,
    providers: sorted.map((descriptor) => ({ ...descriptor, operationIds: [...descriptor.operationIds] })),
    status: 'exploratory-disabled',
  });
}

function validateObservation(observation, descriptor) {
  exactKeys(observation, [
    'conformingBytesEnabled',
    'format',
    'operationResults',
    'persistencePolicy',
    'productionEligible',
    'providerId',
    'releaseEligible',
    'runtimeKind',
    'status',
  ]);
  if (observation.format !== V3_EXPLORATORY_CAPABILITY_OBSERVATION_FORMAT
    || observation.providerId !== descriptor.id
    || observation.runtimeKind !== descriptor.runtimeKind
    || observation.status !== 'observed-nonqualifying'
    || observation.conformingBytesEnabled !== false
    || observation.productionEligible !== false
    || observation.releaseEligible !== false) failContract();
  exactKeys(observation.persistencePolicy, [
    'contentAddressed', 'exportedByDefault', 'persistedByDefault',
  ]);
  if (observation.persistencePolicy.contentAddressed !== false
    || observation.persistencePolicy.exportedByDefault !== false
    || observation.persistencePolicy.persistedByDefault !== false) failContract();
  if (!Array.isArray(observation.operationResults)
    || observation.operationResults.length === 0
    || observation.operationResults.length > descriptor.operationIds.length) failContract();
  const operationIds = observation.operationResults.map((result) => result?.operationId);
  if (new Set(operationIds).size !== operationIds.length
    || JSON.stringify(operationIds) !== JSON.stringify([...operationIds].sort(compareText))) failContract();
  for (const result of observation.operationResults) {
    exactKeys(result, ['operationId', 'operationallyEnabled', 'result', 'selfTestResult']);
    if (!descriptor.operationIds.includes(result.operationId)
      || result.operationallyEnabled !== false
      || !['supported', 'unsupported'].includes(result.result)
      || !['failed', 'passed'].includes(result.selfTestResult)
      || (result.result === 'supported') !== (result.selfTestResult === 'passed')) failContract();
  }
}

export function resolveExploratoryProviderPlan({
  registry,
  requiredOperationIds,
  capabilityObservations,
}) {
  if (registry?.format !== V3_EXPLORATORY_PROVIDER_REGISTRY_FORMAT
    || registry.status !== 'exploratory-disabled'
    || registry.conformingBytesEnabled !== false) failContract();
  assertExploratoryOperationIds(requiredOperationIds);
  if (!Array.isArray(capabilityObservations)) failContract();
  const observations = new Map();
  for (const observation of capabilityObservations) {
    const descriptor = registry.providers.find((provider) => provider.id === observation?.providerId);
    if (!descriptor || observations.has(observation.providerId)) failContract();
    validateObservation(observation, descriptor);
    observations.set(observation.providerId, observation);
  }

  const assignments = [];
  const issues = [];
  for (const operationId of requiredOperationIds) {
    const candidates = registry.providers.filter((provider) => {
      if (!provider.operationIds.includes(operationId)) return false;
      const result = observations.get(provider.id)?.operationResults.find(
        (entry) => entry.operationId === operationId,
      );
      return result?.result === 'supported' && result.selfTestResult === 'passed'
        && result.operationallyEnabled === false;
    });
    if (candidates.length !== 1) {
      issues.push(candidates.length === 0
        ? `${operationId}:unsupported`
        : `${operationId}:ambiguous-provider-set`);
      continue;
    }
    assignments.push({ operationId, providerId: candidates[0].id });
  }
  const complete = issues.length === 0 && assignments.length === requiredOperationIds.length;
  return deepFreeze({
    assignments: complete ? assignments : [],
    conformingBytesEnabled: false,
    format: V3_EXPLORATORY_PROVIDER_PLAN_FORMAT,
    issues,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: complete ? 'resolved-disabled' : 'unsupported',
  });
}
