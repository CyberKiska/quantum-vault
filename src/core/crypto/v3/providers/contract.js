import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
} from './errors.js';

export const V3_EXPLORATORY_PROVIDER_STATUS = 'exploratory-disabled';
export const V3_EXPLORATORY_PROVIDER_DESCRIPTOR_FORMAT =
  'quantum-vault-v3-exploratory-provider-descriptor/v1';

const PROVIDER_ID = /^[a-z0-9][a-z0-9.-]{0,127}$/;
const OPERATION_ID = /^[a-z0-9][a-z0-9.-]{0,127}$/;
const RUNTIME_KINDS = new Set(['browser', 'node']);

function failContract() {
  throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

function compareText(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) failContract();
  const actual = Object.keys(value).sort(compareText);
  const wanted = [...expected].sort(compareText);
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) failContract();
}

function validateSortedUniqueOperationIds(operationIds) {
  if (!Array.isArray(operationIds) || operationIds.length === 0 || operationIds.length > 255) {
    failContract();
  }
  if (!operationIds.every((id) => typeof id === 'string' && OPERATION_ID.test(id))) failContract();
  if (new Set(operationIds).size !== operationIds.length) failContract();
  if (JSON.stringify(operationIds) !== JSON.stringify([...operationIds].sort(compareText))) failContract();
}

export function defineExploratoryProviderDescriptor(input) {
  exactKeys(input, ['id', 'operationIds', 'runtimeKind', 'status']);
  if (typeof input.id !== 'string' || !PROVIDER_ID.test(input.id)) failContract();
  if (!RUNTIME_KINDS.has(input.runtimeKind)) failContract();
  if (input.status !== V3_EXPLORATORY_PROVIDER_STATUS) failContract();
  validateSortedUniqueOperationIds(input.operationIds);
  return Object.freeze({
    conformingBytesEnabled: false,
    format: V3_EXPLORATORY_PROVIDER_DESCRIPTOR_FORMAT,
    id: input.id,
    operationIds: Object.freeze([...input.operationIds]),
    productionEligible: false,
    releaseEligible: false,
    runtimeKind: input.runtimeKind,
    status: input.status,
  });
}

export function assertExploratoryProviderDescriptor(descriptor) {
  exactKeys(descriptor, [
    'conformingBytesEnabled',
    'format',
    'id',
    'operationIds',
    'productionEligible',
    'releaseEligible',
    'runtimeKind',
    'status',
  ]);
  if (descriptor.format !== V3_EXPLORATORY_PROVIDER_DESCRIPTOR_FORMAT
    || descriptor.conformingBytesEnabled !== false
    || descriptor.productionEligible !== false
    || descriptor.releaseEligible !== false) failContract();
  defineExploratoryProviderDescriptor({
    id: descriptor.id,
    operationIds: descriptor.operationIds,
    runtimeKind: descriptor.runtimeKind,
    status: descriptor.status,
  });
  return descriptor;
}

export function assertExploratoryOperationIds(operationIds) {
  validateSortedUniqueOperationIds(operationIds);
  return operationIds;
}
