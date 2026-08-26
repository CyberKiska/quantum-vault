import {
  assertExploratoryProviderDescriptor,
} from './contract.js';
import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
  normalizeV3ProviderOperationFailure,
} from './errors.js';

export const V3_EXPLORATORY_RUNTIME_ADAPTER_FORMAT =
  'quantum-vault-v3-exploratory-runtime-adapter/v1';

const TEST_ID = /^[a-z0-9][a-z0-9.-]{0,127}$/;

function failContract() {
  throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) failContract();
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) failContract();
}

function assertNotCancelled(signal) {
  if (signal?.aborted === true) {
    throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.CANCELLED);
  }
}

function validatePublicTestDefinitions(descriptor, publicTests) {
  if (!Array.isArray(publicTests) || publicTests.length === 0 || publicTests.length > 255) failContract();
  const ids = new Set();
  const operations = new Set();
  for (const definition of publicTests) {
    exactKeys(definition, ['id', 'operationId', 'run']);
    if (typeof definition.id !== 'string' || !TEST_ID.test(definition.id) || ids.has(definition.id)) failContract();
    if (!descriptor.operationIds.includes(definition.operationId) || operations.has(definition.operationId)) failContract();
    if (typeof definition.run !== 'function') failContract();
    ids.add(definition.id);
    operations.add(definition.operationId);
  }
  if (operations.size !== descriptor.operationIds.length) failContract();
  return new Map(publicTests.map((definition) => [definition.operationId, definition]));
}

function validatePublicTestResult(result, definition) {
  exactKeys(result, ['evidence', 'id', 'operationId', 'result']);
  if (result.id !== definition.id
    || result.operationId !== definition.operationId
    || !['passed', 'unsupported'].includes(result.result)
    || !Array.isArray(result.evidence)
    || result.evidence.length > 32
    || !result.evidence.every((entry) => typeof entry === 'string' && TEST_ID.test(entry))) failContract();
}

export function defineExploratoryRuntimeAdapter({
  descriptor,
  publicTests,
}) {
  assertExploratoryProviderDescriptor(descriptor);
  const byOperation = validatePublicTestDefinitions(descriptor, publicTests);

  async function executePublicTest({ operationId, providerId, signal }) {
    exactKeys(arguments[0], ['operationId', 'providerId', 'signal']);
    if (providerId !== descriptor.id || !descriptor.operationIds.includes(operationId)) failContract();
    assertNotCancelled(signal);
    const definition = byOperation.get(operationId);
    let result;
    try {
      result = await definition.run({ signal });
    } catch (error) {
      throw normalizeV3ProviderOperationFailure(error);
    }
    assertNotCancelled(signal);
    validatePublicTestResult(result, definition);
    return Object.freeze({
      evidence: Object.freeze([...result.evidence]),
      id: result.id,
      operationId: result.operationId,
      result: result.result,
    });
  }

  async function probeOperation(input) {
    exactKeys(input, ['operationId', 'providerId', 'signal']);
    try {
      const result = await executePublicTest(input);
      return Object.freeze({ supported: result.result === 'passed' });
    } catch (error) {
      if (error?.code === V3_PROVIDER_ERROR_CODES.CANCELLED) throw error;
      return Object.freeze({ supported: false });
    }
  }

  return Object.freeze({
    descriptor,
    executePublicTest,
    format: V3_EXPLORATORY_RUNTIME_ADAPTER_FORMAT,
    probeOperation,
    publicTestIds: Object.freeze(publicTests.map(({ id }) => id)),
    status: 'exploratory-disabled',
  });
}

export function assertExploratoryRuntimeAdapter(adapter) {
  exactKeys(adapter, [
    'descriptor',
    'executePublicTest',
    'format',
    'probeOperation',
    'publicTestIds',
    'status',
  ]);
  assertExploratoryProviderDescriptor(adapter.descriptor);
  if (adapter.format !== V3_EXPLORATORY_RUNTIME_ADAPTER_FORMAT
    || adapter.status !== 'exploratory-disabled'
    || typeof adapter.executePublicTest !== 'function'
    || typeof adapter.probeOperation !== 'function'
    || !Array.isArray(adapter.publicTestIds)
    || adapter.publicTestIds.length !== adapter.descriptor.operationIds.length
    || !adapter.publicTestIds.every((id) => typeof id === 'string' && TEST_ID.test(id))) failContract();
  return adapter;
}
