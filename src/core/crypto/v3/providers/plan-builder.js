import { runExploratoryCapabilityProbe } from './capability-probe.js';
import { assertExploratoryOperationIds } from './contract.js';
import {
  createExploratoryProviderRegistry,
  resolveExploratoryProviderPlan,
} from './registry.js';
import { assertExploratoryRuntimeAdapter } from './runtime-adapter.js';

export const V3_EXPLORATORY_REQUIRED_OPERATION_IDS = Object.freeze([
  'aes-256-gcm-decrypt',
  'aes-256-gcm-encrypt',
  'aes-256-kw-unwrap-32',
  'aes-256-kw-wrap-32',
  'kmac256-l256',
  'kmac256-l64',
  'ml-kem-1024-decapsulate',
  'ml-kem-1024-encapsulate',
  'ml-kem-1024-keygen',
  'ml-kem-1024-seed-expand',
  'random-bytes',
  'sha3-512-one-shot',
  'sha3-512-stream',
]);

export const V3_EXPLORATORY_SYMMETRIC_OPERATION_IDS = Object.freeze([
  'aes-256-gcm-decrypt',
  'aes-256-gcm-encrypt',
  'aes-256-kw-unwrap-32',
  'aes-256-kw-wrap-32',
  'kmac256-l256',
  'kmac256-l64',
  'random-bytes',
  'sha3-512-one-shot',
  'sha3-512-stream',
]);

export async function buildExploratoryV3ProviderPlan({
  adapters,
  requiredOperationIds = V3_EXPLORATORY_REQUIRED_OPERATION_IDS,
  probeOnlyRequiredOperations = false,
  signal,
}) {
  if (!Array.isArray(adapters) || adapters.length === 0) throw new TypeError('V3 provider adapters are required');
  assertExploratoryOperationIds(requiredOperationIds);
  if (typeof probeOnlyRequiredOperations !== 'boolean') throw new TypeError('probeOnlyRequiredOperations must be boolean');
  const requiredOperations = Object.freeze([...requiredOperationIds]);
  adapters.forEach(assertExploratoryRuntimeAdapter);
  const registry = createExploratoryProviderRegistry(adapters.map((adapter) => adapter.descriptor));
  const capabilityObservations = [];
  for (const adapter of adapters) {
    const operationIds = probeOnlyRequiredOperations
      ? adapter.descriptor.operationIds.filter((id) => requiredOperations.includes(id))
      : adapter.descriptor.operationIds;
    if (operationIds.length === 0) continue;
    capabilityObservations.push(await runExploratoryCapabilityProbe({
      descriptor: adapter.descriptor,
      operationIds,
      probeOperation: adapter.probeOperation,
      signal,
    }));
  }
  const plan = resolveExploratoryProviderPlan({
    capabilityObservations,
    registry,
    requiredOperationIds: requiredOperations,
  });
  return Object.freeze({
    adapters: Object.freeze([...adapters]),
    capabilityObservations: Object.freeze(capabilityObservations),
    plan,
    registry,
    requiredOperationIds: requiredOperations,
  });
}
