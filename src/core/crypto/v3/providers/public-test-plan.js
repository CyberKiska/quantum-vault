import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
  normalizeV3ProviderOperationFailure,
} from './errors.js';
import { V3_EXPLORATORY_PROVIDER_PLAN_FORMAT } from './registry.js';
import { assertExploratoryRuntimeAdapter } from './runtime-adapter.js';

export const V3_EXPLORATORY_PUBLIC_TEST_PLAN_REPORT_FORMAT =
  'quantum-vault-v3-exploratory-public-test-plan-report/v1';

function failContract() {
  throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

export async function executeExploratoryProviderPublicTestPlan({
  adapters,
  plan,
  signal,
}) {
  if (!plan || plan.format !== V3_EXPLORATORY_PROVIDER_PLAN_FORMAT
    || plan.status !== 'resolved-disabled'
    || plan.operationallyEnabled !== false
    || plan.productionEligible !== false
    || plan.releaseEligible !== false
    || plan.conformingBytesEnabled !== false) failContract();
  if (!Array.isArray(adapters) || adapters.length === 0) failContract();
  const byId = new Map();
  for (const adapter of adapters) {
    assertExploratoryRuntimeAdapter(adapter);
    if (byId.has(adapter.descriptor.id)) failContract();
    byId.set(adapter.descriptor.id, adapter);
  }
  const results = [];
  for (const assignment of plan.assignments) {
    const adapter = byId.get(assignment.providerId);
    if (!adapter || !adapter.descriptor.operationIds.includes(assignment.operationId)) failContract();
    let result;
    try {
      result = await adapter.executePublicTest({
        operationId: assignment.operationId,
        providerId: assignment.providerId,
        signal,
      });
    } catch (error) {
      throw normalizeV3ProviderOperationFailure(error);
    }
    if (result.result !== 'passed') {
      throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.UNSUPPORTED);
    }
    results.push(Object.freeze({
      evidence: result.evidence,
      operationId: assignment.operationId,
      providerId: assignment.providerId,
      result: 'passed',
      testId: result.id,
    }));
  }
  return Object.freeze({
    conformingBytesEnabled: false,
    format: V3_EXPLORATORY_PUBLIC_TEST_PLAN_REPORT_FORMAT,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    results: Object.freeze(results),
    status: 'passed-nonqualifying',
  });
}
