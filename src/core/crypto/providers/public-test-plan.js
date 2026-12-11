import {
  PROVIDER_ERROR_CODES,
  createProviderBoundaryError,
  normalizeProviderOperationFailure,
} from './errors.js';
import { PROVIDER_PLAN_FORMAT } from './registry.js';
import { assertRuntimeAdapter } from './runtime-adapter.js';

export const PUBLIC_TEST_PLAN_REPORT_FORMAT =
  'quantum-vault-v3-exploratory-public-test-plan-report/v1';

function failContract() {
  throw createProviderBoundaryError(PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

export async function executeProviderPublicTestPlan({
  adapters,
  plan,
  signal,
}) {
  if (!plan || plan.format !== PROVIDER_PLAN_FORMAT
    || plan.status !== 'resolved-disabled'
    || plan.operationallyEnabled !== false
    || plan.productionEligible !== false
    || plan.releaseEligible !== false
    || plan.conformingBytesEnabled !== false) failContract();
  if (!Array.isArray(adapters) || adapters.length === 0) failContract();
  const byId = new Map();
  for (const adapter of adapters) {
    assertRuntimeAdapter(adapter);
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
      throw normalizeProviderOperationFailure(error);
    }
    if (result.result !== 'passed') {
      throw createProviderBoundaryError(PROVIDER_ERROR_CODES.UNSUPPORTED);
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
    format: PUBLIC_TEST_PLAN_REPORT_FORMAT,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    results: Object.freeze(results),
    status: 'passed-nonqualifying',
  });
}
