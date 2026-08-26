import {
  V3_PROVIDER_ERROR_CODES,
  createV3ProviderBoundaryError,
} from './errors.js';
import { V3_EXPLORATORY_PROVIDER_PLAN_FORMAT } from './registry.js';

const ASCII_ID = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const EXACT_VERSION = /^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/;

function failContract() {
  throw createV3ProviderBoundaryError(V3_PROVIDER_ERROR_CODES.INVALID_CONTRACT);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) failContract();
  if (JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...expected].sort())) failContract();
}

export function bindExploratoryPlanToImplementationManifest({ manifest, plan, target }) {
  if (manifest?.objectType !== 'implementation-manifest'
    || manifest.manifestProfile !== 'QV-IMPLEMENTATION-MANIFEST-CANDIDATE-v1'
    || manifest.generation !== 3
    || !Array.isArray(manifest.cryptoProviders)
    || plan?.format !== V3_EXPLORATORY_PROVIDER_PLAN_FORMAT
    || plan.status !== 'resolved-disabled'
    || typeof target !== 'string'
    || !ASCII_ID.test(target)) failContract();
  const targetRows = manifest.cryptoProviders.filter((row) => row?.target === target);
  const rowKeys = new Set();
  for (const row of targetRows) {
    exactKeys(row, [
      'binaryRef',
      'configurationRef',
      'implementationVersion',
      'operationId',
      'providerId',
      'sourceRef',
      'target',
    ]);
    if (!ASCII_ID.test(row.operationId) || !ASCII_ID.test(row.providerId)
      || !EXACT_VERSION.test(row.implementationVersion)) failContract();
    const key = `${row.operationId}\u0000${row.providerId}`;
    if (rowKeys.has(key)) failContract();
    rowKeys.add(key);
  }
  const expected = plan.assignments.map(({ operationId, providerId }) => `${operationId}\u0000${providerId}`).sort();
  if (JSON.stringify([...rowKeys].sort()) !== JSON.stringify(expected)) failContract();
  return Object.freeze({
    conformingBytesEnabled: false,
    operationCount: expected.length,
    operationallyEnabled: false,
    productionEligible: false,
    releaseEligible: false,
    status: 'matched-disabled',
    target,
  });
}
