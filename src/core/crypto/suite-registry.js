import { SUITES } from './suite-registry.generated.js';
export { SUITES };
const rows = Object.freeze(Object.values(SUITES));

// The named experiment selector is available only to explicit qualification entrypoints.
export function admitSuite(family, selector, operation, explicitId = null) {
  if (Number.isInteger(selector) && selector >= 0x8000 && selector <= 0xffff) return 'disabled-by-policy';
  const row = findSuite(family, selector);
  if (!row) return 'unknown';
  return suiteOperationRefusal(row, operation, explicitId);
}

export function suiteOperationRefusal(row, operation, explicitId) {
  if (row.lifecycle === 'reserved') return 'provider-unavailable';
  if (row.lifecycle === 'experimental' && explicitId !== row.id) return 'disabled-by-policy';
  if (!row.operations.includes(operation)) return row.lifecycle === 'retired' ? 'retired-for-operation' : 'disabled-by-policy';
  return null;
}


export function findSuite(family, selector) {
  return rows.find(r => r.family === family && (r.id === selector || (r.code !== null && r.code === selector)));
}
