import * as nodeCrypto from 'node:crypto';
import { buildNodeV3ExploratoryPlan } from '../src/core/crypto/v3/providers/node-v3-plan.js';
import { executeExploratoryProviderPublicTestPlan } from '../src/core/crypto/v3/providers/public-test-plan.js';

function parseArguments(args) {
  if (args.length === 0) return { requireExactNode: false };
  if (args.length === 1 && args[0] === '--require-exact-node') return { requireExactNode: true };
  throw new Error('usage: node scripts/provider-selftest.mjs [--require-exact-node]');
}

export async function runV3NodeProviderSelfTest({
  requireExactNode = false,
} = {}) {
  const resolved = await buildNodeV3ExploratoryPlan({
    cryptoModule: nodeCrypto,
    runtimeCrypto: nodeCrypto.webcrypto,
  });
  if (resolved.plan.status !== 'resolved-disabled') {
    if (requireExactNode) throw new Error('exact Node v26.13.0 provider plan is required');
    const exactRuntime = process.version === 'v26.13.0';
    return Object.freeze({
      enabledOperations: 0,
      issueCount: resolved.plan.issues.length,
      nodeVersion: process.version,
      passedTests: 0,
      status: exactRuntime ? 'unsupported-provider-plan' : 'unsupported-exact-runtime-mismatch',
    });
  }
  const report = await executeExploratoryProviderPublicTestPlan({
    adapters: resolved.adapters,
    plan: resolved.plan,
  });
  return Object.freeze({
    enabledOperations: 0,
    issueCount: 0,
    nodeVersion: process.version,
    passedTests: report.results.length,
    status: 'passed-nonqualifying',
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  let options;
  try {
    options = parseArguments(process.argv.slice(2));
  } catch (error) {
    console.error(`V3 provider self-test: FAIL: ${error.message}`);
    process.exit(1);
  }
  runV3NodeProviderSelfTest(options).then((report) => {
    const label = report.status === 'passed-nonqualifying' ? 'PASS NONQUALIFYING' : 'UNSUPPORTED';
    console.log(`V3 provider self-test: ${label} (${report.nodeVersion}; ${report.passedTests} public tests; ${report.enabledOperations} enabled operations)`);
  }).catch((error) => {
    console.error(`V3 provider self-test: FAIL: ${error.message}`);
    process.exit(1);
  });
}
