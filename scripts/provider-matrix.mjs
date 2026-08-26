import { runV3ProviderMatrixCheck } from './verify-v3-provider-matrix.mjs';

export {
  evaluateDisabledCandidateProviderPlan,
  runV3ProviderMatrixCheck,
  verifyV3ProviderMatrix,
} from './verify-v3-provider-matrix.mjs';

async function main() {
  const report = await runV3ProviderMatrixCheck();
  console.log(`V3 provider matrix: VALID BLOCKED SNAPSHOT (${report.operations} disabled operations, ${report.providers} unqualified candidates, ${report.probes} probes, ${report.auditRecords} audit records; ${report.semanticBlockers.length} semantic blockers; ${report.blockedBrowserOperations.length} bundled-browser operations blocked)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 provider matrix: FAIL: ${error.message}`);
    process.exit(1);
  });
}
