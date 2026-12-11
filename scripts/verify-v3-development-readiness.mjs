import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runV3BrowserContractCheck } from './verify-v3-browser-contract.mjs';
import { runV3ConstructionGateCheck } from './verify-v3-construction-gates.mjs';
import { runV3ProviderMatrixCheck } from './verify-v3-provider-matrix.mjs';
import { runV3RegistryCheck } from './verify-v3-registries.mjs';
import { runV3ReleaseEvidenceCheck } from './verify-v3-release-evidence.mjs';
import { runV3ReviewStateCheck } from './verify-v3-review-state.mjs';
import { readV3ReviewPhase } from './lib/v3-phase.mjs';
import { readJsonStrict } from './lib/strict-json.mjs';

export const V3_EXPLORATORY_PHASE = 'm1-exploratory';

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

export function evaluateV3DevelopmentReadiness({
  phase,
  reviewState,
  constructionGates,
  providerOperations,
  providerCandidates,
  releaseEvidence,
  reviewDispositions,
}) {
  assert(phase === V3_EXPLORATORY_PHASE, 'development readiness is available only in m1-exploratory');
  assert(reviewState?.phase === V3_EXPLORATORY_PHASE
    && reviewState.requireExploratoryReadiness === true,
  'review-state did not select the exploratory predicate');
  assert(reviewState.requireG0Readiness === false
    && reviewState.requireG0AcceptanceCheckpoint === false,
  'exploratory development must not require G0 readiness or a checkpoint');

  assert(constructionGates?.status === 'prototype-gates-open', 'exploratory construction gates must remain open');
  assert(constructionGates.gates.every((gate) => gate.bytesEnabled === false), 'an exploratory construction gate enabled bytes');
  assert(constructionGates.gates.every((gate) => gate.releaseEnabled === false), 'an exploratory construction gate enabled release use');

  assert(providerOperations?.status === 'proposed-disabled', 'exploratory provider operations must remain proposed-disabled');
  assert(providerOperations.operations.every((operation) => (
    operation.status === 'proposed-disabled' || operation.status === 'reserved-disabled'
  )), 'an exploratory provider operation became enabled or accepted');
  assert(providerCandidates?.status === 'proposed-disabled', 'exploratory provider candidates must remain proposed-disabled');
  assert(providerCandidates.providers.every((provider) => provider.releaseDisposition === 'unsupported-for-release'), 'an exploratory provider became supported for release');
  assert(providerCandidates.providers.every((provider) => !['pass', 'qualified'].includes(provider.qualification)), 'an exploratory provider became qualified');

  assert(releaseEvidence?.status === 'proposed-disabled', 'exploratory release evidence must remain proposed-disabled');
  assert(releaseEvidence.profiles.every((profile) => profile.eligibility === 'proposed-disabled'), 'an exploratory release-evidence profile became accepted or enabled');
  assert(reviewDispositions?.gateSignoffs?.every((gate) => gate.conformingBytesEnabled === false), 'an exploratory gate enabled conforming bytes');
  assert(reviewDispositions.gateSignoffs.every((gate) => gate.status.endsWith('blocked')), 'an exploratory gate claimed sign-off');

  return Object.freeze({
    phase,
    status: 'ready-for-nonconforming-exploratory-development',
    authorizationRequirements: Object.freeze({
      authorityPolicy: false,
      authenticatedG0Review: false,
      immutableG0Checkpoint: false,
      approvalReceipts: false,
    }),
    claimLimits: Object.freeze({
      conformingBytesEnabled: false,
      g0Accepted: false,
      productionEnabled: false,
      releaseClaimsEnabled: false,
    }),
    disabledState: Object.freeze({
      constructionBytePathsEnabled: 0,
      providerOperationsEnabled: 0,
      providersQualified: 0,
      releaseProfilesEnabled: 0,
    }),
    implementationRoots: Object.freeze([...reviewState.detectedImplementationRoots]),
  });
}

export async function runV3DevelopmentReadinessCheck({ rootDir } = {}) {
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const resolvedRoot = rootDir || resolve(scriptDir, '..');
  const registryDir = resolve(resolvedRoot, 'docs/schema/v3/registry');
  const releaseEvidenceDir = resolve(resolvedRoot, 'docs/schema/v3/release-evidence');
  const phase = await readV3ReviewPhase({ rootDir: resolvedRoot });
  if (phase === 'm1-implementation') {
    const state = await runV3ReviewStateCheck({ rootDir: resolvedRoot });
    assert(state.phase === phase && state.requireG0AcceptanceCheckpoint && state.requireG0Readiness,
      'accepted-development state lacks independently verified checkpoint and successor chain');
    return { phase, status: 'authorized-successor-development', implementationRoots: state.detectedImplementationRoots };
  }
  assert(phase === V3_EXPLORATORY_PHASE, 'development readiness requires the committed m1-exploratory phase');

  const [
    reviewState,
    registryReport,
    constructionReport,
    providerReport,
    browserReport,
    releaseReport,
    constructionGates,
    providerOperations,
    providerCandidates,
    releaseEvidence,
    reviewDispositions,
  ] = await Promise.all([
    runV3ReviewStateCheck({ rootDir: resolvedRoot }),
    runV3RegistryCheck({ rootDir: resolvedRoot, phase }),
    runV3ConstructionGateCheck({ rootDir: resolvedRoot, phase }),
    runV3ProviderMatrixCheck({ rootDir: resolvedRoot, phase }),
    runV3BrowserContractCheck({
      browserDir: resolve(resolvedRoot, 'docs/schema/v3/browser-execution'),
      registryDir,
      releaseEvidenceDir,
    }),
    runV3ReleaseEvidenceCheck({ rootDir: resolvedRoot, phase }),
    readJsonStrict(resolve(registryDir, 'construction-gates.json')),
    readJsonStrict(resolve(registryDir, 'provider-operations.json')),
    readJsonStrict(resolve(registryDir, 'provider-candidates.json')),
    readJsonStrict(resolve(releaseEvidenceDir, 'registry.json')),
    readJsonStrict(resolve(registryDir, 'review-dispositions.json')),
  ]);

  assert(registryReport.preimages === 23, 'exploratory core registry verification did not cover the closed preimage set');
  assert(constructionReport.enabledBytes === 0, 'construction validator reported an enabled byte path');
  assert(providerReport.semanticBlockers.length === 0, 'provider semantic contracts contain unresolved implementation blockers');
  assert(browserReport.enabledModes === 0 && browserReport.qualifiedTuples === 0, 'browser execution became enabled or qualified');
  assert(releaseReport.preservedArchives === 0, 'exploratory release evidence unexpectedly claims preserved archives');

  return evaluateV3DevelopmentReadiness({
    phase,
    reviewState,
    constructionGates,
    providerOperations,
    providerCandidates,
    releaseEvidence,
    reviewDispositions,
  });
}

async function main() {
  const report = await runV3DevelopmentReadinessCheck();
  if (report.phase === 'm1-implementation') {
    console.log('V3 development readiness: verified authorized successor chain; release eligibility is a separate gate');
    return;
  }
  console.log(`V3 development readiness: READY (${report.phase}; nonconforming only; ${report.implementationRoots.length} implementation roots; 0 provider operations enabled)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 development readiness: FAIL: ${error.message}`);
    process.exit(1);
  });
}
