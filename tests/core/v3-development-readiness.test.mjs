import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  evaluateV3DevelopmentReadiness,
  runV3DevelopmentReadinessCheck,
} from '../../scripts/verify-v3-development-readiness.mjs';

async function loadInputs() {
  const readJson = async (path) => JSON.parse(await readFile(path, 'utf8'));
  return {
    phase: 'm1-exploratory',
    reviewState: {
      phase: 'm1-exploratory',
      requireExploratoryReadiness: true,
      requireG0Readiness: false,
      requireG0AcceptanceCheckpoint: false,
      detectedImplementationRoots: [],
    },
    constructionGates: await readJson('docs/schema/v3/registry/construction-gates.json'),
    providerOperations: await readJson('docs/schema/v3/registry/provider-operations.json'),
    providerCandidates: await readJson('docs/schema/v3/registry/provider-candidates.json'),
    releaseEvidence: await readJson('docs/schema/v3/release-evidence/registry.json'),
    reviewDispositions: await readJson('docs/schema/v3/registry/review-dispositions.json'),
  };
}

test('live exploratory development readiness preserves every disabled boundary', async () => {
  const report = await runV3DevelopmentReadinessCheck();
  assert.equal(report.status, 'ready-for-nonconforming-exploratory-development');
  assert.deepEqual(report.authorizationRequirements, {
    authorityPolicy: false,
    authenticatedG0Review: false,
    immutableG0Checkpoint: false,
    approvalReceipts: false,
  });
  assert.deepEqual(report.claimLimits, {
    conformingBytesEnabled: false,
    g0Accepted: false,
    productionEnabled: false,
    releaseClaimsEnabled: false,
  });
  assert.deepEqual(report.disabledState, {
    constructionBytePathsEnabled: 0,
    providerOperationsEnabled: 0,
    providersQualified: 0,
    releaseProfilesEnabled: 0,
  });
});

test('development readiness rejects phase, byte, provider, and release promotion', async () => {
  const mutations = [
    [(inputs) => { inputs.phase = 'm1-implementation'; }, /only in m1-exploratory/],
    [(inputs) => { inputs.constructionGates.gates[0].bytesEnabled = true; }, /enabled bytes/],
    [(inputs) => { inputs.constructionGates.gates[0].releaseEnabled = true; }, /enabled release use/],
    [(inputs) => { inputs.providerOperations.operations[0].status = 'accepted'; }, /became enabled or accepted/],
    [(inputs) => { inputs.providerCandidates.providers[0].qualification = 'qualified'; }, /became qualified/],
    [(inputs) => { inputs.providerCandidates.providers[0].releaseDisposition = 'supported-for-release'; }, /supported for release/],
    [(inputs) => { inputs.releaseEvidence.profiles[0].eligibility = 'accepted-disabled'; }, /became accepted or enabled/],
    [(inputs) => { inputs.reviewDispositions.gateSignoffs[0].conformingBytesEnabled = true; }, /enabled conforming bytes/],
  ];
  for (const [mutate, expected] of mutations) {
    const inputs = await loadInputs();
    mutate(inputs);
    assert.throws(() => evaluateV3DevelopmentReadiness(inputs), expected);
  }
});

test('development readiness report is deeply immutable', async () => {
  const report = evaluateV3DevelopmentReadiness(await loadInputs());
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.authorizationRequirements), true);
  assert.equal(Object.isFrozen(report.claimLimits), true);
  assert.equal(Object.isFrozen(report.disabledState), true);
  assert.equal(Object.isFrozen(report.implementationRoots), true);
});
