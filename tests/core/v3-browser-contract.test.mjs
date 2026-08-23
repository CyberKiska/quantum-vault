import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  runV3BrowserContractCheck,
  verifyV3BrowserContract,
} from '../../scripts/verify-v3-browser-contract.mjs';

async function loadInputs() {
  const readJson = async (path) => JSON.parse(await readFile(path, 'utf8'));
  return {
    plan: await readJson('docs/schema/v3/browser-execution/qualification-plan.json'),
    inventorySchema: await readJson('docs/schema/v3/browser-execution/browser-persistence-surface-inventory.schema.json'),
    sentinels: await readJson('docs/schema/v3/browser-execution/sentinels.json'),
    reviewInvariants: await readJson('docs/schema/v3/registry/review-invariants.json'),
    providerCandidates: await readJson('docs/schema/v3/registry/provider-candidates.json'),
    localCapabilitySchema: await readJson('docs/schema/v3/release-evidence/local-capability-report.schema.json'),
  };
}

test('v3 browser contract remains complete but has no qualified tuple or enabled mode', async () => {
  const report = await runV3BrowserContractCheck();
  assert.deepEqual(report, {
    modes: 3,
    surfaces: 10,
    negativeCases: 22,
    sentinels: 9,
    qualifiedTuples: 0,
    enabledModes: 0,
  });
});

test('browser contract verification rejects an unknown or extra persistence surface', async () => {
  const inputs = await loadInputs();
  inputs.plan.persistenceSurfaceIds.push('new-unclassified-browser-storage');
  assert.throws(() => verifyV3BrowserContract(inputs), /persistence surface inventory mismatch/);
});

test('browser contract verification rejects secret-bearing persistent output', async () => {
  const inputs = await loadInputs();
  inputs.plan.allowedPersistentTransactions[0].privateOrIntermediateSecretAllowed = true;
  assert.throws(() => verifyV3BrowserContract(inputs), /cannot contain secrets or private-key handles/);
});

test('browser contract verification rejects premature tuple qualification', async () => {
  const inputs = await loadInputs();
  inputs.plan.qualifiedTuples.push({ browser: 'chromium', result: 'qualified' });
  assert.throws(() => verifyV3BrowserContract(inputs), /no browser tuple may be qualified by groundwork/);
});

test('browser contract verification rejects a network boundary established after provisioning', async () => {
  const inputs = await loadInputs();
  inputs.plan.networkBoundary.externalNetworkingDeniedBeforeProvisioning = false;
  assert.throws(() => verifyV3BrowserContract(inputs), /external networking must be denied before provisioning/);
});

test('browser contract verification rejects mutation of an otherwise advisory claim limit', async () => {
  const inputs = await loadInputs();
  inputs.plan.claimLimits[0] = 'this plan qualifies every browser tuple';
  assert.throws(
    () => verifyV3BrowserContract(inputs),
    /authoritative G0 candidate contract/,
  );
});

test('browser contract verification rejects changed fixed sentinel bytes', async () => {
  const inputs = await loadInputs();
  inputs.sentinels.sentinels[0].hex = `0${inputs.sentinels.sentinels[0].hex.slice(1)}`;
  assert.throws(() => verifyV3BrowserContract(inputs), /sentinel derivation mismatch/);
});

test('browser contract verification keeps LocalCapabilityReport ephemeral', async () => {
  const inputs = await loadInputs();
  inputs.localCapabilitySchema.properties.persistencePolicy.properties.persistedByDefault.const = true;
  assert.throws(() => verifyV3BrowserContract(inputs), /must not be persisted by default/);
});

test('browser contract verification rejects a contradictory qualified-result schema', async () => {
  const inputs = await loadInputs();
  const branch = inputs.inventorySchema.oneOf.find((entry) => entry.properties?.qualified?.const === true);
  branch.properties.workflow.properties.coldRestoreResult.const = 'failed';
  assert.throws(() => verifyV3BrowserContract(inputs), /qualified inventory must require cold restore/);
});

test('browser contract verification requires the exact persistence-surface IDs in canonical order', async () => {
  const inputs = await loadInputs();
  inputs.inventorySchema.properties.surfaces.items.properties.id.enum[0] = 'invented-surface';
  assert.throws(() => verifyV3BrowserContract(inputs), /exact registered ID set/);

  const second = await loadInputs();
  const branch = second.inventorySchema.oneOf.find((entry) => entry.properties?.qualified?.const === true);
  branch.properties.surfaces.prefixItems[0].properties.id.const = 'cookies';
  assert.throws(() => verifyV3BrowserContract(second), /exactly once in canonical order/);
});
